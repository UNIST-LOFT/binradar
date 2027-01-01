"""Small saved-file fixtures; no collector, provider, or target imports."""

import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from benchmarks.scripts.experiment_patch_cache import PatchCache


def _file_worker(campaign, subject, stage, detail_mode):
    with (campaign / "calls").open("a") as stream:
        stream.write(f"{subject}|{stage}|{detail_mode}\n")
    if stage == "blocked":
        deadline = time.monotonic() + 5
        while not (campaign / "release").exists():
            if time.monotonic() > deadline:
                raise RuntimeError("test gate was not released")
            time.sleep(0.005)
    if stage == "raises":
        raise ValueError("broken saved row")
    if stage == "empty":
        return {}, ()
    if stage == "malformed":
        return [], ()
    if stage == "bad_dependencies":
        return {}, ("not a Path",)
    if stage == "unpickleable":
        return {"bad": lambda: None}, ()
    if stage == "crashes":
        os._exit(19)
    source = campaign / "saved.json"
    optional = campaign / "optional"
    value = {"data": json.loads(source.read_text()), "subject": subject,
             "stage": stage, "mode": detail_mode, "pid": os.getpid(),
             "optional": optional.read_text() if optional.exists() else None}
    if detail_mode:
        value["cases"] = [{"mode": detail_mode}]
    return value, (source, optional)


class PatchCacheTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.campaign = Path(self.directory.name)
        (self.campaign / "saved.json").write_text('{"version": 1}')
        self.cache = PatchCache(_file_worker)
        self.addCleanup(self.cache.close)

    def key(self, subject="row", stage="overview", mode=""):
        return self.campaign, subject, stage, mode

    def wait_for(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.005)
        self.fail("background cache operation did not complete")

    def value(self, key):
        return self.wait_for(lambda: self.cache.lookup(key))

    def calls(self):
        path = self.campaign / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def test_concurrent_requests_deduplicate_and_never_evaluate_in_caller(self):
        key = self.key(stage="blocked")
        barrier = threading.Barrier(12)

        def lookup():
            barrier.wait(timeout=3)
            return self.cache.lookup(key)

        with ThreadPoolExecutor(max_workers=12) as executor:
            futures = [executor.submit(lookup) for _ in range(12)]
            self.assertEqual([future.result(timeout=2) for future in futures], [None] * 12)
        self.wait_for(lambda: self.calls())
        self.assertIsNone(self.cache.lookup(key))
        (self.campaign / "release").touch()
        value = self.value(key)
        self.assertNotEqual(value["pid"], os.getpid())
        self.assertEqual(self.calls(), ["row|blocked|"])
        self.assertIs(self.cache.lookup(key), value)
        self.assertNotIn("cases", value)

    def test_dependency_edits_creation_deletion_and_replacement_invalidate(self):
        key = self.key()
        first = self.value(key)
        source = self.campaign / "saved.json"
        source.write_text('{"version": 222}')
        self.assertIsNone(self.cache.lookup(key))
        second = self.value(key)
        self.assertEqual(second["data"], {"version": 222})
        self.assertIsNot(second, first)

        optional = self.campaign / "optional"
        optional.write_text("arrived")
        self.assertIsNone(self.cache.lookup(key))
        self.assertEqual(self.value(key)["optional"], "arrived")
        optional.unlink()
        self.assertIsNone(self.cache.lookup(key))
        self.assertIsNone(self.value(key)["optional"])

        before = source.stat()
        replacement = self.campaign / "replacement"
        replacement.write_text('{"version": 333}')
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        replacement.replace(source)
        self.assertIsNone(self.cache.lookup(key))
        self.assertEqual(self.value(key)["data"], {"version": 333})

    def test_errors_are_results_and_do_not_strand_other_rows(self):
        stages = ("raises", "malformed", "bad_dependencies", "unpickleable")
        keys = [self.key(stage=stage) for stage in stages]
        for key in keys:
            self.assertIsNone(self.cache.lookup(key))
        good = self.value(self.key(subject="healthy"))
        self.assertEqual(good["subject"], "healthy")
        for key in keys:
            error = self.value(key)
            self.assertEqual(set(error), {"error"})
            self.assertTrue(error["error"])
            self.assertIs(self.cache.lookup(key), error)
        self.assertIn("broken saved row", self.cache.lookup(keys[0])["error"])
        self.assertEqual(len(self.calls()), len(keys) + 1)

    def test_empty_dictionary_is_a_ready_value_not_a_loader(self):
        key = self.key(stage="empty")
        self.cache.lookup(key)
        self.wait_for(lambda: self.cache.lookup(key) is not None)
        self.assertEqual(self.cache.lookup(key), {})
        self.assertEqual(self.calls(), ["row|empty|"])

    def test_worker_exit_surfaces_error_and_next_row_can_restart(self):
        self.assertIn("error", self.value(self.key(stage="crashes")))
        self.assertEqual(self.value(self.key(subject="healthy"))["subject"], "healthy")

    def test_detail_priority_can_displace_full_pending_overview_queue(self):
        self.cache._PENDING_LIMIT = 3
        blocked = self.key(subject="active", stage="blocked")
        self.cache.lookup(blocked)
        self.wait_for(lambda: self.calls())
        summaries = [self.key(subject=f"summary{i}") for i in range(4)]
        for key in summaries:
            self.assertIsNone(self.cache.lookup(key))
        detail = self.key(subject="chosen", mode="mode-a")
        self.assertIsNone(self.cache.lookup(detail))
        # Repeated requests must not move an admitted summary to the back.
        self.assertIsNone(self.cache.lookup(summaries[0]))
        (self.campaign / "release").touch()
        self.value(detail)
        self.value(summaries[0])
        self.value(summaries[1])
        self.assertEqual(self.calls()[:4], ["active|blocked|", "chosen|overview|mode-a",
                                            "summary0|overview|", "summary1|overview|"])
        for key in summaries[2:]:
            self.assertEqual(self.value(key)["subject"], key[1])
        self.assertEqual(len(self.calls()), 6)

    def test_detail_burst_does_not_starve_an_admitted_summary(self):
        self.cache.lookup(self.key(subject="active", stage="blocked"))
        self.wait_for(lambda: self.calls())
        summary = self.key(subject="summary")
        self.cache.lookup(summary)
        for i in range(8):
            self.cache.lookup(self.key(subject="detail", mode=f"mode{i}"))
        (self.campaign / "release").touch()
        self.value(summary)
        calls = self.calls()
        summary_index = calls.index("summary|overview|")
        self.assertGreater(summary_index, 1)
        self.assertLess(summary_index, 9)

    def test_larger_campaign_completes_through_later_polls_without_duplicates(self):
        self.cache._PENDING_LIMIT = 4
        keys = [self.key(subject=f"row{i}") for i in range(37)]
        remaining = set(keys)

        def poll():
            for key in keys:
                value = self.cache.lookup(key)
                if value is not None:
                    self.assertEqual(value["subject"], key[1])
                    remaining.discard(key)
            return not remaining

        self.wait_for(poll)
        self.assertEqual(len(self.calls()), len(keys))
        self.assertEqual(len(set(self.calls())), len(keys))

    def test_independent_lrus_evict_least_recent_values_not_summary_for_detail(self):
        self.cache._SUMMARY_LIMIT = 3
        summaries = [self.key(subject=f"summary{i}") for i in range(4)]
        first = self.value(summaries[0])
        self.value(summaries[1])
        self.value(summaries[2])
        self.assertIs(self.cache.lookup(summaries[0]), first)
        self.value(summaries[3])
        self.assertIsNone(self.cache.lookup(summaries[1]))
        self.value(summaries[1])
        # Summary 0 is now the oldest survivor, but detail churn must not evict it.
        detail_keys = [self.key(mode=f"mode{i}") for i in range(3)]
        detail0 = self.value(detail_keys[0])
        self.value(detail_keys[1])
        self.assertIs(self.cache.lookup(detail_keys[0]), detail0)
        self.value(detail_keys[2])
        self.assertIs(self.cache.lookup(summaries[0]), first)
        self.assertIs(self.cache.lookup(detail_keys[0]), detail0)
        self.assertIsNone(self.cache.lookup(detail_keys[1]))
        self.assertEqual(self.value(detail_keys[1])["cases"], [{"mode": "mode1"}])

    def test_close_cancels_running_work_and_queue_without_waiting_for_gate(self):
        self.cache.lookup(self.key(stage="blocked"))
        self.wait_for(lambda: self.calls())
        for i in range(20):
            self.cache.lookup(self.key(subject=f"queued{i}"))
        started = time.monotonic()
        self.cache.close()
        self.assertLess(time.monotonic() - started, 1)
        self.cache.close()
        self.assertEqual(self.calls(), ["row|blocked|"])
        self.assertIn("error", self.cache.lookup(self.key()))

    def test_scheduler_versions_reject_inflight_stale_results_without_invalidating_siblings(self):
        sibling = self.key(subject='sibling')
        retained = self.value(sibling)
        key = self.key(stage='blocked')
        self.cache.lookup(key, version=('running', 'attempt-A'))
        self.wait_for(lambda: len(self.calls()) == 2)
        self.assertIsNone(self.cache.lookup(key, version=('failed', 'attempt-A')))
        (self.campaign / 'release').touch()
        current = self.wait_for(lambda: self.cache.lookup(key, version=('failed', 'attempt-A')))
        self.assertEqual(current['stage'], 'blocked')
        self.assertEqual(self.calls().count('row|blocked|'), 2)
        self.assertIs(self.cache.lookup(sibling), retained)

    def test_shared_frame_probes_do_not_restat_common_dependencies(self):
        from unittest.mock import patch
        from benchmarks.scripts import experiment_patch_cache as module
        keys = [self.key(subject=f'row{i}') for i in range(8)]
        for key in keys:
            self.value(key)
        probes = {}
        with patch.object(module, '_stamp', wraps=module._stamp) as stamp:
            for key in keys:
                self.assertIsNotNone(self.cache.lookup(key, probes=probes))
            self.assertEqual(stamp.call_count, 2)
        optional = self.campaign / 'optional'
        optional.write_text('new evidence')
        self.assertIsNone(self.cache.lookup(keys[0], probes={}))
        self.assertEqual(self.value(keys[0])['optional'], 'new evidence')

    def test_large_dependency_refresh_reuses_projection_but_not_stale_verdicts(self):
        self.cache._FOREGROUND_PROBES = 1
        self.cache._VALIDATION_INTERVAL = 0.05
        key = self.key()
        first = self.value(key)
        time.sleep(0.06)
        self.assertIsNone(self.cache.lookup(key))
        self.assertIs(self.value(key), first)
        self.assertEqual(len(self.calls()), 1)
        # A settled refresh remains readable on the next consecutive poll.
        self.assertIs(self.cache.lookup(key), first)
        (self.campaign / 'optional').write_text('arrived')
        time.sleep(0.06)
        self.assertIsNone(self.cache.lookup(key))
        self.assertEqual(self.value(key)['optional'], 'arrived')
        self.assertEqual(len(self.calls()), 2)
        current = self.cache.lookup(key)
        self.assertIs(self.cache.lookup(key), current)

    def test_close_before_first_lookup_is_safe(self):
        self.cache.close()
        self.cache.close()
        self.assertIn("error", self.cache.lookup(self.key()))
        self.assertEqual(self.calls(), [])

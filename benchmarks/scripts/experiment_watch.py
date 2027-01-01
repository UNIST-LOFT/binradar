"""Terminal-only view of a pinned experiment. No scheduler or log writes."""

from __future__ import annotations

import curses
import time
from collections.abc import Callable
from contextlib import suppress

from experiment_monitor import _LABELS, _Row, _Snapshot, _columns, _fit, _text


_FILTERS = {"a": "All", "r": "Running", "f": "Failed", "b": "K0 fallback"}
_HELP = "j/k Move  PgUp/Dn  Home/End  a All  r Run  f Fail  b K0  / Find  Space Pause  q Quit"
_SHORT_HELP = "j/k Move  a All  r Run  f Fail  b K0  / Find  Space Pause  q Quit"


class _View:
    def __init__(self) -> None:
        self.mode = "a"
        self.query = ""
        self.edit: str | None = None
        self.paused = False
        self.rows: list[_Row] = []
        self.index = self.top = 0

    def update(self, frame: _Snapshot) -> None:
        # The running-first sort can move a subject between refreshes.
        selected = self.rows[self.index].subject if self.rows else None
        query = (self.query if self.edit is None else self.edit).casefold()
        self.rows = [r for r in frame.rows if (
            self.mode == "a" or self.mode == "r" and r.active
            or self.mode == "f" and r.failures or self.mode == "b" and r.fallback
        ) and (not query or query in r.subject.casefold())]
        self.index = next((i for i, row in enumerate(self.rows) if row.subject == selected),
                          min(self.index, max(0, len(self.rows) - 1)))

    def move(self, delta: int) -> None:
        self.index = max(0, min(len(self.rows) - 1, self.index + delta))

    def key(self, key: str | int, frame: _Snapshot, page: int) -> bool:
        if self.edit is not None:
            if key in ("\n", "\r", curses.KEY_ENTER):
                self.query, self.edit = self.edit, None
            elif key == "\x1b":
                self.edit = None
            elif key in ("\b", "\x7f", curses.KEY_BACKSPACE):
                self.edit = self.edit[:-1]
            elif isinstance(key, str) and key.isprintable():
                self.edit += key
            self.update(frame)
        elif key == "q":
            return False
        elif key == " ":
            self.paused = not self.paused
        elif key == "/":
            self.edit = ""
            self.update(frame)
        elif key in _FILTERS or key == "\x1b":
            if key in ("a", "\x1b"):
                self.mode, self.query = "a", ""
            else:
                self.mode = str(key)
            self.update(frame)
        elif key in ("j", curses.KEY_DOWN):
            self.move(1)
        elif key in ("k", curses.KEY_UP):
            self.move(-1)
        elif key == curses.KEY_NPAGE:
            self.move(page)
        elif key == curses.KEY_PPAGE:
            self.move(-page)
        elif key == curses.KEY_HOME:
            self.move(-len(self.rows))
        elif key == curses.KEY_END:
            self.move(len(self.rows))
        return True


def _colors() -> dict[str, int]:
    colors = {"blocked": curses.A_DIM, "skipped": curses.A_DIM, "cancelled": curses.A_DIM}
    if not curses.has_colors():
        return colors
    background = curses.COLOR_BLACK
    with suppress(curses.error):
        curses.use_default_colors()
        background = -1
    for name, color in (("ok", curses.COLOR_GREEN), ("running", curses.COLOR_CYAN),
                        ("failed", curses.COLOR_RED), ("queued", curses.COLOR_YELLOW)):
        curses.init_pair(color, color, background)
        colors[name] = curses.color_pair(color)
    return colors


def _draw(screen: curses.window, frame: _Snapshot, view: _View, colors: dict[str, int]) -> int:
    height, columns = screen.getmaxyx()
    width = columns - 1  # Leave the lower-right cell unused: curses would scroll.
    labels, subject_width, cell_width = _columns(frame.stages, width - 2)
    page = height - 9
    screen.erase()
    if page < 1 or subject_width < 10:
        screen.addnstr(0, 0, "Resize terminal or q to quit", max(0, width))
        screen.refresh()
        return 1

    def line(y: int, text: str, attr: int = 0) -> None:
        screen.addstr(y, 0, _fit(text, width).rstrip(), attr)

    root = frame.campaign
    scope = ('SAVED GPE' if not frame.stages and any(r.gpe is not None for r in frame.rows)
             else root.parent.parent.parent.name.upper())
    if scope == "BENCHMARKS":
        scope = "COMBINED"
    paused = "PAUSED  " if view.paused else ""
    line(0, f"{paused}{scope}  {frame.status}  {frame.elapsed}  {root.name}", curses.A_BOLD)
    total = len(frame.rows)
    active = sum(r.active for r in frame.rows)
    fallbacks = sum(bool(r.fallback) for r in frame.rows)
    summary = (f"Done {frame.completed}/{total}  Running {active}  Failed {frame.failed}  "
               f"K0* {fallbacks}  Cancelled {frame.cancelled}  Pending {frame.pending}")
    if len(summary) > width:
        summary = (f"Done {frame.completed}/{total}  Run {active}  Fail {frame.failed}  "
                   f"K0* {fallbacks}  Canc {frame.cancelled}")
    line(1, summary)
    # Outcome counts partition subjects; running and fallback are overlapping diagnostics.
    x = count = 0
    for status, number, mark in (("ok", frame.completed, "="), ("failed", frame.failed, "!"),
                                 ("cancelled", frame.cancelled, "-"), ("blocked", frame.pending, ".")):
        count += number
        end = width * count // total
        if end > x:
            screen.addstr(2, x, mark * (end - x), colors.get(status, 0))
        x = end
    first = subject_width + 3
    screen.addstr(3, 2, "SUBJECT", curses.A_BOLD)
    for i, label in enumerate(labels):
        screen.addstr(3, first + i * (cell_width + 1), _fit(label, cell_width), curses.A_BOLD)

    rows = view.rows
    view.top = max(0, view.index - page + 1, min(view.top, view.index, len(rows) - page))
    stop = min(view.top + page, len(rows))
    for index in range(view.top, stop):
        row = rows[index]
        y = 4 + index - view.top
        selected = index == view.index
        marker = "> " if selected else "  "
        screen.addstr(y, 0, marker + _fit(row.subject, subject_width), curses.A_REVERSE if selected else 0)
        for i, cell in enumerate(row.cells):
            status = cell.status
            if status != "failed" and (cell.fallback or cell.phase == "WAIT_LLM"):
                status = "queued"
            screen.addstr(y, first + i * (cell_width + 1), _fit(cell.label(cell_width), cell_width),
                          colors.get(status, 0))

    if not rows:
        line(4, "No matching subjects. Press a to reset.")
    where = f"{view.top + 1}-{stop}/{len(rows)}" if rows else "0/0"
    search = f"  /{view.query}" if view.query else ""
    caption = f"{where}  {_FILTERS[view.mode]}{search}"
    if view.mode != "b":
        caption += "    * K0 fallback"
    legend = "   Q queued   · blocked   - skipped"
    if len(caption + legend) <= width:
        caption += legend
    line(height - 5, caption, curses.A_DIM)
    if rows:
        row = rows[view.index]
        frozen = next((arm.get('frozen_inputs') for arm in (row.gpe or {}).get('named_arms', {}).values()
                       if arm.get('frozen_inputs')), None)
        heading = row.subject
        if frozen:
            cutoff = frozen.get('cutoff_ms')
            heading += (f' | frozen cut_ms={"all" if cutoff is None else cutoff} '
                        f'offered={frozen.get("offered_count", "unknown")} '
                        f'excluded={frozen.get("excluded_count", "unknown")} '
                        f'source={frozen.get("source", "unknown")}')
        line(height - 4, heading, curses.A_BOLD)
        if row.fallback:
            line(height - 3, f"PLAN: K0 FALLBACK: {row.fallback}", colors.get("queued", 0))
        if row.gpe:
            outcomes = [name + ': ' + ', '.join(
                f'{item.get("evidence_stage", "saved")} {item.get("verification_status") if item.get("format") == "gpe-verification-v1" else item.get("synthesis_status") or "unavailable"}'
                for item in arm.get('evidence_rows', [arm]))
                for name, arm in row.gpe.get('named_arms', {}).items()]
            if row.gpe.get('input_mode') == 'collection':
                corpus = row.gpe.get('frozen_corpus') or {}
                outcomes = [f'collection {row.gpe.get("collection_status", "unknown")} · stage status only',
                            f'retained {corpus.get("retained_counts", "unknown")}']
            else:
                for index, (name, arm) in enumerate(row.gpe.get('named_arms', {}).items()):
                    frozen = arm.get('frozen_inputs') or {}
                    if frozen:
                        scope = arm.get('input_scope') or {}
                        system = arm.get('system_scope') or scope.get('system') or {}
                        function = arm.get('function_scope') or scope.get('function') or {}
                        states = system.get('states') or {}
                        timing = arm.get('timing') or {}
                        outcomes[index] += (f' SYSTEM={system.get("total", states.get("usable", "?"))} '
                                            f'excluded={system.get("excluded", "?")} '
                                            f'FUNCTION={function.get("total", function.get("usable", "?"))} '
                                            f'gaps={system.get("gaps", states.get("unavailable", "?"))} '
                                            f'elapsed={timing.get("consumer_elapsed_seconds", "?")} '
                                            f'slot_wait={timing.get("provider_slot_wait_seconds", "?")}')
            line(height - 3, 'GPE ' + ' | '.join(outcomes), curses.A_BOLD)
        phases = [f"{_LABELS.get(stage, stage)}: {cell.label()}"
                  for stage, cell in zip(frame.stages, row.cells) if cell.status == "running"]
        if row.failures:
            line(height - 2, " | ".join(row.failures), colors.get("failed", 0))
        if phases:
            if row.failures:
                # Keep the GPE/plan row intact; diagnostics share their own row.
                line(height - 2, " | ".join([*row.failures, *phases]), colors.get("failed", 0))
            else:
                line(height - 2, "   ".join(phases), colors.get("running", 0))
    help_text = _HELP if width >= len(_HELP) else _SHORT_HELP
    if width < len(help_text):
        help_text = "j/k  a/r/f/b  / Find  Space Pause  q Quit"
    if view.edit is not None:
        help_text = f"Find (Enter/Esc): /{view.edit}_"
    line(height - 1, help_text, curses.A_REVERSE)
    screen.refresh()
    return page


def _watch(screen: curses.window, snapshot: Callable[[], _Snapshot]) -> _Snapshot | None:
    with suppress(curses.error):
        curses.curs_set(0)
    curses.set_escdelay(40)
    colors = _colors()
    view = _View()
    while True:
        frame = snapshot()
        if frame.terminal and not any((row.gpe or {}).get("loading") for row in frame.rows):
            return frame
        view.update(frame)
        deadline = time.monotonic() + 1
        while True:
            page = _draw(screen, frame, view, colors)
            remaining = deadline - time.monotonic()
            if not view.paused and remaining <= 0:
                break
            screen.timeout(-1 if view.paused else int(remaining * 1000) + 1)
            try:
                key = screen.get_wch()
            except curses.error:  # Timed out waiting for keyboard input.
                continue
            was_paused = view.paused
            if not view.key(key, frame, page):
                return None
            if was_paused and not view.paused:
                break


def interactive(snapshot: Callable[[], _Snapshot]) -> int:
    """Restore the shell before reporting completion or propagating errors."""
    final = curses.wrapper(_watch, snapshot)
    if final is not None:
        if any(row.gpe is not None for row in final.rows):
            print(_text(final))
        else:
            print(f"{final.status} | completed {final.completed}/{len(final.rows)} | failed {final.failed}"
                  f" | cancelled {final.cancelled} | {final.campaign.name}")
    return 0

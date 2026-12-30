#!/usr/bin/env python3
"""Child caps share the native attempt budget, not Python's response grace.

A configured child cap may reach the full native attempt budget; larger caps
are clamped. A positive phase budget caps children; the runtime independently
bounds response waiting by the remaining phase deadline.
"""

import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from types import SimpleNamespace

import pytest


from binradar import cli as binradar
from binradar import binradar_artifacts
from binradar import binradar_config
from test_binradar_e9_metadata import _write_bound_identity_artifacts


def _executor(
        tmp_path, timeout=21600,
        cap=binradar_config.FORKSERVER_CHILD_TIMEOUT_DEFAULT):
    _write_bound_identity_artifacts(tmp_path, "bin")
    executor = binradar.BinRadarExecutor.__new__(binradar.BinRadarExecutor)
    executor.workdir = str(tmp_path)
    executor.binary = "bin"
    executor.test_cmd = "@@"
    executor.patch_loc = "0x401000"
    executor.timeout = timeout
    executor.forkserver_child_timeout = cap
    executor.probe_result = SimpleNamespace(patch_func_hit_cnt=1)
    executor.filter_result = [1, 2, 3]
    executor.reverse_directed = False
    executor.config = {
        "BRPATCHED_E9_EXCLUDE_RANGES": "0x70000000-0x70001000",
    }
    executor.brpatched_total_patches = len(executor.filter_result)
    executor.outdir = str(tmp_path)
    executor.artifacts = binradar_artifacts.ArtifactSet(
        str(tmp_path), "bin", "", 0, executor.brpatched_total_patches)
    return executor


def _phase_env(executor, mode, run_dir):
    artifact = None
    if mode == "binradar":
        artifact = executor.artifacts.select_tracer(executor.filter_result)
    return executor._phase_environment(mode, str(run_dir), artifact)


@pytest.mark.parametrize("mode", ["binradar", "directed"])
@pytest.mark.parametrize("timeout", [0, -1, 21600])
@pytest.mark.parametrize("cap,expected", [
    (600, 600), (1500, 1500), (1700, 1700), (1800, 1800), (2400, 1800),
])
def test_child_cap_does_not_shrink_or_exceed_native_attempt_budget(
        tmp_path, mode, timeout, cap, expected):
    executor = _executor(tmp_path, timeout=timeout, cap=cap)
    env = _phase_env(executor, mode, tmp_path)
    assert int(env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]) == expected
    assert env["BINRADAR_FORKSERVER_ITERATION_TIMEOUT"] == "1800"


def test_reverse_directed_is_enabled_only_for_directed_mode(tmp_path):
    executor = _executor(tmp_path)
    executor.reverse_directed = True
    assert _phase_env(executor, "directed", tmp_path)["BINRADAR_REVERSE_DIRECTED"] == "1"
    for mode in ("fuzzolic", "binradar"):
        assert _phase_env(executor, mode, tmp_path)["BINRADAR_REVERSE_DIRECTED"] == "0"


@pytest.mark.parametrize("mode", ["binradar", "directed"])
@pytest.mark.parametrize("cap,expected", [(300, 300), (900, 600), (2400, 600)])
def test_positive_phase_budget_bounds_children(
        tmp_path, mode, cap, expected):
    executor = _executor(tmp_path, timeout=600, cap=cap)
    env = _phase_env(executor, mode, tmp_path)
    assert int(env["BINRADAR_FORKSERVER_CHILD_TIMEOUT"]) == expected


@pytest.mark.parametrize("cap", [0, -1])
def test_non_positive_cap_is_rejected_at_phase_start(tmp_path, cap):
    executor = _executor(tmp_path, cap=cap)
    with pytest.raises(RuntimeError, match="must be positive"):
        _phase_env(executor, "binradar", tmp_path)


@pytest.mark.parametrize("cap", [0, -1])
def test_non_positive_cap_is_rejected_by_cli_type(cap):
    with pytest.raises(argparse.ArgumentTypeError, match="positive integer"):
        binradar.positive_int(str(cap))


def test_fuzzolic_mode_does_not_enable_forkserver(tmp_path):
    executor = _executor(tmp_path)
    env = _phase_env(executor, "fuzzolic", tmp_path)
    assert env["BINRADAR_FORKSERVER_ENABLE"] == "0"
    assert "BINRADAR_FORKSERVER_CHILD_TIMEOUT" not in env


@pytest.mark.parametrize("value", ["0", "-1", "2.5", "nan", "inf", "invalid", "2147483648"])
def test_replay_cap_rejects_invalid_values_before_preparation(tmp_path, value):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"),
        "BINRADAR_TIMEOUT": "3600", "BINARY": "bin", "POC_INPUT": "poc",
        "TEST_CMD": "@@", "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "1",
        "BINRADAR_REPLAY_CHILD_TIMEOUT": value,
    }
    with pytest.raises(ValueError, match="BINRADAR_REPLAY_CHILD_TIMEOUT"):
        binradar_config.RunConfig.from_environment(str(tmp_path), env)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("value,expected", [(None, "60"), ("2", "2"), ("2147483647", "2147483647")])
def test_replay_cap_is_resolved_separately_from_generation(tmp_path, value, expected):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"),
        "BINRADAR_TIMEOUT": "3600", "BINARY": "bin", "POC_INPUT": "poc",
        "TEST_CMD": "@@", "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "900",
    }
    if value is not None:
        env["BINRADAR_REPLAY_CHILD_TIMEOUT"] = value
    config = binradar_config.RunConfig.from_environment(str(tmp_path), env)
    base = binradar_config.build_base_environment(config, "unused-plt")
    phase = binradar_config.PhaseEnvironmentConfig(
        timeout=3600, forkserver_child_timeout=900,
        reverse_directed=False, active_patch_count=1)
    for mode in ("binradar", "directed", "fuzzolic"):
        resolved = binradar_config.build_phase_environment(
            mode, str(tmp_path), base, phase,
            inherited_environment={"BINRADAR_REPLAY_CHILD_TIMEOUT": "999"})
        if mode == "binradar":
            assert resolved["BINRADAR_REPLAY_CHILD_TIMEOUT"] == expected
            assert resolved["BINRADAR_FORKSERVER_CHILD_TIMEOUT"] == "900"
        else:
            assert "BINRADAR_REPLAY_CHILD_TIMEOUT" not in resolved
    worker = binradar_config.build_worker_environment(config, base)
    assert "BINRADAR_REPLAY_CHILD_TIMEOUT" not in worker


@pytest.mark.parametrize("generation,resident,cap,timeout,baseline,child", [
    (False, False, None, 3600, None, 900),
    (True, False, None, 3600, 900, 60),
    (True, True, None, 0, 900, 60),
    (True, False, None, 300, 300, 60),
    (True, True, None, 42, 42, 42),
    (True, False, 900, 3600, 900, 900),
    (True, True, 60, 3600, 60, 60),
    (True, True, 17, 3600, 17, 17),
    (True, False, 2400, 3600, 1800, 1800),
])
def test_generation_child_cap_is_separate_from_case_and_probe(
        tmp_path, generation, resident, cap, timeout, baseline, child):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path / "out"), "BINRADAR_TIMEOUT": str(timeout),
        "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@",
        "PATCH_LOC": "0x1234", "TOTAL_PATCHES": "0",
        "BINRADAR_GENERATE_BINRADAR": str(int(generation)),
        "BINRADAR_PATCH_KIND": "generic-erm",
        "BINRADAR_REPLAY_SERVER": str(int(resident)),
        "BINRADAR_REPLAY_CHILD_TIMEOUT": "13",
    }
    if cap is not None:
        env["BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"] = str(cap)
    config = binradar_config.RunConfig.from_environment(str(tmp_path), env)
    key = "BINRADAR_FORKSERVER_BASELINE_TIMEOUT"
    base = binradar_config.build_base_environment(config, "unused-plt")
    settings = binradar_config.PhaseEnvironmentConfig(
        timeout=config.timeout, forkserver_child_timeout=config.forkserver_child_timeout,
        reverse_directed=False, active_patch_count=0, cache_enabled=generation)
    phase = binradar_config.build_phase_environment(
        "binradar", str(tmp_path), base, settings, inherited_environment={key: "7"})
    assert phase.get(key) == (str(baseline) if generation else None)
    assert key not in binradar_config.build_worker_environment(config, base)
    for mode in ("directed", "fuzzolic"):
        assert key not in binradar_config.build_phase_environment(
            mode, str(tmp_path), base, settings, inherited_environment={key: "7"})
    assert phase["BINRADAR_FORKSERVER_CHILD_TIMEOUT"] == str(child)
    assert phase["BINRADAR_FORKSERVER_ITERATION_TIMEOUT"] == "1800"
    assert phase["BINRADAR_REPLAY_CHILD_TIMEOUT"] == "13"
    assert phase["BINRADAR_PROBE_TRACER_TIMEOUT"] == "900"
    assert phase["BINRADAR_SYMBOLIC_DEADLINE_MS"] == "0"


@pytest.mark.parametrize("cap,remaining,expected", [
    (None, 3600, 900), (None, 123, 123), (47, 3600, 47), (2400, 3600, 1800),
])
def test_generation_preflight_bounds_original_and_cached_baselines(
        tmp_path, monkeypatch, cap, remaining, expected):
    _write_bound_identity_artifacts(tmp_path, "bin")
    (tmp_path / "plt_info.txt").touch()
    env = {
        "BINRADAR_OUTDIR": str(tmp_path), "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin", "POC_INPUT": "poc", "TEST_CMD": "@@",
        "PATCH_LOC": "0x401000", "BINRADAR_GENERATE_BINRADAR": "1",
        "BINRADAR_PATCH_KIND": "generic-erm",
        "BRCACHED_E9_EXCLUDE_RANGES": "0x70000000-0x70001000",
    }
    if cap is not None:
        env["BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP"] = str(cap)
    executor = binradar.BinRadarExecutor.from_env(str(tmp_path), env)
    executor.run_dir = str(tmp_path)
    executor.probe_result = SimpleNamespace(
        tracer_fault_reference=None, memcheck_policy=binradar.binradar_verifier.MEMCHECK_POLICY)
    artifact = binradar_artifacts.ArtifactSelection(
        executor.artifacts.cached, "brcached", True, True, "patch zero")
    phase = executor._phase_environment("binradar", str(tmp_path), artifact)
    launches = []

    def launch(workdir, binary, environment, test_cmd, testcase, timeout, stderr_path):
        launches.append((binary, timeout))
        return None

    monkeypatch.setattr(binradar.binradar_baseline, "_run_tracer", launch)
    deadline = SimpleNamespace(remaining=lambda limit: min(limit, remaining), expires_at=None)
    executor._validate_baseline(artifact.path, executor.resolved_poc_input(), phase, deadline)
    assert launches == [(executor.artifacts.original, expected), (artifact.path, expected)]


def test_from_env_reads_the_cap_env_key(tmp_path):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path),
        "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin",
        "POC_INPUT": "poc",
        "TEST_CMD": "./bin @@",
        "PATCH_LOC": "0x1234",
        "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": "600",
    }
    executor = binradar.BinRadarExecutor.from_env(str(tmp_path), env)
    assert executor.forkserver_child_timeout == 600


@pytest.mark.parametrize("cap", [0, -1])
def test_from_env_rejects_non_positive_cap(tmp_path, cap):
    env = {
        "BINRADAR_OUTDIR": str(tmp_path),
        "BINRADAR_TIMEOUT": "3600",
        "BINARY": "bin",
        "POC_INPUT": "poc",
        "TEST_CMD": "./bin @@",
        "PATCH_LOC": "0x1234",
        "TOTAL_PATCHES": "1",
        "BINRADAR_FORKSERVER_CHILD_TIMEOUT_CAP": str(cap),
    }
    with pytest.raises(ValueError, match="must be positive"):
        binradar.BinRadarExecutor.from_env(str(tmp_path), env)


# Link the production wait and real cache drains. Wrappers inject syscall
# failures and release a pipe-blocked child only after waitpid missed its exit.
# No wall-clock speed threshold is used by the regressions.
_NATIVE_WAIT = r'''
#include "binradar-forkserver.h"
#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static const char *mode;
static int blocked_pidfd_errno, opened_pidfd = -1;
static int release_fd, cancel_write_fd, polls, cpu_logs, salvages;
static bool interrupted_waitpid, interrupted_wait4, saw_pidfd, released;
static bool attempted_pidfd;
static BinradarForkserverDriver *active_driver;
static uint32_t request_id = 42;

long __real_syscall(long number, ...);
pid_t __real_waitpid(pid_t pid, int *status, int options);
pid_t __real_wait4(pid_t pid, int *status, int options, struct rusage *usage);
int __real_poll(struct pollfd *fds, nfds_t count, int timeout);

void log_msg(const char *format, ...)
{
    if (strstr(format, "[child-cpu]")) cpu_logs++;
}

long __wrap_syscall(long number, ...)
{
#ifdef SYS_pidfd_open
    assert(number == SYS_pidfd_open);
#endif
    attempted_pidfd = true;
    va_list args;
    va_start(args, number);
    pid_t pid = va_arg(args, int);
    int flags = va_arg(args, int);
    va_end(args);
    if (blocked_pidfd_errno) {
        errno = blocked_pidfd_errno;
        return -1;
    }
    opened_pidfd = __real_syscall(number, pid, flags);
    if (opened_pidfd >= 0)
        assert(fcntl(opened_pidfd, F_GETFD) & FD_CLOEXEC);
    return opened_pidfd;
}

pid_t __wrap_waitpid(pid_t pid, int *status, int options)
{
    if (!strcmp(mode, "wait-error")) {
        errno = EIO;
        return -1;
    }
    if (!interrupted_waitpid && strcmp(mode, "cancel") &&
        strcmp(mode, "directed-cancel")) {
        interrupted_waitpid = true;
        errno = EINTR;
        return -1;
    }
    return __real_waitpid(pid, status, options);
}

pid_t __wrap_wait4(pid_t pid, int *status, int options, struct rusage *usage)
{
    if (!interrupted_wait4) {
        interrupted_wait4 = true;
        errno = EINTR;
        return -1;
    }
    return __real_wait4(pid, status, options, usage);
}

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    polls++;
    bool saw_cancel = active_driver->cancel_fd < 0;
    for (nfds_t i = 0; i < count; i++) {
        if (opened_pidfd >= 0 && fds[i].fd == opened_pidfd) saw_pidfd = true;
        if (fds[i].fd == active_driver->cancel_fd) saw_cancel = true;
    }
    assert(saw_cancel);
    if (strstr(mode, "timeout")) {
        assert(timeout >= 0 && timeout <= 1);
    } else if (opened_pidfd >= 0) {
        assert(timeout == -1);
    } else {
        assert(timeout >= 0 && timeout <= 50);
    }
    if (!strcmp(mode, "poll-error")) {
        errno = EIO;
        return -1;
    }
    if (!strcmp(mode, "poll-invalid")) {
        for (nfds_t i = 0; i < count; i++) {
            fds[i].revents = fds[i].fd == active_driver->cancel_fd ? POLLNVAL : 0;
        }
        return 1;
    }
    if (!strcmp(mode, "poll-eintr") && polls == 1) {
        errno = EINTR;
        return -1;
    }
    if (!strcmp(mode, "cancel") || !strcmp(mode, "directed-cancel")) {
        if (polls == 1) {
            assert(active_driver->cancel_bytes_used == 0); /* stale consumed */
        } else if (polls == 2) {
            assert(active_driver->cancel_bytes_used == 2);
            assert(write(cancel_write_fd, (char *)&request_id + 2, 2) == 2);
        }
    } else if (!released &&
               (!strcmp(mode, "ordinary") || !strcmp(mode, "directed") ||
                !strcmp(mode, "poll-eintr") || !strcmp(mode, "drain") ||
                !strcmp(mode, "benchmark"))) {
        assert(write(release_fd, "x", 1) == 1);
        released = true;
    }
    return __real_poll(fds, count, timeout);
}

static bool salvage(void *opaque, uint32_t *status)
{
    assert(opaque == &request_id);
    assert(WIFSIGNALED(*status) && WTERMSIG(*status) == SIGKILL);
    salvages++;
    return false;
}

static void child_signal(int number)
{
    (void)number;
}

static int fd_count(void)
{
    DIR *directory = opendir("/proc/self/fd");
    assert(directory);
    int count = 0;
    while (readdir(directory)) count++;
    closedir(directory);
    return count;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    mode = argv[1];
    bool no_cache = !strcmp(mode, "directed") || !strcmp(mode, "benchmark") ||
                    !strcmp(mode, "directed-cancel");
    bool success = !strcmp(mode, "directed") || !strcmp(mode, "benchmark") ||
                   !strcmp(mode, "ordinary") || !strcmp(mode, "poll-eintr") ||
                   !strcmp(mode, "drain");
    if (!strcmp(argv[2], "enosys")) blocked_pidfd_errno = ENOSYS;
    if (!strcmp(argv[2], "eperm")) blocked_pidfd_errno = EPERM;
    if (!strcmp(argv[2], "emfile")) blocked_pidfd_errno = EMFILE;
    if (!strcmp(argv[2], "eintr")) blocked_pidfd_errno = EINTR;
    unsetenv("BINRADAR_FORKSERVER_CHILD_TIMEOUT");
    int release[2], cancel[2], patch[2], capture[2];
    assert(pipe(release) == 0 && pipe(cancel) == 0);
    assert(pipe(patch) == 0 && pipe(capture) == 0);
    release_fd = release[1];
    cancel_write_fd = cancel[1];
    BinradarForkserverDriver driver = {
        .cancel_fd = !strcmp(mode, "directed") || !strcmp(mode, "benchmark")
            ? -1 : cancel[0],
        .request_id = request_id,
        .attempt_deadline_us = -1,
    };
    active_driver = &driver;
    assert(fcntl(cancel[0], F_SETFL, O_NONBLOCK) == 0);
    if (!strcmp(mode, "cancel") || !strcmp(mode, "directed-cancel")) {
        uint32_t stale = request_id - 1;
        assert(write(cancel[1], &stale, sizeof(stale)) == sizeof(stale));
        assert(write(cancel[1], &request_id, 2) == 2);
    } else if (!strcmp(mode, "cancel-eof")) {
        close(cancel[1]);
    }
    if (strstr(mode, "timeout")) {
        driver.replay_case = true;
        driver.replay_child_timeout_ms = !strcmp(mode, "child-timeout") ? 1 : 60000;
        if (!strcmp(mode, "both-timeout")) driver.replay_child_timeout_ms = 0;
    }
    BinradarManager cache = {
        .patch_fd_r = !strcmp(mode, "setup-error") ? -1 : patch[0],
        .cache_fd_r = capture[0],
        .patch_cnt = 1,
        .cache_bytes = g_byte_array_new(),
        .patch_result_parser = sbsv_parser_new(SBSV_PARSER_DEFAULT),
    };
    sbsv_parser_add_schema(cache.patch_result_parser,
                           "[patch] [id: int] [br: int] [v: int]");
    assert(write(patch[1], "p", 1) == 1);
    assert(write(capture[1], "capture", 7) == 7);
    struct sigaction action = {.sa_handler = child_signal, .sa_flags = SA_RESTART};
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGUSR1);
    assert(sigaction(SIGCHLD, &action, NULL) == 0);
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGCHLD);
    assert(sigprocmask(SIG_BLOCK, &blocked, NULL) == 0);
    struct sigaction before_action, after_action;
    sigset_t before_mask, after_mask;
    assert(sigaction(SIGCHLD, NULL, &before_action) == 0);
    assert(sigprocmask(SIG_SETMASK, NULL, &before_mask) == 0);
    pid_t parent = getpid();
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        assert(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
        if (getppid() != parent) _exit(9);
        char byte;
        if (read(release[0], &byte, 1) != 1) _exit(8);
        if (!strcmp(mode, "drain")) {
            char bytes[4096];
            memset(bytes, '\n', sizeof(bytes));
            for (int i = 0; i < 16; i++) {
                assert(binradar_forkserver_write_exact(patch[1], bytes, sizeof(bytes)) == 0);
                assert(binradar_forkserver_write_exact(capture[1], bytes, sizeof(bytes)) == 0);
            }
        }
        _exit(7);
    }
    int before_fds = fd_count();
    if (!strcmp(mode, "attempt-timeout"))
        driver.attempt_deadline_us = g_get_monotonic_time() + 1000;
    if (!strcmp(mode, "both-timeout"))
        driver.attempt_deadline_us = g_get_monotonic_time() - 1;
    uint32_t status = 0;
    int64_t wait_start = g_get_monotonic_time();
    int result = binradar_forkserver_wait_child(
        &driver, child, no_cache ? NULL : &cache, &status, salvage, &request_id);
    int wait_errno = errno;
    int64_t elapsed_us = g_get_monotonic_time() - wait_start;
    assert(fd_count() == before_fds);
    if (opened_pidfd >= 0) {
        assert(fcntl(opened_pidfd, F_GETFD) == -1 && errno == EBADF);
    }
    int ignored;
    assert(__real_waitpid(child, &ignored, WNOHANG) == -1 && errno == ECHILD);
    assert(sigaction(SIGCHLD, NULL, &after_action) == 0);
    assert(sigprocmask(SIG_SETMASK, NULL, &after_mask) == 0);
    assert(before_action.sa_handler == after_action.sa_handler);
    assert(before_action.sa_flags == after_action.sa_flags);
    for (int signal_number = 1; signal_number < NSIG; signal_number++) {
        assert(sigismember(&before_mask, signal_number) ==
               sigismember(&after_mask, signal_number));
        assert(sigismember(&before_action.sa_mask, signal_number) ==
               sigismember(&after_action.sa_mask, signal_number));
    }
    if (success) {
        assert(result == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 7);
    } else if (!strcmp(mode, "cancel") || !strcmp(mode, "directed-cancel")) {
        assert(result == 3 && driver.cancel_requested);
        assert(driver.cancel_bytes_used == 0 && polls == 2);
    } else if (strstr(mode, "timeout")) {
        assert(result == (!strcmp(mode, "child-timeout") ? 1 : 2));
        assert(cpu_logs == 1 && salvages == 1);
    } else {
        assert(result == -1);
        if (!strcmp(mode, "poll-error") || !strcmp(mode, "wait-error"))
            assert(wait_errno == EIO);
        if (!strcmp(mode, "setup-error") || !strcmp(mode, "poll-invalid"))
            assert(wait_errno == EBADF);
        if (!strcmp(mode, "cancel-eof")) assert(wait_errno == EPIPE);
    }
    if (!strstr(mode, "timeout")) assert(cpu_logs == 0 && salvages == 0);
    if (!no_cache) {
        assert(cache.cache_bytes->len == 7 + (!strcmp(mode, "drain") ? 65536 : 0));
        assert(!memcmp(cache.cache_bytes->data, "capture", 7));
        if (!strcmp(mode, "drain")) {
            for (guint i = 7; i < cache.cache_bytes->len; i++)
                assert(cache.cache_bytes->data[i] == '\n');
            assert(cache.line_idx == 0);
        }
        if (strcmp(mode, "setup-error")) {
            char byte;
            assert(read(patch[0], &byte, 1) == -1 && errno == EAGAIN);
        }
    }
    g_byte_array_unref(cache.cache_bytes);
    sbsv_parser_free(cache.patch_result_parser);
#if defined(SYS_pidfd_open) || \
    (defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__))
    /* A runtime refusal may skip native coverage; an omitted syscall may not. */
    if (strcmp(mode, "setup-error")) assert(attempted_pidfd);
#endif
    if (!strcmp(argv[2], "native") && opened_pidfd < 0 && success) return 77;
    if (opened_pidfd >= 0 && polls) assert(saw_pidfd);
    if (!strcmp(mode, "benchmark")) printf("%lld\n", (long long)elapsed_us);
    return 0;
}
'''


@pytest.fixture(scope="module")
def native_child_wait(tmp_path_factory):
    root = Path(__file__).resolve().parents[1]
    build = root / "tracer" / "build"
    compiler = shlex.split(os.environ.get("CC", "cc"))
    if not (build / "config-host.h").is_file() or not shutil.which(compiler[0]):
        pytest.skip("configured native tracer and C compiler required")
    harness_dir = root / "tracer" / "tests" / "osprey"
    flags = subprocess.check_output([
        "make", "--no-print-directory", "-s", "--eval",
        "child-wait-flags: ; @echo $(UNIT_CFLAGS)", "child-wait-flags",
    ], cwd=harness_dir, text=True)
    work = tmp_path_factory.mktemp("native-child-wait")
    source = work / "wait.c"
    source.write_text(_NATIVE_WAIT)
    binary = work / "wait"
    subprocess.run([
        *compiler, *shlex.split(flags), "-ffunction-sections", "-fdata-sections",
        "-Wl,--gc-sections", "-Wl,--wrap=syscall", "-Wl,--wrap=waitpid",
        "-Wl,--wrap=wait4", "-Wl,--wrap=poll", str(source),
        str(root / "tracer" / "linux-user" / "binradar-forkserver.c"),
        str(root / "tracer" / "linux-user" / "binradar-cache.c"),
        str(root / "tracer" / "linux-user" / "binradar-gpe.c"),
        str(root / "tracer" / "linux-user" / "sbsv.c"),
        str(root / "tracer" / "linux-user" / "sbsv_parser.c"),
        "-lglib-2.0", "-lm", "-lz", "-o", str(binary),
    ], cwd=harness_dir, check=True, text=True, timeout=30)
    return binary


@pytest.mark.parametrize("backend", ["native", "enosys", "eperm", "emfile", "eintr"])
@pytest.mark.parametrize("mode", [
    "ordinary", "directed", "drain", "cancel", "directed-cancel",
    "child-timeout", "attempt-timeout",
    "both-timeout", "poll-eintr", "poll-error", "poll-invalid", "wait-error",
    "setup-error", "cancel-eof",
])
def test_native_child_wait_reaps_and_drains(native_child_wait, mode, backend):
    result = subprocess.run(
        [str(native_child_wait), mode, backend], capture_output=True,
        text=True, timeout=3)
    if result.returncode == 77:
        pytest.skip("pidfd_open unavailable or blocked on this host")
    assert result.returncode == 0, result.stderr



"""Exercise the real solver with harmless bounded SysV transport records."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

from binradar import binradar_runtime


@pytest.fixture(scope="module")
def collection_producer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("collection-producer")
    source = directory / "producer.c"
    source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <unistd.h>
#include "tracer/tcg/symbolic/symbolic-struct.h"

static void *attach(const char *name, size_t size)
{
    key_t key = strtoul(getenv(name), NULL, 16);
    int id;
    while ((id = shmget(key, size, 0600)) < 0) usleep(1000);
    void *value = shmat(id, NULL, 0);
    if (value == (void *)-1) _exit(3);
    return value;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    alarm(20);
    Expr *expressions = attach("EXPR_POOL_SHM_KEY",
                               sizeof(Expr) * EXPR_POOL_CAPACITY);
    Query *queries = attach("QUERY_SHM_KEY", sizeof(Query) * EXPR_QUERY_CAPACITY);
    while (__atomic_load_n(&queries[0].query, __ATOMIC_ACQUIRE) !=
           (void *)SHM_READY) usleep(1000);
    Expr *remote = (Expr *)EXPR_POOL_ADDR;
    expressions[0] = (Expr){.opkind = IS_SYMBOLIC,
        .op1 = EXPR_CONST_OP(0), .op2 = EXPR_CONST_OP(1),
        .op3 = EXPR_CONST_OP('A'), .op1_is_const = 1,
        .op2_is_const = 1, .op3_is_const = 1};
    expressions[1] = (Expr){.opkind = EQ, .op1 = remote,
        .op2 = EXPR_CONST_OP('A'), .op3 = EXPR_CONST_OP(1),
        .op2_is_const = 1, .op3_is_const = 1};
    queries[1] = (Query){.query = remote + 1, .address = 0x401000,
                         .args8 = {.arg0 = 1, .arg1 = 0}};
    Query terminal = {.query = FINAL_QUERY, .address = 2 * sizeof(Expr),
                       .args64 = SYMBOLIC_COLLECTION_COMPLETE};
    if (!strcmp(argv[1], "expr-capacity")) {
        terminal.query = FINAL_QUERY_CAPACITY;
        terminal.address = EXPR_POOL_CAPACITY * sizeof(Expr);
        terminal.args64 = SYMBOLIC_COLLECTION_EXPR_CAPACITY;
    } else if (!strcmp(argv[1], "invalid-reason")) {
        terminal.query = FINAL_QUERY_CAPACITY;
        terminal.args64 = 99;
    } else if (!strcmp(argv[1], "short-query-capacity")) {
        terminal.query = FINAL_QUERY_CAPACITY;
        terminal.args64 = SYMBOLIC_COLLECTION_QUERY_CAPACITY;
    } else if (!strcmp(argv[1], "invalid-expression")) {
        queries[1].query = remote + EXPR_POOL_CAPACITY;
    } else if (!strcmp(argv[1], "unknown")) {
        memset(&terminal, 0, sizeof(terminal));
    }
    queries[2] = terminal;
    if (!strcmp(argv[1], "two-branches")) {
        expressions[2] = expressions[0];
        expressions[2].op1 = EXPR_CONST_OP(1);
        expressions[2].op3 = EXPR_CONST_OP('B');
        expressions[3] = expressions[1];
        expressions[3].op1 = remote + 2;
        expressions[3].op2 = EXPR_CONST_OP('B');
        queries[2] = queries[1];
        queries[2].query = remote + 3;
        queries[2].address += 16;
        terminal.address = 4 * sizeof(Expr);
        queries[3] = terminal;
    }
    if (!strncmp(argv[1], "prefix-", 7)) {
        const char *kind = argv[1] + 7;
        expressions[2] = expressions[0];
        expressions[2].op1 = EXPR_CONST_OP(1);
        expressions[2].op3 = EXPR_CONST_OP('B');
        /* Negating the last branch requires equal bytes. Constraints on the
         * first byte must force the second to become A, not the reverse. */
        expressions[3] = (Expr){.opkind = NE, .op1 = remote, .op2 = remote + 2,
            .op3 = EXPR_CONST_OP(1), .op3_is_const = 1};
        queries[2] = (Query){.query = remote + 3, .address = 0x401010,
                             .args8 = {.arg0 = 1}};
        expressions[4] = (Expr){.opkind = IS_CONST, .op1 = EXPR_CONST_OP('A')};
        expressions[5] = (Expr){.opkind = ZEXT, .op1 = remote, .op2 = EXPR_CONST_OP(8)};
        Expr *q = &expressions[1];
        q->opkind = MODEL;
        queries[1].model = MODEL_ATOI;
        if (!strcmp(kind, "numeric") || !strcmp(kind, "strlen")) {
            if (!strcmp(kind, "numeric")) {
                q->op3 = EXPR_CONST_OP(PACK_1(1, 10));
            } else {
                queries[1].model = MODEL_STRLEN;
                q->op2 = EXPR_CONST_OP(PACK_1(1, 1)); /* bounded, no NUL */
            }
            expressions[3] = (Expr){.opkind = EQ, .op1 = remote + 2,
                .op2 = EXPR_CONST_OP('B'), .op3 = EXPR_CONST_OP(1),
                .op2_is_const = 1, .op3_is_const = 1};
        } else if (!strcmp(kind, "memcmp") || !strcmp(kind, "strcmp")) {
            queries[1].model = !strcmp(kind, "memcmp") ? MODEL_MEMCMP : MODEL_STRCMP;
            q->op2 = remote + 4;
            q->op2_is_const = 0;
            q->op3 = EXPR_CONST_OP(PACK_2(PACK_1(0, 1), 1));
        } else if (!strcmp(kind, "memchr")) {
            queries[1].model = MODEL_MEMCHR;
            q->op2 = EXPR_CONST_OP(PACK_2(PACK_1(1, 1), 'A'));
        } else if (!strcmp(kind, "slice")) {
            queries[1].query = remote + 6;
            expressions[6] = (Expr){.opkind = MEMORY_INPUT_SLICE_ACCESS,
                .op1 = remote + 5, .op2 = EXPR_CONST_OP('A'), .op3 = EXPR_CONST_OP(MAX_INPUT_SIZE)};
            expressions[7] = (Expr){.opkind = IS_SYMBOLIC,
                .op1 = EXPR_CONST_OP(MAX_INPUT_SIZE), .op2 = EXPR_CONST_OP(1)};
            expressions[8] = (Expr){.opkind = INPUT_SLICE, .op1 = EXPR_CONST_OP('A'),
                .op2 = EXPR_CONST_OP('B'), .op3 = EXPR_CONST_OP(0)};
        } else {
            if (!strcmp(kind, "load")) q->opkind = SYMBOLIC_LOAD;
            else if (!strcmp(kind, "store")) q->opkind = SYMBOLIC_STORE;
            else if (!strcmp(kind, "concrete")) q->opkind = BINRADAR_CONCRETIZATION;
            else return 4;
            q->op1 = remote + 5;
        }
        terminal.address = 9 * sizeof(Expr);
        queries[3] = terminal;
    }
    if (!strcmp(argv[1], "unterminated")) {
        for (size_t i = 2; i < EXPR_QUERY_CAPACITY; ++i)
            queries[i] = queries[1];
    }
    __atomic_store_n(&queries[0].query, SHM_DONE, __ATOMIC_RELEASE);
    shmdt(expressions);
    shmdt(queries);
    return 0;
}
''', encoding="ascii")
    producer = directory / "producer"
    subprocess.run(["cc", "-std=gnu11", "-O2", "-DNDEBUG", "-I", str(ROOT),
                    str(source), "-o", str(producer)], check=True,
                   capture_output=True)
    return producer


@pytest.mark.parametrize("mode,engine,boundary,window", [
    ("original", "smt", "expr-capacity", None),
    ("reverse", "smt", "expr-capacity", None),
    ("binradar", "smt", "expr-capacity", None),
    ("original", "fuzzy", "expr-capacity", None),
    ("original", "smt", "complete", None),
    ("original", "smt", "unknown", None),
    ("original", "smt", "invalid-reason", None),
    ("original", "smt", "short-query-capacity", None),
    ("original", "smt", "invalid-expression", None),
    ("original", "smt", "unterminated", None),
    ("binradar", "smt", "complete", (0, 0)),
    ("binradar", "smt", "complete", (0, -1)),
    ("binradar", "smt", "complete", (1, 0)),
    ("binradar", "smt", "two-branches", (1, 1)),
    ("binradar", "fuzzy", "two-branches", (1, 1)),
    ("binradar", "smt", "two-branches", (2, 1)),
    ("reverse", "smt", "two-branches", (2, 1)),
    ("original", "smt", "two-branches", (2, 1)),
    ("binradar", "smt", "two-branches", "missing"),
    ("binradar", "smt", "two-branches", "malformed"),
    ("binradar", "smt", "two-branches", (2, 0)),
    ("binradar", "smt", "two-branches", (0, 2)),
    ("binradar", "smt", "prefix-numeric", (0, 0)),
    ("binradar", "smt", "prefix-numeric", (0, 1)),
    ("binradar", "fuzzy", "prefix-numeric", (0, 1)),
    ("reverse", "smt", "prefix-numeric", "malformed"),
    *[("binradar", engine, "prefix-" + kind, (1, 1))
      for engine in ("smt", "fuzzy")
      for kind in ("numeric", "strlen", "memcmp", "strcmp", "memchr",
                   "load", "store", "concrete", "slice")],
    *[("binradar", "smt", "prefix-" + kind, (2, 1))
      for kind in ("numeric", "strlen", "memcmp", "memchr", "slice")],
])
def test_solver_retains_only_bounded_prefix(
        tmp_path, collection_producer, mode, engine, boundary, window):
    binary = ROOT / "solver" / "build" / f"solver-{engine}"
    if not binary.is_file():
        pytest.skip("built solver required for transport integration")
    env = os.environ.copy()
    env.update({"BINRADAR_FORKSERVER_ENABLE": "0" if mode == "original" else "1",
                "BINRADAR_REVERSE_DIRECTED": "1" if mode == "reverse" else "0",
                "SOLVER_TIMEOUT": "30000"})
    env.pop("BINRADAR_QUERY_WINDOW_FILE", None)
    if window is not None:
        window_path = tmp_path / "query-window.sbsv"
        env["BINRADAR_QUERY_WINDOW_FILE"] = str(window_path)
        if window == "malformed":
            window_path.write_text("[query-window] [start bad] [end 1]\n")
        elif window != "missing":
            window_path.write_text(f"[query-window] [start {window[0]}] [end {window[1]}]\n")
    manager = binradar_runtime.SharedMemoryManager(env)
    manager.assign_random_keys()
    manager._assign_random_key("MUTATION_REQ_SHM_KEY")
    testcase = tmp_path / "input"
    paired = boundary == "two-branches" or boundary.startswith("prefix-")
    seed = b"AB" if paired else b"A"
    testcase.write_bytes(seed)
    output = tmp_path / "cases"
    output.mkdir()
    command = [str(binary), "-i", str(testcase), "-o", str(output)]
    if boundary == "prefix-slice":
        command.append("-a")
    for flag, name in (("-b", "branches"), ("-c", "context"), ("-m", "memory")):
        path = tmp_path / name
        path.write_bytes(b"")
        command.extend((flag, str(path)))
    process = None
    try:
        process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        subprocess.run([str(collection_producer), boundary], env=env,
                       check=True, timeout=25, capture_output=True)
        if mode != "original":
            import signal
            process.send_signal(signal.SIGUSR1)
        data, _ = process.communicate(timeout=45)
        log = data.decode(errors="replace")
        invalid_window = mode == "binradar" and window in ("malformed", (2, 0), (0, 2))
        if invalid_window or boundary in {"invalid-reason", "short-query-capacity",
                                         "invalid-expression", "unterminated"}:
            assert process.returncode != 0, log
            assert not list(output.glob("test_case_*.dat")), log
            assert "[processed-prefix]" not in log
        else:
            assert process.returncode == 0, log
            complete = boundary == "complete" or paired
            reason = "none" if complete else boundary
            assert f"[incomplete {int(not complete)}] [reason {reason}]" in log
            outputs = {path.name: path.read_bytes() for path in output.glob("test_case_*.dat")}
            cases = list(outputs.values())
            if mode == "binradar" and isinstance(window, tuple) and window[1] < window[0]:
                assert not cases, log
            elif boundary.startswith("prefix-") and mode == "binradar":
                model = [data for name, data in outputs.items() if name.startswith("test_case_binradar_0_")]
                suffix = [data for name, data in outputs.items() if name.startswith("test_case_binradar_1_")]
                if window[0] == 0:
                    assert b"0B" in model and all(len(data) == 2 and data[1:] == b"B" for data in model), log
                else:
                    assert not model, log
                if window[1] == 0:
                    assert not suffix, log
                elif boundary in ("prefix-numeric", "prefix-strlen"):
                    assert len(suffix) == 1 and suffix[0][:1] == b"A" and suffix[0] != seed, log
                else:
                    assert suffix == [b"AA"], log
            else:
                assert cases and all(len(case) == len(seed) and case != seed for case in cases), log
                if mode == "binradar" and window == (1, 1):
                    assert all(case[0] == ord("A") and case[1] != ord("B") for case in cases), log
                elif boundary == "two-branches":
                    assert any(case[0] != ord("A") for case in cases), log
            if window is not None:
                assert log.count("[solver] [query-window]") == (mode == "binradar"), log
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate()
        manager.cleanup()

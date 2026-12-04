"""Dynamic semantic events require an audited current-CPU expression."""

import runpy
from pathlib import Path

import pytest

INVENTORY = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "tracer/tests/osprey/check_semantic_inventory.py")
)


@pytest.mark.parametrize("expression", [
    "env", "cpu_env", "&env", " & env ",
    "(CPUArchState *)env", "( CPUArchState * ) cpu_env",
    "thread_cpu->env_ptr", " thread_cpu -> env_ptr ",
    "thread_cpu /* current CPU */ ->\n env_ptr",
    "(CPUArchState *) thread_cpu->env_ptr",
])
def test_authoritative_cpu_state_accepts_audited_expressions(expression):
    assert INVENTORY["_authoritative_cpu_state"](expression)


@pytest.mark.parametrize("expression", [
    "", "NULL", "0", "arg", "env_ptr", "thread_cpu",
    "thread_cpu->opaque", "other_cpu->env_ptr", "thread_cpu->env_ptr_other",
    "thread_cpu->env_ptr + 1", "thread_cpu->env_ptr[0]",
    "thread_cpu ? thread_cpu->env_ptr : NULL",
    "env->field", "env + 1", "env[0]", "env == NULL",
    "(CPUArchState *)arg", "(CPUArchState *)0",
    '"thread_cpu->env_ptr"', "/* env */ NULL",
])
def test_authoritative_cpu_state_rejects_non_cpu_values_and_prefixes(expression):
    assert not INVENTORY["_authoritative_cpu_state"](expression)

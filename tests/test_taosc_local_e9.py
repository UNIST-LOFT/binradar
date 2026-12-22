"""Actual local alpha14 runtimes and E9 actions, on newly built owned memory only."""

import os
from pathlib import Path
import resource
import shlex
import shutil
import subprocess

import pytest
from elftools.elf.elffile import ELFFile


def _site_addresses(program):
    with program.open("rb") as stream:
        symbols = ELFFile(stream).get_section_by_name(".symtab")
        return {symbol.name: symbol["st_value"] for symbol in symbols.iter_symbols()
                if symbol.name.startswith("taosc_e9_")}


_FIXTURES = Path(__file__).parent / "fixtures"
_MEMORY_SITES = (
    "negative", "indexed", "wrapping", "negative_index", "rip_byte", "rip_wide",
    "rsp", "store", "readwrite",
)


def _no_core():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _run(command, *, cwd, env=None, pass_fds=(), timeout=15):
    result = subprocess.run(
        [str(part) for part in command], cwd=cwd, env=env, pass_fds=pass_fds,
        capture_output=True, timeout=timeout, preexec_fn=_no_core,
    )
    assert result.returncode == 0, (
        f"{command!r}: exit {result.returncode}\n"
        f"stdout: {result.stdout.decode(errors='replace')}\n"
        f"stderr: {result.stderr.decode(errors='replace')}"
    )
    return result


def _gcc():
    if os.uname().machine != "x86_64":
        pytest.skip("native Taosc/E9 fixture requires x86_64 Linux")
    compiler = shutil.which("gcc")
    if compiler is None:
        pytest.skip("native Taosc/E9 fixture requires gcc")
    return compiler


def _guest_env():
    # Do not let a calling campaign's patch/output settings select another mode.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("TAOSC_", "PATCH_", "BINRADAR_PATCH_"))}
    env["PATCH_ID"] = "1"
    return env


def test_single_cwe823_native_helper_effective_addresses(
    tmp_path, taosc_patched_source, taosc_e9_tools,
):
    """Native guard() supplies the call; the wrapper only observes real jsegv()."""
    gcc = _gcc()
    bash = shutil.which("bash")
    find = shutil.which("find")
    if bash is None or find is None:
        pytest.skip("native Taosc helper requires bash and find")
    source = taosc_patched_source
    runtime = tmp_path / "prefix" / "share" / "taosc" / "cwe823"
    runtime.mkdir(parents=True)
    wrapper = runtime / "patch.c"
    wrapper.write_text(
        '#define jsegv taosc_e9_real_jsegv\n'
        f'#include "{source / "cwe823" / "patch.c"}"\n'
        '#undef jsegv\n'
        'const void *jsegv(uint64_t address, size_t size, int8_t access,\n'
        '                  const void *dest)\n'
        '{\n'
        '    const int fd = (int)getenvul("TAOSC_E9_OBSERVE_FD");\n'
        '    if (fd > 2) {\n'
        '        char line[96];\n'
        '        const int n = snprintf(line, sizeof(line), "%llx %llu %d\\n",\n'
        '            (unsigned long long)address, (unsigned long long)size,\n'
        '            (int)(access & (PROT_READ | PROT_WRITE)));\n'
        '        write(fd, line, n);\n'
        '    }\n'
        '    return taosc_e9_real_jsegv(address, size, access, dest);\n'
        '}\n'
    )
    _run([taosc_e9_tools["E9COMPILE"], wrapper], cwd=runtime)
    program = tmp_path / "fixture"
    _run([
        gcc, "-O0", "-fno-pie", "-no-pie", "-fno-stack-protector",
        _FIXTURES / "taosc_local_e9_memory.c", "-o", program,
    ], cwd=tmp_path)
    env = _guest_env()
    env["TAOSC_E9_EXPECT"] = str(tmp_path / "expected")
    original = _run([program], cwd=tmp_path, env=env)
    assert original.stdout == b"owned-memory outputs preserved\n"
    assert original.stderr == b""

    # e9at suppresses tool diagnostics. Preserve them independently so E9 cannot
    # silently replace an unsupported effective address (notably FS/GS) with 0.
    # This fixture intentionally exercises nonsegmented addressing only.
    diagnostics = tmp_path / "e9tool.stderr"
    tool = tmp_path / "observed-e9tool"
    tool.write_text(
        "#!/bin/sh\nexec " + shlex.quote(taosc_e9_tools["E9TOOL"])
        + ' "$@" 2>> ' + shlex.quote(str(diagnostics)) + "\n"
    )
    tool.chmod(0o755)
    # Instantiate the real installed-helper template against this private runtime.
    # Only the external replay engine is adapted: no_crash runs our owned fixture
    # directly for each owned input, instead of invoking QASAN/Valgrind/providers.
    helper = tmp_path / "helpers"
    helper.write_text(
        (source / "helpers.in").read_text()
        .replace("PREFIX", shlex.quote(str(tmp_path / "prefix")))
        .replace("E9TOOL", shlex.quote(str(tool)))
        .replace("FIND", shlex.quote(find))
    )
    (tmp_path / "patch-format").write_text("Single CWE-823\n")
    (tmp_path / "destinations").write_text("0\n")
    inputs = tmp_path / "input" / "benign"
    inputs.mkdir(parents=True)
    (inputs / "owned").write_bytes(b"owned fixture\n")
    addresses = _site_addresses(program)
    patch_loc = " or addr=".join(hex(addresses[f"taosc_e9_{name}"])
                                 for name in _MEMORY_SITES)
    script = r'''
source "$1"
wd="$2"
bin="$wd/fixture"
binary="$bin"
patch_loc="$3"
no_crash() {
    local input count=0
    while IFS= read -r -d '' input; do
        "$bin.$1" || return
        count=$((count + 1))
    done
    test "$count" -gt 0
}
guard
'''
    accepted = _run(
        [bash, "-c", script, "taosc-owned-guard", helper, tmp_path, patch_loc],
        cwd=tmp_path, env=env, timeout=30,
    )
    assert accepted.stdout == original.stdout
    assert accepted.stderr == b""
    build_diagnostics = diagnostics.read_text()
    assert "failed to load converted memory operand" not in build_diagnostics, (
        build_diagnostics
    )

    # Check both native executable outputs, including the branch-logging variant.
    # Expected addresses come from the guest's actual objects, not from E9's
    # disassembly or a second reconstruction of the effective-address formula.
    for suffix in ("patched", "brpatched"):
        with (tmp_path / f"observed-{suffix}").open("w+b") as observed, \
             (tmp_path / f"branches-{suffix}").open("w+b") as branches:
            env["TAOSC_E9_OBSERVE_FD"] = str(observed.fileno())
            env["PATCH_FD"] = str(branches.fileno())
            result = _run(
                [tmp_path / f"fixture.{suffix}"], cwd=tmp_path, env=env,
                pass_fds=(observed.fileno(), branches.fileno()),
            )
            assert result.stdout == original.stdout
            assert result.stderr == b""
            observed.seek(0)
            expected = (tmp_path / "expected").read_bytes()
            assert len(expected.splitlines()) == len(_MEMORY_SITES)
            assert observed.read() == expected
            branches.seek(0)
            assert branches.read() == (
                b"[patch] [id 1] [br 0] [v 0]\n" * len(_MEMORY_SITES)
            )


def test_stack_runtime_skips_unset_and_above_entry(
    tmp_path, taosc_patched_source, taosc_e9_tools,
):
    gcc = _gcc()
    runtime = tmp_path / "stack.c"
    runtime.write_text(f'#include "{taosc_patched_source / "stack.c"}"\n')
    _run([taosc_e9_tools["E9COMPILE"], runtime], cwd=tmp_path)
    program = tmp_path / "stack-fixture"
    _run([
        gcc, "-nostdlib", "-no-pie", _FIXTURES / "taosc_local_e9_stack.S",
        "-o", program,
    ], cwd=tmp_path)
    patched = tmp_path / "stack-fixture.patched"
    command = [taosc_e9_tools["E9TOOL"], "-100", "-O0"]
    addresses = _site_addresses(program)
    for site, action in (
        ("unset", "measure"), ("entry", "set_entry"),
        ("above", "measure"), ("valid", "measure"),
    ):
        command.extend([
            "-M", f"addr={addresses[f'taosc_e9_{site}']:#x}",
            "-P", f"{action}(rsp)@stack",
        ])
    _run([*command, "-o", patched, program], cwd=tmp_path)
    env = _guest_env()
    output = tmp_path / "measurement"
    env["TAOSC_OUTPUT"] = str(output)
    result = _run([patched], cwd=tmp_path, env=env)
    # Each skipped measurement must reach its marker. The valid measurement
    # exits zero before the fixture's otherwise-failing exit syscall.
    assert result.stdout == b"unset ok\nabove ok\n"
    assert result.stderr == b""
    assert output.read_bytes() == b"32\n"

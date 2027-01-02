import logging
import os
import shlex
import signal
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, TextIO, Tuple

from . import binradar_utils
from . import logger
from . import paths
from .native_exec import safe_input_suffix
import sbsv

class BinRadarFuzzer:
    def __init__(self, workdir: str, outdir: str, binary: str, poc_input: str,
                 patch_loc: str, test_cmd: str, afl_exec_timeout: str = "10000"):
        self.workdir = workdir
        self.outdir = outdir
        os.makedirs(self.outdir, exist_ok=True)
        self.binary = binary
        self.poc_input = poc_input
        self.patch_loc = patch_loc
        self.test_cmd = test_cmd
        # AFL's '+' form uses this value as a dry-run ceiling and then
        # auto-scales where possible. The previous fixed 3000 ms limit caused
        # valid slow seeds to abort under high parallel benchmark load.
        self.afl_exec_timeout = afl_exec_timeout
        self.process: Optional[subprocess.Popen] = None
        self.pgid: Optional[int] = None
    
    @classmethod
    def from_workdir(cls, dir: str, outdir: str) -> "BinRadarFuzzer":
        env = binradar_utils.load_env(os.path.join(dir, "binradar.env"))
        return cls.from_env(dir, outdir, env)

    @classmethod
    def from_env(cls, dir: str, outdir: str, env: Dict[str, str]) -> "BinRadarFuzzer":
        return cls(
            workdir=dir,
            outdir=outdir,
            binary=env["BINARY"],
            poc_input=env["POC_INPUT"],
            patch_loc=env["PATCH_LOC"],
            test_cmd=env["TEST_CMD"],
            afl_exec_timeout=env.get("BINRADAR_AFL_EXEC_TIMEOUT", "10000"),
        )
    
    def get_original_binary_path(self) -> str:
        return os.path.join(self.workdir, f"{self.binary}.orig")

    def start(self) -> subprocess.Popen:
        raise NotImplementedError("start() method must be implemented in subclasses")

    def wait(self, timeout: Optional[float] = 1800.0) -> Optional[binradar_utils.ExecutionResult]:
        if self.process is None:
            return None
        result = binradar_utils.execute_await(
            self.process, timeout=timeout, verbose=True)
        # execute_await group-kills on its own timeout path, but returns
        # instantly when the leader is already dead; sweep the recorded
        # group so afl-qemu-trace children never survive as orphans
        # (br-test 2026-09-08 F2).
        if self.pgid is not None:
            binradar_utils.kill_process_group(self.pgid, grace=1)
        return result
    
    def get_testcase_dirs(self) -> List[str]:
        raise NotImplementedError("get_testcase_dirs() method must be implemented")

class TargetedSimpleFuzzer(BinRadarFuzzer):
    def get_qemu_targeted_simple_command(self, binary: str, input_path: str) -> List[str]:
        cmd = [
            paths.TARGETED_FUZZER_BIN,
            "-t", self.patch_loc,
            "-i", input_path,
            "-o", self.outdir,
            "--asan", "host",
        ]
        cmd = cmd + [binary, "--",] + shlex.split(self.test_cmd)
        return cmd

    def start(self) -> subprocess.Popen:
        env = os.environ.copy()
        env.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
        env.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
        from .observation_plan import cleared_observation_environment
        env.update(cleared_observation_environment())
        env["LC_ALL"] = "C.UTF-8"
        command = self.get_qemu_targeted_simple_command(self.get_original_binary_path(), self.poc_input)
        logger.info(f"Running command: {' '.join(command)}")
        with open(os.path.join(self.outdir, "fuzzer.log"), "w") as log_file:
            self.process = subprocess.Popen(command, stdout=log_file, stderr=subprocess.STDOUT, cwd=self.workdir, start_new_session=True, env=env)
        self.pgid = binradar_utils.process_group_id(self.process)
        return self.process

    def get_testcase_dirs(self) -> List[str]:
        return []
            
class AFLppFuzzer(BinRadarFuzzer):
    def get_aflpp_command(self, binary: str, input_path: str) -> List[str]:
        cmd = [
            paths.AFL_FUZZ_BIN,
            "-Q",
            "-t", self.afl_exec_timeout,
            "-i", input_path,
            "-o", self.outdir,
        ]
        suffix = safe_input_suffix(self.poc_input)
        if suffix:
            cmd.extend(["-e", suffix[1:]])
        cmd.extend(["--", binary])
        cmd.extend(shlex.split(self.test_cmd))
        return cmd

    def start(self) -> subprocess.Popen:
        env = os.environ.copy()
        env.pop("BINRADAR_REPLAY_NO_OBSERVATION_LIMIT", None)
        env.pop("BINRADAR_REPLAY_STRICT_AUDIT", None)
        from .observation_plan import cleared_observation_environment
        env.update(cleared_observation_environment())
        # env["LC_ALL"] = "C"
        env["AFL_PATH"] = paths.AFL_SUPPORT_DIR
        env["AFL_NO_UI"] = "1"
        env["AFL_USE_QASAN"] = "1"
        # Currently, all benchmarks are using poc/testcases
        # But if it's not, it can be problematic
        input_dir = os.path.dirname(self.poc_input)
        command = self.get_aflpp_command(self.get_original_binary_path(), input_dir)
        logger.info(f"Running command: {' '.join(command)}")
        with open(os.path.join(self.outdir, "fuzzer.log"), "w") as log_file:
            self.process = subprocess.Popen(command, stdout=log_file, stderr=subprocess.STDOUT, cwd=self.workdir, start_new_session=True, env=env)
        self.pgid = binradar_utils.process_group_id(self.process)
        return self.process

    @staticmethod
    def testcase_dirs_for_outdir(outdir: str) -> List[str]:
        """Return AFL++ testcase paths without creating or mutating outdir."""
        return [
            os.path.join(outdir, "default", "queue"),
            os.path.join(outdir, "default", "crashes"),
        ]

    def get_testcase_dirs(self) -> List[str]:
        return self.testcase_dirs_for_outdir(self.outdir)

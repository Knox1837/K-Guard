"""
A lightweight subprocess wrapper for AI agent frameworks. Before each fork/exec, IntentShim writes the agent's task description into the kernel's intent_map BPF hash, keyed by the child PID, so monitor.c can attach that declared intent to FILE_OPEN events from that process.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
from typing import Optional, Sequence, Union

MAP_NAME = "intent_map"
ALLOW_MAP_NAME = "intent_allow"  # Level 2: PID -> u64 mask of deniable patterns the task justifies
TASK_MAX_BYTES = 127  # + 1 NUL byte = 128, matches struct intent_val_t in kguard.bpf.c


def _pid_key_bytes(pid: int) -> str:
    """4-byte little-endian PID key, formatted for `bpftool map update ... key`."""
    raw = pid.to_bytes(4, byteorder="little")
    return " ".join(f"0x{b:02x}" for b in raw)


def _task_value_bytes(task_description: str) -> str:
    """NUL-padded 128-byte value, formatted for `bpftool map update ... value`."""
    truncated = task_description.encode("utf-8", errors="replace")[:TASK_MAX_BYTES]
    padded = truncated + b"\x00" * (128 - len(truncated))
    return " ".join(f"0x{b:02x}" for b in padded)


def _allow_mask_bytes(mask: int) -> str:
    """8-byte little-endian u64 value for `bpftool map update ... value`."""
    return " ".join(f"0x{b:02x}" for b in mask.to_bytes(8, byteorder="little"))


def compute_allow_mask(task_description: str) -> int:
    """
    Bit i is set iff the task justifies access to the i-th kernel-deniable pattern, where the order is SensitivePathsConfig.kernel_deny_matches() (the same list the C table is generated from).
    The kernel denies an open that matches a deny pattern whose bit is NOT set.

    Uses the active intent-validation backend when importable (same decision as Level 1 would make for that pattern), else the plain keyword rule over config/sensitive_paths.yaml.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)  # sibling modules use flat imports (see graphengine.py)
    from sensitive_paths import get_sensitive_paths_config

    cfg = get_sensitive_paths_config()
    cfg.validate_kernel_table()
    try:
        from intent_validation_core import is_pattern_justified
    except Exception:  # sklearn/numpy missing in the agent's environment
        def is_pattern_justified(task: str, pattern: str) -> bool:
            text = (task or "").lower()
            p = cfg.by_match(pattern)
            words = [pattern.strip("/.").lower(), pattern.rsplit("/", 1)[-1].lower(), *(k.lower() for k in (p.keywords if p else ()))]
            return any(w and w in text for w in words)

    mask = 0
    for idx, pattern in enumerate(cfg.kernel_deny_matches()):
        if is_pattern_justified(task_description, pattern):
            mask |= 1 << idx
    return mask


class IntentShimError(RuntimeError):
    """Raised internally when the intent_map write itself fails (bpftool error, map missing, etc)."""


_BPFTOOL_TIMEOUT_SEC = 5  # a healthy `bpftool` call is near-instant; never block the caller

# `-n`: never prompt for a password. If passwordless sudo isn't configured for bpftool, the call fails fast instead of hanging the whole pipeline waiting on a TTY that doesn't exist in an agent's subprocess context.
_SUDO_NON_INTERACTIVE = "sudo -n"

def _run_bpftool(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=_BPFTOOL_TIMEOUT_SEC,
    )

def _write_intent(pid: int, task_description: str) -> None:
    key = _pid_key_bytes(pid)
    value = _task_value_bytes(task_description)
    cmd = f"{_SUDO_NON_INTERACTIVE} bpftool map update name {MAP_NAME} key {key} value {value}"
    try:
        result = _run_bpftool(cmd)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise IntentShimError(f"Failed to write intent for PID {pid} into {MAP_NAME}: {e}") from e
    if result.returncode != 0:
        raise IntentShimError(
            f"Failed to write intent for PID {pid} into {MAP_NAME}: "
            f"{(result.stderr or result.stdout).strip()}. "
            f"Is `monitor` running with the intent_map map loaded, and is "
            f"passwordless sudo configured for bpftool?"
        )

def _write_allow_mask(pid: int, task_description: str) -> None:
    """Register the kernel-side (Level 2) allow mask. Harmless when kernel enforcement is off: the entry is simply never consulted. Without an entry the kernel never touches this PID."""
    mask = compute_allow_mask(task_description)
    cmd = (f"{_SUDO_NON_INTERACTIVE} bpftool map update name {ALLOW_MAP_NAME} "
           f"key {_pid_key_bytes(pid)} value {_allow_mask_bytes(mask)}")
    try:
        result = _run_bpftool(cmd)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise IntentShimError(f"Failed to write allow mask for PID {pid}: {e}") from e
    if result.returncode != 0:
        raise IntentShimError(
            f"Failed to write allow mask for PID {pid} into {ALLOW_MAP_NAME}: "
            f"{(result.stderr or result.stdout).strip()}")


def _clear_intent(pid: int) -> None:
    """
    Best-effort cleanup of a still-pending intent entry
    """
    key = _pid_key_bytes(pid)
    try:
        _run_bpftool(f"{_SUDO_NON_INTERACTIVE} bpftool map delete name {MAP_NAME} key {key}")
        _run_bpftool(f"{_SUDO_NON_INTERACTIVE} bpftool map delete name {ALLOW_MAP_NAME} key {key}")
    except (subprocess.TimeoutExpired, OSError):
        pass

def _exit_code_from_status(status: int) -> int:
    """Mirror subprocess.Popen.returncode's convention: negative signal
    number if killed by a signal, else the plain exit status."""
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return os.WEXITSTATUS(status)

class _ShimProcess:
    """
    Minimal, stdlib-only process handle for a child launched by IntentShim.run()
    """

    def __init__(self, pid: int):
        self.pid = pid
        self.returncode: Optional[int] = None

    def wait(self) -> int:
        if self.returncode is None:
            _, status = os.waitpid(self.pid, 0)
            self.returncode = _exit_code_from_status(status)
        return self.returncode

    def poll(self) -> Optional[int]:
        if self.returncode is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid != 0:
                self.returncode = _exit_code_from_status(status)
        return self.returncode

class IntentShim:
    """
    Wraps subprocess creation for an AI agent framework, registering each child's declared task description in K-Guard's intent_map before it starts running.
    """

    def __init__(self, enabled: bool = True):
        # `enabled=False` lets an agent framework no op this shim in environments without K-Guard/bpftool rather than forcing every call site to branch on availability.
        self.enabled = enabled

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        task_description: str,
        cwd: Optional[str] = None,
        env: Optional[dict] = None,
    ) -> Union[subprocess.Popen, "_ShimProcess"]:
        """
        Launches `cmd`, registering `task_description` against the child's PID in intent_map before it begins executing
        """
        argv = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)

        if not self.enabled:
            return subprocess.Popen(argv, cwd=cwd, env=env)

        read_fd, write_fd = os.pipe()
        pid = os.fork()

        if pid == 0:
            # Child
            try:
                os.close(write_fd)
                os.read(read_fd, 1)  # blocks until the parent has written our intent
                os.close(read_fd)
                if cwd is not None:
                    os.chdir(cwd)
                if env is not None:
                    os.execvpe(argv[0], argv, env)
                else:
                    os.execvp(argv[0], argv)
            except Exception:
                pass  # can't safely log/raise post-fork; just fall through to _exit
            os._exit(127)  # only reached if exec() itself failed

        # Parent
        os.close(read_fd)
        proc = _ShimProcess(pid)
        try:
            _write_intent(pid, task_description)
        except IntentShimError as e:
            print(f"[IntentShim] WARNING: {e}", file=sys.stderr)
        try:
            _write_allow_mask(pid, task_description)
        except (IntentShimError, ValueError) as e:
            # Fails open by design: no allow-map entry means the kernel hook leaves this PID alone.
            print(f"[IntentShim] WARNING: kernel enforcement NOT active for PID {pid}: {e}", file=sys.stderr)
        finally:
            os.write(write_fd, b"\x00")
            os.close(write_fd)

        return proc

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Run a command under K-Guard's Intent-Aware IntentShim (Section 3.6.2)."
    )
    parser.add_argument("--task", required=True, help="Natural-language task description")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to run, e.g. -- python3 script.py")
    args = parser.parse_args()

    if not args.command:
        parser.error("no command given")

    shim = IntentShim()
    process = shim.run(args.command, task_description=args.task)
    process.wait()
    raise SystemExit(process.returncode)
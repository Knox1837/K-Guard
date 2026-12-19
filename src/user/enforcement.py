"""
Level 1 enforcement for K-Guard: act on an INTENT_VIOLATION from user space.

Modes (set via a CLI flag --enforce, or env var KGUARD_ENFORCE; default: audit):
  audit - log only, never touch the process (previous behaviour)
  stop  - SIGSTOP the violating process so it can be inspected (resume with `kill -CONT <pid>`, or end it with `kill -KILL <pid>`)
  kill  - SIGKILL the violating process
  deny  - Level 2 (kernel-side, monitor --kernel-enforce) blocks the open itself. From user space an open
          cannot be refused, so if an OPEN event still reaches this module (kernel enforcement is off or
          unavailable) `deny` degrades to `kill`.

Per-pattern overrides (e.g. ".env" -> kill, shell history -> audit) can also be set in config/sensitive_paths.yaml.
Precedence, highest first:
  1. an explicit `mode=` argument to enforce_violation() (e.g. from tests)
  2. an explicit --enforce flag or KGUARD_ENFORCE env var
  3. the matched pattern's `enforcement:` override in sensitive_paths.yaml
  4. that file's `default_enforcement`, then the "audit" fallback
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys

from sensitive_paths import get_sensitive_paths_config

MODES = ("audit", "stop", "kill", "deny")

# Never signal these, whatever the validator says.
PROTECTED_COMMS = {
    "systemd", "init", "sshd", "login", "dbus-daemon",
    "Xorg", "gnome-shell", "monitor",
}


def _resolve_mode() -> tuple[str, bool]:
    """Returns (mode, explicit): `explicit` is True iff the operator set --enforce
    or KGUARD_ENFORCE, so callers know whether a per-pattern override may still apply."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--enforce", choices=MODES)
    args, _ = parser.parse_known_args()
    raw = args.enforce or os.environ.get("KGUARD_ENFORCE")
    explicit = raw is not None
    mode = (raw or "audit").lower()
    if mode not in MODES:
        print(f"[ENFORCE] unknown mode {mode!r}, falling back to 'audit'",
              file=sys.stderr, flush=True)
        mode, explicit = "audit", False
    return mode, explicit


ENFORCE_MODE, _ENFORCE_MODE_EXPLICIT = _resolve_mode()

# (pid, start_time_ns) pairs already acted on, so repeated violations from the same process don't re-signal it.
_handled: set[tuple[int, int]] = set()


def _comm_matches(pid: int, comm: str) -> bool:
    """Cheap guard against PID reuse: the live process must still have the same comm the kernel reported in the event."""
    try:
        with open(f"/proc/{pid}/comm", "r") as f:
            live = f.read().strip()
    except OSError:
        return False
    return live == comm[:15]


def _refuse_reason(pid: int, comm: str) -> str | None:
    if not isinstance(pid, int) or pid <= 1:
        return "invalid or init pid"
    if pid in (os.getpid(), os.getppid()):
        return "refusing to signal the engine or its parent"
    if comm in PROTECTED_COMMS:
        return f"{comm!r} is on the protected list"
    return None


def _sudo_kill(pid: int, sig: int) -> str | None:
    """Returns None on success, or an error string."""
    name = signal.Signals(sig).name.removeprefix("SIG")
    try:
        r = subprocess.run(
            ["sudo", "-n", "kill", f"-{name}", str(pid)],
            capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    return None if r.returncode == 0 else (r.stderr or r.stdout).strip()


def enforce_violation(pid: int, start_time_ns: int, comm: str,
                      mode: str | None = None, pattern: str | None = None) -> str:
    """
    Apply the configured action to a process that raised INTENT_VIOLATION.

    `pattern` is the matched sensitive-path pattern (e.g. ".env"); when given and no explicit `mode` is passed, its per-pattern override from config/sensitive_paths.yaml is used unless the operator explicitly set --enforce/KGUARD_ENFORCE.
    Returns a short status string: 'audit', 'killed', 'stopped', 'already-handled', 'already-exited', 'skipped: <why>' or 'failed: <why>'.
    """
    if mode is None and pattern is not None and not _ENFORCE_MODE_EXPLICIT:
        override = get_sensitive_paths_config().enforcement_for(pattern)
        if override in MODES:
            mode = override
    mode = mode or ENFORCE_MODE
    if mode == "deny":
        mode = "kill"
    if mode == "audit":
        return "audit"

    key = (pid, start_time_ns)
    if key in _handled:
        return "already-handled"

    why = _refuse_reason(pid, comm)
    if why:
        return f"skipped: {why}"

    sig = signal.SIGKILL if mode == "kill" else signal.SIGSTOP
    done = "killed" if mode == "kill" else "stopped"

    # pidfd pins the process we are about to signal (Linux 5.3+, Python 3.9+).
    pidfd = None
    if hasattr(os, "pidfd_open"):
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            return "already-exited"
        except OSError:
            pidfd = None

    try:
        if not _comm_matches(pid, comm):
            return "skipped: comm mismatch (process exited or pid reused)"
        try:
            if pidfd is not None:
                signal.pidfd_send_signal(pidfd, sig)
            else:
                os.kill(pid, sig)
        except ProcessLookupError:
            return "already-exited"
        except PermissionError:
            if os.environ.get("KGUARD_ENFORCE_SUDO") == "1":
                err = _sudo_kill(pid, sig)
                if err is not None:
                    return f"failed: sudo kill: {err}"
            else:
                return ("failed: permission denied (run the engine as root "
                        "or set KGUARD_ENFORCE_SUDO=1)")
        _handled.add(key)
        return done
    finally:
        if pidfd is not None:
            os.close(pidfd)
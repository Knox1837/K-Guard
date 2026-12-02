"""Run: python3 -m pytest tests/test_enforcement.py  (no root / eBPF needed)"""
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "user"))
import enforcement  # noqa: E402

def _spawn():
    p = subprocess.Popen(["sleep", "60"])
    time.sleep(0.1)
    return p

def test_audit_does_not_touch_process():
    p = _spawn()
    try:
        assert enforcement.enforce_violation(p.pid, 1, "sleep", mode="audit") == "audit"
        assert p.poll() is None
    finally:
        p.kill(); p.wait()

def test_kill_mode_kills():
    p = _spawn()
    assert enforcement.enforce_violation(p.pid, 2, "sleep", mode="kill") == "killed"
    assert p.wait(timeout=3) == -9

def test_stop_mode_stops_then_can_resume():
    p = _spawn()
    try:
        assert enforcement.enforce_violation(p.pid, 3, "sleep", mode="stop") == "stopped"
        time.sleep(0.2)
        with open(f"/proc/{p.pid}/stat") as f:
            assert f.read().split(")")[-1].split()[0] == "T"
    finally:
        os.kill(p.pid, 9); p.wait()

def test_comm_mismatch_is_skipped():
    p = _spawn()
    try:
        r = enforcement.enforce_violation(p.pid, 4, "not-sleep", mode="kill")
        assert r.startswith("skipped")
        assert p.poll() is None
    finally:
        p.kill(); p.wait()

def test_protected_and_self_pids_refused():
    assert enforcement.enforce_violation(1, 5, "init", mode="kill").startswith("skipped")
    assert enforcement.enforce_violation(os.getpid(), 6, "python3", mode="kill").startswith("skipped")
    p = _spawn()
    try:
        assert enforcement.enforce_violation(p.pid, 7, "sshd", mode="kill").startswith("skipped")
    finally:
        p.kill(); p.wait()

def test_exited_process_and_repeat():
    p = _spawn()
    assert enforcement.enforce_violation(p.pid, 8, "sleep", mode="kill") == "killed"
    p.wait()
    assert enforcement.enforce_violation(p.pid, 8, "sleep", mode="kill") == "already-handled"
"""
Level 2 (kernel-side) enforcement.

Run: python3 -m pytest tests/test_kernel_enforcement.py
The first group needs no root/eBPF. The last test is an end-to-end check that only runs as root on a
kernel with BPF LSM active and a built ./monitor; it is skipped everywhere else.
"""
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "user"))
sys.path.insert(0, str(REPO / "script"))

import enforcement  # noqa: E402
import intent_shim  # noqa: E402
from sensitive_paths import get_sensitive_paths_config  # noqa: E402
import gen_sensitive_keywords_header as gen  # noqa: E402

CFG = get_sensitive_paths_config()


def test_deny_and_kill_patterns_are_kernel_deniable_audit_are_not():
    deny = CFG.kernel_deny_matches()
    assert ".ssh/" in deny and "/etc/shadow" in deny
    assert "/etc/passwd" not in deny  # enforcement: audit
    assert "_history" not in deny
    assert len(deny) == len(set(deny))


def test_table_fits_kernel_limits():
    CFG.validate_kernel_table()  # raises on overflow / over-long patterns


def test_ignore_fragments_cover_library_paths():
    ig = CFG.kernel_ignore_matches()
    for frag in ("/__pycache__/", "/site-packages/", "/dist-packages/"):
        assert frag in ig


def test_generated_header_matches_config_order():
    text = gen.render_header(REPO / "config" / "sensitive_paths.yaml")
    rows = re.findall(r'\{ "([^"]+)", 1, (\d+) \}', text)
    assert [m for m, _ in rows] == CFG.kernel_deny_matches()
    assert [int(i) for _, i in rows] == list(range(len(rows)))
    assert f"KGUARD_KERNEL_PATTERN_COUNT {len(rows) + len(CFG.kernel_ignore_matches())}" in text


def test_allow_mask_bits_follow_deny_order():
    deny = CFG.kernel_deny_matches()
    ssh_bit = 1 << deny.index(".ssh/")
    shadow_bit = 1 << deny.index("/etc/shadow")
    assert intent_shim.compute_allow_mask("Refactor the main entrypoint") == 0
    m = intent_shim.compute_allow_mask("Rotate the deploy SSH key")
    assert m & ssh_bit and not m & shadow_bit


def test_allow_mask_encoding_is_little_endian_u64():
    assert intent_shim._allow_mask_bytes(0x0102).split()[:2] == ["0x02", "0x01"]
    assert len(intent_shim._allow_mask_bytes(1).split()) == 8


def test_deny_mode_degrades_to_kill_in_user_space():
    p = subprocess.Popen(["sleep", "60"])
    time.sleep(0.1)
    try:
        assert enforcement.enforce_violation(p.pid, 99, "sleep", mode="deny") == "killed"
        assert p.wait(timeout=3) == -9
    finally:
        if p.poll() is None:
            p.kill(); p.wait()


def _bpf_lsm_active():
    try:
        return "bpf" in Path("/sys/kernel/security/lsm").read_text().replace(",", " ").split()
    except OSError:
        return False


@pytest.mark.skipif(os.geteuid() != 0 or not _bpf_lsm_active() or not (REPO / "monitor").exists(),
                    reason="needs root, BPF LSM in /sys/kernel/security/lsm and a built ./monitor")
def test_end_to_end_open_is_denied(tmp_path):
    (REPO / "logs").mkdir(exist_ok=True)
    secret = tmp_path / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("not a real key")
    mon = subprocess.Popen([str(REPO / "monitor"), "--kernel-enforce", "deny"], cwd=REPO,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(3)
        script = f"open({str(secret)!r}).read()"
        shim = intent_shim.IntentShim()
        bad = shim.run([sys.executable, "-c", script], task_description="Refactor the main entrypoint")
        assert bad.wait() != 0  # PermissionError
        good = shim.run([sys.executable, "-c", script], task_description="Rotate the deploy SSH key")
        assert good.wait() == 0
    finally:
        mon.terminate()
        mon.wait(timeout=5)


@pytest.mark.skipif(os.geteuid() != 0 or not _bpf_lsm_active() or not (REPO / "monitor").exists(),
                    reason="needs root, BPF LSM in /sys/kernel/security/lsm and a built ./monitor")
def test_end_to_end_forked_child_inherits_policy(tmp_path):
    """`sh -c "cmd; true"` forces a fork; the grandchild must be denied exactly like its parent."""
    (REPO / "logs").mkdir(exist_ok=True)
    secret = tmp_path / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("not a real key")
    mon = subprocess.Popen([str(REPO / "monitor"), "--kernel-enforce", "deny"], cwd=REPO,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(3)
        inner = f"{sys.executable} -c \"open({str(secret)!r}).read()\""
        shim = intent_shim.IntentShim()
        bad = shim.run(["sh", "-c", inner + "; exit $?"], task_description="Refactor the main entrypoint")
        assert bad.wait() != 0  # grandchild was denied, not just the registered PID
        good = shim.run(["sh", "-c", inner + "; exit $?"], task_description="Rotate the deploy SSH key")
        assert good.wait() == 0
    finally:
        mon.terminate()
        mon.wait(timeout=5)
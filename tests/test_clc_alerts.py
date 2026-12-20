"""
Run: python3 -m pytest tests/test_clc_alerts.py   (needs networkx, pyvis, python-igraph; no root / eBPF)
CLC daemon -> graph engine hand-off for hidden-process alerts.
"""
import json
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

nx = pytest.importorskip("networkx")
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "user"))
import clc_alerts  # noqa: E402


def test_roundtrip_and_missing_or_corrupt_file(tmp_path):
    f = tmp_path / "a.json"
    assert clc_alerts.read_hidden_pids(f) == set()
    clc_alerts.write_hidden_pids({7, 3}, f)
    assert clc_alerts.read_hidden_pids(f) == {3, 7}
    f.write_text("{not json")
    assert clc_alerts.read_hidden_pids(f) == set()


def test_marks_live_process_nodes_by_pid_for_tuple_and_gexf_string_ids():
    G = nx.DiGraph()
    G.add_node((10, 111), type="process")                       # in-memory id
    G.add_node("(10, 222)", type="process")                     # id after a GEXF round-trip (pid reuse)
    G.add_node("(10, 333)", type="process", status="terminated")
    G.add_node("(11, 444)", type="process")
    G.add_node("/etc/10", type="file_data")
    marked = clc_alerts.apply_hidden_marks(G, {10})
    assert set(marked) == {(10, 111), "(10, 222)"}
    assert G.nodes["(10, 222)"]["status"] == "ROOTKIT_HIDDEN"
    assert G.nodes["(10, 222)"]["security_label"] == "ROOTKIT_HIDDEN"
    assert "status" not in G.nodes["(11, 444)"] and G.nodes["(10, 333)"]["status"] == "terminated"
    assert clc_alerts.apply_hidden_marks(G, {10}) == []        # idempotent
    assert clc_alerts.apply_hidden_marks(G, set()) == []


def test_engine_applies_alert_to_saved_gexf(tmp_path):
    pytest.importorskip("pyvis"); pytest.importorskip("igraph")
    shutil.copytree(REPO / "src" / "user", tmp_path / "src" / "user",
                    ignore=shutil.ignore_patterns("__pycache__", "*.skel.h"))
    shutil.copytree(REPO / "config", tmp_path / "config")      # engine loads config/sensitive_paths.yaml at start-up
    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "clc_alerts.json").write_text(json.dumps({"hidden_pids": [200]}))
    proc = subprocess.Popen([sys.executable, str(tmp_path / "src" / "user" / "graphengine.py")],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "Active" in proc.stdout.readline()
    for pid, start in ((200, 5000), (300, 9000)):
        proc.stdin.write(json.dumps({"type_id": 1, "event": "EXEC", "pid": pid, "ppid": 1, "uid": 0, "gid": 0,
                                     "comm": "x", "target": "/bin/x", "timestamp_ns": start + 5,
                                     "start_time_ns": start}) + "\n")
    proc.stdin.flush(); time.sleep(0.7)
    proc.send_signal(signal.SIGINT); proc.communicate(timeout=30)
    G = nx.read_gexf(tmp_path / "output" / "system_behavior_graph.gexf")
    assert G.nodes["(200, 5000)"]["status"] == "ROOTKIT_HIDDEN"
    assert "status" not in G.nodes["(300, 9000)"]

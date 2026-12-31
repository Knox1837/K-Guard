"""
Run: python3 -m pytest tests/test_fork_ids.py   (needs networkx, pyvis, python-igraph; no root / eBPF)

Regression test for the fork-ID bug: the FORK event must create the child node under the child's
OWN (pid, start_time) so it is the same node that the child's later EXEC/OPEN/... events use.
Before the fix the child was created with the PARENT's start_time, leaving a ghost node and
breaking the causal chain used by provenance.find_root_cause().

The engine is run in a throw-away copy of src/user so it writes its output to a temp dir and never
touches your real output/ captures.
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
pytest.importorskip("pyvis")
pytest.importorskip("igraph")

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "user"))
from provenance import find_root_cause  # noqa: E402


def _run_engine(tmp_path, events):
    shutil.copytree(REPO / "src" / "user", tmp_path / "src" / "user",
                    ignore=shutil.ignore_patterns("__pycache__", "*.skel.h"))
    shutil.copytree(REPO / "config", tmp_path / "config")      # engine loads config/sensitive_paths.yaml at start-up
    proc = subprocess.Popen(
        [sys.executable, str(tmp_path / "src" / "user" / "graphengine.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert "Active" in proc.stdout.readline()          # banner => imports done, loop is running
    for ev in events:
        proc.stdin.write(json.dumps(ev) + "\n")
    proc.stdin.flush()
    time.sleep(0.7)
    proc.send_signal(signal.SIGINT)                     # engine saves the GEXF on KeyboardInterrupt
    proc.communicate(timeout=30)
    return nx.read_gexf(tmp_path / "output" / "system_behavior_graph.gexf")


def _chain_events(with_child_start):
    """init-ish parent (100) -> forks 200 -> 200 execs cat, forks 300 -> 300 execs ls."""
    def fork(pid, start, child_pid, child_start):
        ev = {"type_id": 2, "event": "FORK", "pid": pid, "ppid": 1, "comm": "bash",
              "child_pid": child_pid, "timestamp_ns": start + 1, "start_time_ns": start}
        if with_child_start:
            ev["child_start_time_ns"] = child_start
        return ev

    def execve(pid, start, target):
        return {"type_id": 1, "event": "EXEC", "pid": pid, "ppid": 1, "uid": 1000, "gid": 1000,
                "comm": "bash", "target": target, "timestamp_ns": start + 5, "start_time_ns": start}

    return [
        fork(100, 1000, 200, 5000),
        execve(200, 5000, "/bin/cat"),
        fork(200, 5000, 300, 9000),
        execve(300, 9000, "/bin/ls"),
    ]


def test_child_node_matches_child_events_and_chain_reaches_root(tmp_path):
    G = _run_engine(tmp_path, _chain_events(with_child_start=True))
    procs = sorted(n for n, d in G.nodes(data=True) if d.get("type") == "process")
    assert procs == ["(100, 1000)", "(200, 5000)", "(300, 9000)"]      # exactly one node per process, no ghosts

    root, chain, _ = find_root_cause(G, "(300, 9000)")
    assert root == "(100, 1000)"
    assert chain == ["(100, 1000)", "(200, 5000)", "(300, 9000)"]


def test_old_monitor_without_child_start_falls_back_but_still_runs(tmp_path):
    """Documents the legacy behaviour: no child_start_time_ns -> ghost nodes (what the fix removes)."""
    G = _run_engine(tmp_path, _chain_events(with_child_start=False))
    procs = {n for n, d in G.nodes(data=True) if d.get("type") == "process"}
    assert "(200, 1000)" in procs        # ghost keyed by the PARENT's start time
    assert "(200, 5000)" in procs        # the real node created by the child's own EXEC


def test_opens_edge_carries_read_write_flags(tmp_path):
    def op(target, ts, **mode):
        return {"type_id": 4, "event": "OPEN", "pid": 200, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "scp",
                "target": target, "assigned_fd": 3, "intent": None, "timestamp_ns": ts, "start_time_ns": 5000, **mode}

    G = _run_engine(tmp_path, [
        op("/a/.env", 1, read=False, write=True),
        op("/b/.env", 2, read=True, write=False),
        op("/b/.env", 3, read=False, write=True),      # same edge: the earlier read must survive
        op("/c/.env", 4),                              # older monitor: no flags
    ])
    edges = {t: (d.get("read"), d.get("write")) for _, t, d in G.edges(data=True)}
    assert edges == {"/a/.env": (False, True), "/b/.env": (True, True), "/c/.env": (None, None)}

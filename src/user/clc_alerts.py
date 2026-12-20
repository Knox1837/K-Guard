"""
Hand-off between the CLC daemon and the graph engine.

The daemon used to read system_behavior_graph.gexf, mark the node and write it back. That never
worked: it looked for a node called "proc_<pid>" (real IDs are (pid, start_time)), and even with
the right ID graphengine rewrites the file from memory every 5s, silently discarding the mark and
racing with its own writes. Now the daemon only publishes the set of currently confirmed hidden
PIDs (atomic write of output/clc_alerts.json) and the graph engine applies the marks to its own
in-memory graph before each save.
"""
import json
import os
import re
from pathlib import Path

OUTPUT_DIR = Path(__file__).resolve().parents[2] / "output"
ALERTS_FILE = OUTPUT_DIR / "clc_alerts.json"

HIDDEN_STATUS = "ROOTKIT_HIDDEN"
_STR_NODE = re.compile(r"^\(\s*(\d+)\s*,\s*\d+\s*\)$")      # GEXF round-trips (pid, start) as "(pid, start)"


def write_hidden_pids(pids, path=ALERTS_FILE):
    """Atomically publish the current set of confirmed hidden PIDs (daemon side)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"hidden_pids": sorted(int(p) for p in pids)}))
    os.replace(tmp, path)


def read_hidden_pids(path=ALERTS_FILE):
    """Currently confirmed hidden PIDs; empty set if the file is missing or unreadable."""
    try:
        return {int(p) for p in json.loads(Path(path).read_text()).get("hidden_pids", [])}
    except (OSError, ValueError, AttributeError, TypeError):
        return set()


def _node_pid(node):
    if isinstance(node, tuple) and node:
        return node[0]
    if isinstance(node, str):
        m = _STR_NODE.match(node)
        return int(m.group(1)) if m else None
    return None


def apply_hidden_marks(G, hidden_pids):
    """
    Mark live process nodes whose PID is in hidden_pids. Terminated nodes are skipped so a reused
    PID's old incarnation isn't touched. Marks are sticky once set. Returns the nodes newly marked.
    """
    marked = []
    if not hidden_pids:
        return marked
    for node, attrs in G.nodes(data=True):
        if attrs.get("type") != "process" or attrs.get("status") == "terminated":
            continue
        if _node_pid(node) in hidden_pids and attrs.get("status") != HIDDEN_STATUS:
            attrs["status"] = HIDDEN_STATUS
            attrs["security_label"] = HIDDEN_STATUS     # graph.py already renders security_label in red
            marked.append(node)
    return marked

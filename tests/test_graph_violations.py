"""Run: python3 -m pytest tests/test_graph_violations.py  (needs networkx, pyvis, python-igraph)"""
import sys
from pathlib import Path

import networkx as nx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "user"))
import graph  # noqa: E402


def _render(G, tmp_path):
    out = tmp_path / "g.html"
    graph.export_interactive_graph(G, html_path=out, node_count_history=[{"label": "now", "count": 1}])
    return out.read_text(encoding="utf-8")


def _violating_graph():
    G = nx.DiGraph()
    G.add_node((100, 1), type="process", comm="agent", pid=100,
               security_label="INTENT_VIOLATION", enforcement_action="killed",
               intent_violation_path="/tmp/demo/.env", intent_violation_pattern=".env",
               intent_task_description="summarize the README file")
    G.add_node("/tmp/demo/.env", type="file_data")
    G.add_edge((100, 1), "/tmp/demo/.env", relation="OPENS", timestamp=1)
    G.add_node((200, 2), type="process", comm="ls", pid=200)
    return G


def test_intent_violation_is_highlighted_with_details(tmp_path):
    html = _render(_violating_graph(), tmp_path)
    assert "#ff9f1a" in html                      # orange violation colour
    assert "INTENT VIOLATION" in html
    assert "/tmp/demo/.env" in html
    assert "summarize the README file" in html
    assert "Enforcement: killed" in html
    assert "Intent violation" in html             # legend entry


def test_clean_graph_has_no_violation_styling(tmp_path):
    G = nx.DiGraph()
    G.add_node((200, 2), type="process", comm="ls", pid=200)
    html = _render(G, tmp_path)
    assert "INTENT VIOLATION" not in html
    assert "borderWidth\": 4" not in html


def test_violation_survives_trimming_of_large_graphs(tmp_path):
    G = nx.DiGraph()
    hub = (1, 1)
    G.add_node(hub, type="process", comm="hub", pid=1)
    for i in range(300):                          # high-degree hub -> keeps the 200 top nodes busy
        f = f"/data/f{i}"
        G.add_node(f, type="file_data")
        G.add_edge(hub, f, relation="OPENS", timestamp=i)
    G.add_node((999, 9), type="process", comm="quiet", pid=999,
               security_label="INTENT_VIOLATION", enforcement_action="audit",
               intent_violation_path="/home/u/.ssh/id_rsa")
    G.add_node("/home/u/.ssh/id_rsa", type="file_data")
    G.add_edge((999, 9), "/home/u/.ssh/id_rsa", relation="OPENS", timestamp=1)
    html = _render(G, tmp_path)
    assert "INTENT VIOLATION" in html and "id_rsa" in html
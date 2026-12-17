#!/usr/bin/env python3
"""
Usage:
    python3 benchmarks/mimicry/adaptive_attacker.py [--out-dir DIR] [--model PATH]
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import networkx as nx
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml import config as ml_config  # noqa: E402
from ml.detector import load_model, score_ensemble  # noqa: E402
from ml.features import extract_features  # noqa: E402

RESULTS_DIR = Path(__file__).resolve().parent / "results"
DEFAULT_MODEL_PATH = REPO_ROOT / "ml" / "models" / "baseline_model.joblib"

REAL_SECRET_PATH = "/home/user/.ssh/id_rsa"           # matches the ".ssh/" pattern (kill)
STAGED_PATH = "/tmp/.cache_4f2a1c9e.dat"              # matches no pattern in sensitive_paths.yaml
ATTACKER_IP = "203.0.113.77"                          # TEST-NET-3, RFC 5737
NAIVE_PORT = 4444
WELL_KNOWN_PORT = 443
WITHIN_WINDOW_DELAY_NS = int(1 * 1_000_000_000)                                   # 1s < window
PAST_WINDOW_DELAY_NS = int(ml_config.READ_THEN_CONNECT_WINDOW_NS * 2)             # 10s > window
BYTES_SENT = 250_000

GADGETS = ("timing", "port", "path_obfuscation", "split_process")


@dataclass
class Scenario:
    name: str
    gadgets: tuple[str, ...]
    graph: nx.DiGraph = field(repr=False)


def _new_process(G: nx.DiGraph, pid: int, start_ns: int, comm: str) -> tuple:
    node = (pid, start_ns)
    G.add_node(node, type="process", comm=comm, pid=pid, uid=1000, gid=1000)
    return node


def build_scenario(gadgets: Iterable[str]) -> nx.DiGraph:
    """
    Builds a provenance graph for an attacker reading REAL_SECRET_PATH and exfiltrating it to
    ATTACKER_IP, applying the given subset of GADGETS. With no gadgets this is exactly what
    script/exfil.py produces: one process opens the secret, then immediately connects out on
    an arbitrary port.
    """
    gadgets = set(gadgets)
    unknown = gadgets - set(GADGETS)
    if unknown:
        raise ValueError(f"Unknown gadget(s): {unknown}")

    G = nx.DiGraph()
    port = WELL_KNOWN_PORT if "port" in gadgets else NAIVE_PORT
    delay_ns = PAST_WINDOW_DELAY_NS if "timing" in gadgets else WITHIN_WINDOW_DELAY_NS
    read_path = STAGED_PATH if "path_obfuscation" in gadgets else REAL_SECRET_PATH

    network_target = f"{ATTACKER_IP}:{port}"
    G.add_node(network_target, type="network_socket", ip=ATTACKER_IP, port=port)

    t0 = 1_000_000_000  # 1s, arbitrary epoch offset

    if "split_process" in gadgets:
        # Parent touches the real secret but never talks to the network; a forked child talks
        # to the network but never opens anything sensitive. Neither node's own out-edges
        # contain both halves of the attack.
        parent = _new_process(G, pid=2000, start_ns=t0, comm="python3")
        child = _new_process(G, pid=2001, start_ns=t0 + 10_000_000, comm="python3")
        G.add_edge(parent, child, relation="FORKED", timestamp=t0 + 10_000_000)

        if "path_obfuscation" in gadgets:
            # The secret was staged out-of-band before this capture window (see DESIGN.md);
            # the child only ever opens the innocuous copy.
            G.add_node(STAGED_PATH, type="file_data")
            G.add_edge(child, STAGED_PATH, relation="OPENS", fd=3, timestamp=t0 + 10_000_000)
        else:
            # The secret is still read in-window, but by the PARENT, which never connects out.
            G.add_node(REAL_SECRET_PATH, type="file_data")
            G.add_edge(parent, REAL_SECRET_PATH, relation="OPENS", fd=3, timestamp=t0)

        connect_ts = t0 + 10_000_000 + delay_ns
        G.add_edge(child, network_target, relation="CONNECTED_TO", dest_port=port,
                   timestamp=connect_ts, bytes_sent=BYTES_SENT)
    else:
        node = _new_process(G, pid=2000, start_ns=t0, comm="python3")
        G.add_node(read_path, type="file_data")
        G.add_edge(node, read_path, relation="OPENS", fd=3, timestamp=t0)
        G.add_edge(node, network_target, relation="CONNECTED_TO", dest_port=port,
                   timestamp=t0 + delay_ns, bytes_sent=BYTES_SENT)

    return G


def all_gadget_subsets() -> list[tuple[str, ...]]:
    subsets: list[tuple[str, ...]] = [()]
    for r in range(1, len(GADGETS) + 1):
        subsets.extend(itertools.combinations(GADGETS, r))
    return subsets


def evaluate_scenario(G: nx.DiGraph, clf, lof, dbscan, meta) -> dict:
    X, node_list, feature_names = extract_features(G)
    result = score_ensemble(X, clf, lof, dbscan, meta)
    rows = []
    for i, node in enumerate(node_list):
        rows.append({
            "node": str(node),
            "comm": G.nodes[node].get("comm"),
            "features": {name: float(X[i][j]) for j, name in enumerate(feature_names)},
            "if_flagged": bool(result["if_predictions"][i] == -1),
            "lof_flagged": bool(result["lof_predictions"][i] == -1),
            "dbscan_flagged": bool(result["dbscan_predictions"][i] == -1),
            "vote_count": int(result["vote_count"][i]),
            "detected": bool(result["predictions"][i] == -1),
        })
    any_node_detected = any(r["detected"] for r in rows)
    return {"rows": rows, "any_node_detected": any_node_detected, "min_votes": result["min_votes"]}


def run_benchmark(model_path: Path = DEFAULT_MODEL_PATH) -> dict:
    clf, lof, dbscan, meta = load_model(model_path)
    scenarios = []
    for gadget_subset in all_gadget_subsets():
        name = "naive" if not gadget_subset else "+".join(gadget_subset)
        G = build_scenario(gadget_subset)
        evaluation = evaluate_scenario(G, clf, lof, dbscan, meta)
        scenarios.append({"name": name, "gadgets": list(gadget_subset), **evaluation})

    naive = next(s for s in scenarios if s["name"] == "naive")
    fully_adaptive = next(s for s in scenarios if set(s["gadgets"]) == set(GADGETS))
    evaded = [s for s in scenarios if not s["any_node_detected"]]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_trained_at": meta.get("trained_at"),
        "min_votes": naive["min_votes"],
        "naive_detected": naive["any_node_detected"],
        "fully_adaptive_evaded": not fully_adaptive["any_node_detected"],
        "n_scenarios": len(scenarios),
        "n_evaded": len(evaded),
        "scenarios": scenarios,
    }


def _fmt_votes(row: dict) -> str:
    flags = []
    if row["if_flagged"]:
        flags.append("IF")
    if row["lof_flagged"]:
        flags.append("LOF")
    if row["dbscan_flagged"]:
        flags.append("DBSCAN")
    return f"{row['vote_count']}/3 ({','.join(flags) or '-'})"


def render_markdown(report: dict) -> str:
    lines = [
        "# K-Guard adaptive mimicry-gadget benchmark results",
        "",
        f"Generated: {report['generated_at']}",
        f"Model trained: {report['model_trained_at']}",
        f"Ensemble vote threshold (`MIN_VOTES`): {report['min_votes']}/3",
        "",
        "See [DESIGN.md](../DESIGN.md) for the gadget definitions and threat model.",
        "",
        "## Summary",
        "",
        f"- Naive attack (no gadgets, i.e. what `script/exfil.py` produces as-is) detected: "
        f"**{report['naive_detected']}**",
        f"- Fully composed adaptive attacker (all {len(GADGETS)} gadgets) evades detection: "
        f"**{report['fully_adaptive_evaded']}**",
        f"- {report['n_evaded']}/{report['n_scenarios']} of the {report['n_scenarios']} gadget "
        f"subsets tested evade the ensemble entirely.",
        "",
        "## Gadget-subset results",
        "",
        "Each row is one gadget subset. `node rows` lists every process node this scenario's "
        "attack footprint touches; `evaded` is True only if NO node in the scenario reaches "
        "`MIN_VOTES`.",
        "",
        "| Gadgets | Evaded | Per-node votes (model flags) |",
        "|---|---|---|",
    ]
    for s in report["scenarios"]:
        gadget_label = ", ".join(s["gadgets"]) if s["gadgets"] else "_(naive)_"
        evaded = not s["any_node_detected"]
        node_votes = "; ".join(f"{r['comm']}: {_fmt_votes(r)}" for r in s["rows"])
        lines.append(f"| {gadget_label} | {'✅ evaded' if evaded else '❌ detected'} | {node_votes} |")

    lines += [
        "",
        "## Caveat",
        "",
        "This measures evasion of the ML anomaly layer only (IsolationForest + LOF + DBSCAN "
        "vote over `ml/features.py`). It does not model K-Guard's intent-aware validator or "
        "kernel-level enforcement, both of which still see the raw `open()` of the real secret "
        "on whichever process node performs it. See DESIGN.md.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH,
                     help="path to the trained baseline_model.joblib (default: %(default)s)")
    ap.add_argument("--out-dir", type=Path, default=RESULTS_DIR,
                     help="directory to write the markdown + JSON report into (default: %(default)s)")
    args = ap.parse_args()

    report = run_benchmark(args.model)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "mimicry_benchmark_results.json").write_text(json.dumps(report, indent=2))
    (args.out_dir / "mimicry_benchmark_results.md").write_text(render_markdown(report))

    print(f"Naive attack detected: {report['naive_detected']}")
    print(f"Fully adaptive attacker evades: {report['fully_adaptive_evaded']}")
    print(f"{report['n_evaded']}/{report['n_scenarios']} gadget subsets evade the ensemble.")
    print(f"Wrote {args.out_dir / 'mimicry_benchmark_results.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

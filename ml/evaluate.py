"""
Reproducible scoreboard for the detector: runs ml.detector.analyze() on every clean and attack capture
and reports how many alerts the clean sessions raise and whether each attack is caught.

    python3 -m ml.evaluate
    python3 -m ml.evaluate --attack-sink 127.0.0.1:9999 --attack-sink 10.0.0.5:443
    python3 -m ml.evaluate --update-baseline      # overwrite docs/eval_baseline.json with this run

Reads   output/baseline_captures/*.gexf   clean sessions: every HIGH block is a false positive
        output/attack_captures/*.gexf     captures taken while running script/exfil.py, script/revsh.py, ...
Writes  output/eval_results.json          this run
        docs/eval_baseline.json           the FIRST run only (the reference to compare later runs with)

Ground truth for attack captures: a capture does not say which process was the attack, so the attack
process is taken to be any process that connected to an "attack sink". By default that is a loopback
address on a port outside ml.config.WELL_KNOWN_PORTS, which is where the simulators in script/ send
(a local `nc -lvnp <port>` listener). Pass --attack-sink ip:port (repeatable) when a capture used
something else: it is added to the default, not a replacement, so the other captures in the run keep
their labels. This is independent of the detector's own verdict, so a missed attack shows as missed.

An attack process counts as caught when it is HIGH itself, or a process it descends from / a process
it forked (directly or indirectly, FORKED edges only) is HIGH.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

from . import config
from .detector import MODEL_PATH, analyze, load_model

BASE_DIR = Path(__file__).resolve().parent.parent
BASELINE_DIR = BASE_DIR / "output" / "baseline_captures"
ATTACK_DIR = BASE_DIR / "output" / "attack_captures"
RESULTS_PATH = BASE_DIR / "output" / "eval_results.json"
BASELINE_COPY_PATH = BASE_DIR / "docs" / "eval_baseline.json"

LOOPBACK_IP = "127.0.0.1"


def _sorted_counts(counter: Counter) -> dict:
    """Most frequent first, ties by name, so the JSON is stable from run to run."""
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))


def _summarize(analysis) -> dict:
    """HIGH blocks (nested descendants are counted separately, not as blocks), MEDIUM and LOW flags."""
    return {
        "n_processes": len(analysis.node_list),
        "high_blocks": len(analysis.high),
        "high_by_reason": _sorted_counts(Counter(h.reason for h in analysis.high)),
        "high_by_comm": _sorted_counts(Counter(h.comm for h in analysis.high)),
        "high_by_reason_and_comm": _sorted_counts(Counter(f"{h.reason}:{h.comm}" for h in analysis.high)),
        "nested_descendants": sum(len(h.descendants) for h in analysis.high),
        "medium_flags": len(analysis.medium),
        "medium_by_comm": _sorted_counts(Counter(m.comm for m in analysis.medium)),
        "low_flags": len(analysis.low),
        "low_by_comm": _sorted_counts(Counter(l.comm for l in analysis.low)),
        "model_votes": analysis.to_dict()["model_votes"],
    }


def evaluate_clean(path: Path, model) -> dict:
    return {"session": path.name, **_summarize(analyze(nx.read_gexf(path), model=model))}


def _is_attack_sink(G: nx.DiGraph, target, data: dict, sinks: frozenset) -> bool:
    if str(target) in sinks:   # explicit sinks add to the default below, they don't replace it
        return True
    node = G.nodes.get(target, {})
    try:
        port = int(data.get("dest_port") or node.get("port"))
    except (TypeError, ValueError):
        return False
    return str(node.get("ip") or str(target).rsplit(":", 1)[0]) == LOOPBACK_IP and port not in config.WELL_KNOWN_PORTS


def find_attack_processes(G: nx.DiGraph, sinks: frozenset = frozenset()) -> dict:
    """process node -> sorted list of the attack sinks it connected to (see the module docstring)."""
    found: dict = {}
    for node, target, data in G.edges(data=True):
        if (data.get("relation") == "CONNECTED_TO" and G.nodes[node].get("type") == "process"
                and _is_attack_sink(G, target, data, sinks)):
            found.setdefault(node, set()).add(str(target))
    return {node: sorted(targets) for node, targets in found.items()}


def _fork_lineage(G: nx.DiGraph, node, forward: bool) -> list:
    """Processes reachable from `node` over FORKED edges only: descendants (forward) or ancestors."""
    seen, frontier = [], [node]
    visited = {node}
    while frontier:
        nxt = []
        for n in frontier:
            edges = G.out_edges(n, data=True) if forward else G.in_edges(n, data=True)
            for u, v, data in edges:
                other = v if forward else u
                if data.get("relation") == "FORKED" and other not in visited:
                    visited.add(other)
                    seen.append(other)
                    nxt.append(other)
        frontier = nxt
    return seen


def evaluate_attack(path: Path, model, sinks: frozenset = frozenset()) -> dict:
    G = nx.read_gexf(path)
    analysis = analyze(G, model=model)
    high = {h.node: h for h in analysis.high}
    nested_under = {d.node: h.node for h in analysis.high for d in h.descendants}
    medium = {m.node for m in analysis.medium}

    attacks = []
    for node, targets in find_attack_processes(G, sinks).items():
        via, hit = "missed", None
        if node in high:
            via, hit = "self", node
        else:
            for relation, forward in (("ancestor", False), ("descendant", True)):
                hit = next((n for n in _fork_lineage(G, node, forward) if n in high), None)
                if hit is not None:
                    via = relation
                    break
        attacks.append({
            "node": str(node),
            "comm": G.nodes[node].get("comm", "unknown"),
            "sinks": targets,
            "detected": hit is not None,
            "via": via,                                    # self | ancestor | descendant | missed
            "high_node": None if hit is None else str(hit),
            "high_reason": None if hit is None else high[hit].reason,
            "nested_under": None if node not in nested_under else str(nested_under[node]),
            "medium": node in medium,                      # MEDIUM does not count as caught
            "ml_votes": next(
                ({name: bool(analysis.ensemble[key][i] == -1)
                  for name, key in (("IF", "if_predictions"), ("LOF", "lof_predictions"),
                                    ("DBSCAN", "dbscan_predictions"))}
                 for i, n in enumerate(analysis.node_list) if n == node), None),
        })
    attacks.sort(key=lambda a: a["node"])

    attack_related = {a["high_node"] for a in attacks if a["detected"]}
    return {
        "capture": path.name,
        "attack_processes": attacks,
        "n_attack_processes": len(attacks),
        "n_detected": sum(a["detected"] for a in attacks),
        # None = no attack process could be identified, so the capture cannot be scored.
        "detected": all(a["detected"] for a in attacks) if attacks else None,
        "other_high_blocks": sum(1 for h in analysis.high if str(h.node) not in attack_related),
        **_summarize(analysis),
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(*args: str):
    try:
        out = subprocess.run(["git", "-C", str(BASE_DIR), *args], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def run_evaluation(baseline_dir: Path = BASELINE_DIR, attack_dir: Path = ATTACK_DIR,
                   model_path: Path = MODEL_PATH, sinks=()) -> dict:
    sinks = frozenset(sinks)
    model = load_model(model_path)
    meta = model[3]
    clean = [evaluate_clean(p, model) for p in sorted(Path(baseline_dir).glob("*.gexf"))]
    attacks = [evaluate_attack(p, model, sinks) for p in sorted(Path(attack_dir).glob("*.gexf"))]

    reason_totals, comm_totals = Counter(), Counter()
    for c in clean:
        reason_totals.update(c["high_by_reason"])
        comm_totals.update(c["high_by_comm"])
    scored = [a for a in attacks if a["detected"] is not None]
    dirty = _git("status", "--porcelain")
    return {
        "run": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "git_commit": _git("rev-parse", "HEAD"),
            "git_dirty": None if dirty is None else bool(dirty),
            "model_path": str(Path(model_path).resolve().relative_to(BASE_DIR))
                          if Path(model_path).resolve().is_relative_to(BASE_DIR) else str(model_path),
            "model_sha256": _sha256(Path(model_path)),
            "model_trained_at": meta.get("trained_at"),
            "model_train_sessions": meta.get("train_sessions"),
            "attack_sink_rule": " or ".join([f"{LOOPBACK_IP} on a port outside ml.config.WELL_KNOWN_PORTS",
                                             *sorted(sinks)]),
        },
        "summary": {
            "clean_sessions": len(clean),
            "clean_processes": sum(c["n_processes"] for c in clean),
            "clean_high_blocks": sum(c["high_blocks"] for c in clean),
            "clean_high_by_reason": _sorted_counts(reason_totals),
            "clean_high_by_comm": _sorted_counts(comm_totals),
            "clean_nested_descendants": sum(c["nested_descendants"] for c in clean),
            "clean_medium_flags": sum(c["medium_flags"] for c in clean),
            "clean_low_flags": sum(c["low_flags"] for c in clean),
            "attack_captures": len(attacks),
            "attack_captures_scored": len(scored),
            "attack_captures_detected": sum(1 for a in scored if a["detected"]),
            "attack_processes": sum(a["n_attack_processes"] for a in attacks),
            "attack_processes_detected": sum(a["n_detected"] for a in attacks),
        },
        "clean": clean,
        "attacks": attacks,
    }


def _fmt_counts(counts: dict, limit: int = 6) -> str:
    items = [f"{k}={v}" for k, v in list(counts.items())[:limit]]
    if len(counts) > limit:
        items.append(f"+{len(counts) - limit} more")
    return ", ".join(items) or "-"


def render_table(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"Model trained {report['run']['model_trained_at']}  sha256={report['run']['model_sha256'][:12]}",
        "",
        "CLEAN SESSIONS (every HIGH block is a false positive; nested descendants and MEDIUM not counted as blocks)",
        f"{'session':<40} {'procs':>6} {'HIGH':>5} {'nested':>7} {'MED':>4} {'LOW':>4}  by reason / by comm",
    ]
    for c in report["clean"]:
        lines.append(f"{c['session']:<40} {c['n_processes']:>6} {c['high_blocks']:>5} "
                     f"{c['nested_descendants']:>7} {c['medium_flags']:>4} {c['low_flags']:>4}  "
                     f"{_fmt_counts(c['high_by_reason'])} / {_fmt_counts(c['high_by_comm'])}")
    lines.append(f"{'TOTAL':<40} {s['clean_processes']:>6} {s['clean_high_blocks']:>5} "
                 f"{s['clean_nested_descendants']:>7} {s['clean_medium_flags']:>4} {s['clean_low_flags']:>4}  "
                 f"{_fmt_counts(s['clean_high_by_reason'])} / {_fmt_counts(s['clean_high_by_comm'])}")
    lines += [
        "",
        "ATTACK CAPTURES (attack process, or a process it descends from / forked, is HIGH)",
        f"{'capture':<28} {'caught':>7}  {'other HIGH':>10} {'MED':>4} {'LOW':>4}  attack processes",
    ]
    for a in report["attacks"]:
        procs = "; ".join(
            f"{p['comm']}->{','.join(p['sinks'])}: "
            + (f"{p['via']} ({p['high_reason']})" if p["detected"] else "MISSED")
            for p in a["attack_processes"]
        ) or "no attack process identified (pass --attack-sink)"
        caught = "n/a" if a["detected"] is None else f"{a['n_detected']}/{a['n_attack_processes']}"
        lines.append(f"{a['capture']:<28} {caught:>7}  {a['other_high_blocks']:>10} {a['medium_flags']:>4} {a['low_flags']:>4}  {procs}")
    lines.append(f"{'TOTAL':<28} {s['attack_processes_detected']}/{s['attack_processes']:<5} "
                 f"attack processes caught; {s['attack_captures_detected']}/{s['attack_captures_scored']} "
                 f"scored captures fully caught")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Score the detector on clean and attack captures.")
    ap.add_argument("--baseline-dir", type=Path, default=BASELINE_DIR,
                    help="folder of CLEAN .gexf sessions (default: output/baseline_captures)")
    ap.add_argument("--attack-dir", type=Path, default=ATTACK_DIR,
                    help="folder of .gexf captures taken DURING attacks (default: output/attack_captures)")
    ap.add_argument("--model", type=Path, default=MODEL_PATH,
                    help="trained baseline_model.joblib (default: %(default)s)")
    ap.add_argument("--attack-sink", action="append", default=[], metavar="IP:PORT",
                    help="extra destination the attack connected to (repeatable), in addition to the "
                         "default: loopback on an uncommon port")
    ap.add_argument("--out", type=Path, default=RESULTS_PATH, help="where to write the JSON (default: %(default)s)")
    ap.add_argument("--baseline-copy", type=Path, default=BASELINE_COPY_PATH,
                    help="reference copy, written only if it does not exist yet (default: %(default)s)")
    ap.add_argument("--update-baseline", action="store_true",
                    help="overwrite the reference copy with this run")
    args = ap.parse_args()

    report = run_evaluation(args.baseline_dir, args.attack_dir, args.model, args.attack_sink)
    if not report["clean"] and not report["attacks"]:
        print(f"No .gexf captures found in {args.baseline_dir} or {args.attack_dir}.")
        return 1

    print(render_table(report))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nWrote {args.out}")
    if args.update_baseline or not args.baseline_copy.exists():
        args.baseline_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.out, args.baseline_copy)
        print(f"Wrote {args.baseline_copy} (reference copy)")
    else:
        print(f"Kept existing {args.baseline_copy} (pass --update-baseline to replace it)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

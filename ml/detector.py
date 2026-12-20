"""
Loads the saved CPG, extracts features via ml/features.py, fits an IsolationForest, and prints a threat report with root cause attribution.
"""

import sys
import os
from pathlib import Path

import networkx as nx
import numpy as np
import joblib

from . import config
from .features import extract_features, _edge_timestamp

sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "user"), # to add src/user for provenance.py import
)
from provenance import find_root_cause, format_chain  # noqa: E402
from sensitive_paths import get_sensitive_paths_config  # noqa: E402

_SP_CFG = get_sensitive_paths_config()


def _is_strong_sensitive(path: str) -> bool:
    """
    True for secrets (keys, credentials, shadow, ...). False for patterns config/sensitive_paths.yaml marks
    `audit` (/etc/passwd, *_history, /root/): nearly every process opens those (a terminal launcher reads
    /etc/passwd and ~/.bash_history), so they cannot anchor the split rule on their own.
    """
    if _SP_CFG.is_ignored(path):
        return False
    pattern = _SP_CFG.pattern_for(path)
    if pattern is None:
        return False
    return (pattern.enforcement or _SP_CFG.default_enforcement) not in (None, "audit")

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "output"
GEXF_FILE = OUTPUT_DIR / "system_behavior_graph.gexf"
MODEL_PATH = Path(__file__).resolve().parent / "models" / "baseline_model.joblib"

def load_graph(path: Path = GEXF_FILE) -> nx.DiGraph:
    print("Loading saved behavioral structure graph...")
    return nx.read_gexf(path)

def load_model(path: Path = MODEL_PATH):
    if not path.exists():
        raise FileNotFoundError(...)
    bundle = joblib.load(path)
    return bundle["model"], bundle.get("lof_model"), bundle.get("dbscan_model"), bundle["meta"]

MIN_VOTES = 2

# Descendant alerts: caps so a false alarm on a busy parent cannot flood the report.
INHERIT_MAX_DEPTH = 5
INHERIT_MAX_PER_SEED = 25

# Processes that legitimately read a sensitive file and then connect out (ssh reads ~/.ssh, git reads
# credentials, ...). NOTE: comm is attacker-influenceable (a process can rename itself), so keep this short.
READ_THEN_CONNECT_ALLOW_COMMS = {"ssh", "scp", "sftp", "git", "git-remote-http", "rsync"}

# Split-attack rule: a sensitive open by a parent and an uncommon-port connect by a DIRECT forked child must fall
# within this window (ns). Generous enough for a deliberate delay, tight enough that a long-lived parent (an IDE
# that opened a config file hours ago) doesn't match every later dev server its terminal starts.
SPLIT_WINDOW_NS = 60 * 1_000_000_000

# ML-only flags (no semantic signal) are listed as low confidence, capped so they can't flood the report.
LOW_CONF_PRINT_CAP = 20


def score_ensemble(X: np.ndarray, clf, lof, dbscan, meta: dict, min_votes: int = MIN_VOTES) -> dict:
    """
    Runs the same IsolationForest + LOF + DBSCAN majority-vote logic used at detection time
    against an arbitrary feature matrix X. Shared by run_detection() (live/offline captures)
    and benchmarks/mimicry/ (synthetic evasion graphs), so both use one definition of "detected".

    Returns a dict with per-model scores/predictions, the vote_count per row, and the final
    ensemble `predictions` (-1 anomalous, 1 benign).
    """
    threshold = meta["threshold"]
    scores = clf.decision_function(X)
    if_predictions = np.where(scores < threshold, -1, 1)

    lof_scores = None
    lof_predictions = np.ones(X.shape[0], dtype=int)
    if lof is not None and "lof_threshold" in meta:
        lof_threshold = meta["lof_threshold"]
        lof_scores = lof.decision_function(X)
        lof_predictions = np.where(lof_scores < lof_threshold, -1, 1)

    dbscan_scores = None
    dbscan_predictions = np.ones(X.shape[0], dtype=int)
    if dbscan is not None and "dbscan_threshold" in meta:
        dbscan_threshold = meta["dbscan_threshold"]
        dbscan_scores = dbscan.decision_function(X)
        dbscan_predictions = np.where(dbscan_scores < dbscan_threshold, -1, 1)

    vote_count = (
        (if_predictions == -1).astype(int)
        + (lof_predictions == -1).astype(int)
        + (dbscan_predictions == -1).astype(int)
    )
    predictions = np.where(vote_count >= min_votes, -1, 1)
    return {
        "if_scores": scores,
        "if_predictions": if_predictions,
        "lof_scores": lof_scores,
        "lof_predictions": lof_predictions,
        "dbscan_scores": dbscan_scores,
        "dbscan_predictions": dbscan_predictions,
        "vote_count": vote_count,
        "predictions": predictions,
        "min_votes": min_votes,
    }


def run_detection(G: nx.DiGraph):
    """
    Runs the detector on the given causal provenance graph and prints a report.

    Two tiers:
      HIGH  - a semantic rule fired (sensitive read followed by an outbound connection, comm not
              allowlisted) or the kernel/intent engine labelled the process. Also covers descendants of
              a HIGH process. These are the alerts.
      LOW   - flagged only by the ML ensemble, with no semantic signal. Listed briefly at the end and
              NOT used as a seed for descendant inheritance (one noisy ML flag used to become ~11 alerts).
    """
    X, node_list, feature_names = extract_features(G)
    print(f"Advanced data matrix prepared. Evaluated {X.shape[0]} footprints "
          f"with {X.shape[1]} metrics each: {feature_names}")

    if X.shape[0] == 0:
        print("No process nodes found in graph")
        return

    clf, lof, dbscan, meta = load_model()
    threshold = meta["threshold"]
    print(f"Using baseline model trained {meta['trained_at']} "
          f"(threshold={threshold:.4f}, target FPR={meta['threshold_fpr_target']:.2%})")

    result = score_ensemble(X, clf, lof, dbscan, meta)
    scores = result["if_scores"]
    if_predictions = result["if_predictions"]
    lof_scores = result["lof_scores"]
    lof_predictions = result["lof_predictions"]
    dbscan_scores = result["dbscan_scores"]
    dbscan_predictions = result["dbscan_predictions"]
    predictions = result["predictions"]

    print("\nK-GUARD ML CONTENT-AWARE THREAT REPORT")
    mttrc_samples = []
    len_idx = feature_names.index("max_len")
    entropy_idx = feature_names.index("max_entropy")
    sensitive_idx = feature_names.index("contains_sensitive")
    sent_idx = feature_names.index("total_bytes_sent_log")
    ratio_idx = feature_names.index("send_recv_ratio")
    correlated_idx = feature_names.index("sensitive_read_then_connect")
    uncommon_idx = feature_names.index("connected_uncommon_port")

    comms = [G.nodes[n].get("comm", "unknown") for n in node_list]

    # HIGH tier: semantic rules or kernel/intent label (independent of the ML models, which cannot
    # separate features that were constant in the baseline).
    row_of = {n: i for i, n in enumerate(node_list)}
    split_child = {}   # child -> parent, filled by rule 2

    def _rule_reason(i, node):
        if comms[i] in READ_THEN_CONNECT_ALLOW_COMMS:
            return None
        # Rule 1: the same process read a sensitive file and then connected out.
        if X[i][correlated_idx] == 1:
            return "sensitive file read followed by outbound connection"
        # Rule 2 (split attack): the process opened a STRONG sensitive file and, shortly after, a DIRECT forked child
        # connected to an uncommon port, so neither process shows both halves on its own. Timestamps are
        # required (missing => no match), and only direct children count: matching any descendant flagged
        # every IDE/terminal ancestor of an attack.
        if X[i][sensitive_idx] == 1:
            open_ts = [_edge_timestamp(data) for _, t, data in G.out_edges(node, data=True)
                       if data.get("relation") == "OPENS" and _is_strong_sensitive(str(t))]
            open_ts = [t for t in open_ts if t is not None]
            matches = []
            if open_ts:
                for child in G.successors(node):
                    j = row_of.get(child)
                    if (G.edges[node, child].get("relation") != "FORKED" or j is None
                            or X[j][uncommon_idx] != 1 or comms[j] in READ_THEN_CONNECT_ALLOW_COMMS):
                        continue
                    conn_ts = [_edge_timestamp(data) for _, _, data in G.out_edges(child, data=True)
                               if data.get("relation") == "CONNECTED_TO"]
                    if any(c is not None and 0 <= c - o <= SPLIT_WINDOW_NS
                           for o in open_ts for c in conn_ts):
                        matches.append(child)
            if matches:
                for child in matches:
                    split_child[child] = node
                return (f"sensitive file opened; forked child {matches[0]} connected to an uncommon "
                        f"port within {SPLIT_WINDOW_NS // 10**9}s")
        return None

    rule_reason = {n: _rule_reason(i, n) for i, n in enumerate(node_list)}
    split_parents = {p for p in split_child.values()}
    high = ({n for n in node_list if rule_reason[n] or G.nodes[n].get("security_label")}
            | set(split_child))
    # Only rule 1 / kernel-label processes seed descendant inheritance. A split-rule parent can be a big
    # long-lived process (terminal, IDE) whose whole subtree is innocent.
    seeds = high - split_parents - set(split_child)

    # A process forked (directly or indirectly) by a HIGH process is suspect too: children of a reverse
    # shell often look like ordinary processes on their own. Depth/size are capped (see INHERIT_* above).
    inherited = {}
    children_of = {seed: [] for seed in seeds}   # seed -> ordered list of its inherited descendants, for the
                                                  # compact nested display below (one full block per seed, not
                                                  # one per descendant).
    direct_parent_of = {}   # descendant -> the process that DIRECTLY forked it (may be another descendant,
                             # not necessarily the seed), so the chain can be followed hop by hop in the report.
    for seed in seeds:
        frontier, found = [seed], 0
        for _ in range(INHERIT_MAX_DEPTH):
            nxt = []
            for parent in frontier:
                for child in G.successors(parent):
                    if (G.edges[parent, child].get("relation") == "FORKED" and child not in high
                            and child not in inherited and found < INHERIT_MAX_PER_SEED):
                        inherited[child] = seed
                        direct_parent_of[child] = parent
                        children_of[seed].append(child)
                        nxt.append(child)
                        found += 1
            frontier = nxt

    def _exec_target(proc_node):
        """Basename of the program a process execve'd, if the graph has an EXECUTES edge for it."""
        targets = [v for _, v, d in G.out_edges(proc_node, data=True) if d.get("relation") == "EXECUTES"]
        return targets[0].rsplit("/", 1)[-1] if targets else None

    def _child_critical_bits(child_node, j):
        """Short critical markers for ONE nested descendant row (not the detailed parent block above)."""
        bits = []
        if X[j][sensitive_idx] == 1:
            bits.append("touched a sensitive target")
        if X[j][correlated_idx] == 1:
            bits.append("read-then-exfil pattern")
        label = G.nodes[child_node].get("security_label")
        if label:
            bits.append(f"KERNEL VERDICT: {label}")
        return bits

    low = []
    for i, node in enumerate(node_list):
        sec_label = G.nodes[node].get("security_label")
        ml_flagged = predictions[i] == -1
        if node not in high:
            if node not in inherited and ml_flagged:
                low.append(i)
            continue  # inherited descendants are reported nested under their seed, below, not standalone

        comm = comms[i]
        print(f"[ANOMALY DETECTED] Process: {node}  comm={comm!r}")
        if rule_reason[node]:
            print(f"   -> TIER: HIGH (rule: {rule_reason[node]})")
        elif sec_label:
            print("   -> TIER: HIGH (kernel/intent verdict)")
        elif node in split_child:
            print(f"   -> TIER: HIGH (uncommon-port connect by child of {split_child[node]}, "
                  f"which opened a sensitive file)")
        else:
            print(f"   -> TIER: HIGH (inherited)")
        if ml_flagged:
            flagged_by = []
            if if_predictions[i] == -1:
                flagged_by.append(f"IsolationForest (score={scores[i]:.4f})")
            if lof_predictions[i] == -1:
                flagged_by.append(f"LOF (score={lof_scores[i]:.4f})")
            if dbscan_predictions[i] == -1:
                flagged_by.append(f"DBSCAN (score={dbscan_scores[i]:.4f})")
            print(f"   -> Flagged by: {', '.join(flagged_by)}")
        if sec_label:
            print(f"   -> KERNEL VERDICT: {sec_label} "
                  f"(fd {G.nodes[node].get('socket_fd')} → stdio {G.nodes[node].get('redirected_fd')}, "
                  f"dest={G.nodes[node].get('redirect_dest_ip')}:{G.nodes[node].get('redirect_dest_port')})")

        print(f"    -> Max Path Length: {X[i][len_idx]} chars | "
              f"Max Randomness (Entropy): {X[i][entropy_idx]:.2f}")
        if X[i][sensitive_idx] == 1:
            print("   -> CRITICAL: This process explicitly touched a sensitive system target!")
        if X[i][correlated_idx] == 1:
            print("   -> CRITICAL: Sensitive file read immediately followed by an outbound "
                  "connection (read-then-exfil pattern)!")
        if X[i][sent_idx] > 0:
            print(f"   -> Outbound data sent (log-scaled): {X[i][sent_idx]:.2f}, "
                  f"log send/recv ratio: {X[i][ratio_idx]:.2f}")

        root, chain, mttrc_ms = find_root_cause(G, node)
        mttrc_samples.append(mttrc_ms)

        if root is not None and root != node:
            print(f"   -> ROOT CAUSE: {root}")
            print(f"   -> CAUSAL CHAIN ({len(chain)} hops): {format_chain(chain)}")
        else:
            print("   -> ROOT CAUSE: no traceable parent — this process is the root")
        print(f"   -> MTTRC: {mttrc_ms:.3f} ms")

        kids = children_of.get(node, [])
        if kids:
            print(f"   -> Descendants of flagged process ({len(kids)}):")
            for child in kids:
                j = row_of[child]
                child_comm = comms[j]
                ran = _exec_target(child)
                line = f"      - {child}  parent={direct_parent_of[child]}  comm={child_comm!r}"
                if ran and ran != child_comm:
                    line += f"  ran={ran!r}"
                bits = _child_critical_bits(child, j)
                if bits:
                    line += f"   [CRITICAL: {', '.join(bits)}]"
                print(line)

    if low:
        print(f"\nLOW-CONFIDENCE ML-ONLY FLAGS ({len(low)}): no semantic signal, not counted as alerts")
        for i in low[:LOW_CONF_PRINT_CAP]:
            models = [name for name, p in (("IF", if_predictions), ("LOF", lof_predictions),
                                           ("DBSCAN", dbscan_predictions)) if p[i] == -1]
            print(f"   - {node_list[i]} comm={comms[i]!r} flagged by {'+'.join(models)}")
        if len(low) > LOW_CONF_PRINT_CAP:
            print(f"   ... and {len(low) - LOW_CONF_PRINT_CAP} more")

    if mttrc_samples:
        mean_mttrc = sum(mttrc_samples) / len(mttrc_samples)
        print(f"\nMean Time To Root Cause across {len(mttrc_samples)} alert(s): "
              f"{mean_mttrc:.3f} ms")

def main():
    G = load_graph()
    run_detection(G)

if __name__ == "__main__":
    main()
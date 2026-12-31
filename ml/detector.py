"""
Loads the saved CPG, extracts features via ml/features.py, fits an IsolationForest, and prints a threat report with root cause attribution.
"""

import re
import sys
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import networkx as nx
import numpy as np
import joblib

from . import config
from .features import extract_features, _edge_timestamp, _sensitive_read_then_connect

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

# Programs that legitimately read a sensitive file and then connect out (ssh reads ~/.ssh, git reads
# credentials, apt's download helpers read /etc/passwd, ...), matched against the path the process execve'd
# (its EXECUTES edge), never against comm: comm is the launcher's name until exec and a process can rename
# itself. Exact absolute paths only: no bare names ("git"), no relative paths, no prefixes or globs (a prefix
# would also match "/usr/lib/apt/methods/../../../tmp/x"). Every entry is a blind spot, so keep this short.
READ_THEN_CONNECT_ALLOW_BINARIES = frozenset({
    "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/rsync",
    "/usr/bin/git", "/usr/lib/git-core/git", "/usr/lib/git-core/git-remote-http", "/usr/lib/git-core/git-remote-https",
    "/usr/lib/apt/methods/http", "/usr/lib/apt/methods/https",
    "/usr/bin/fwupdmgr",   # firmware metadata refresh (systemd timer); its pre-exec setup reads /etc/passwd
})

# The allowlisted programs that can send a file of the user's choosing. For these the exemption covers their own
# config and keys, not a STRONG sensitive file they upload (see _uploaded_secret() in analyze()).
TRANSFER_BINARIES = frozenset({
    "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/rsync",
    "/usr/bin/git", "/usr/lib/git-core/git", "/usr/lib/git-core/git-remote-http", "/usr/lib/git-core/git-remote-https",
})
# These never connect themselves: the ssh child they fork does.
SSH_CHILD_BINARIES = frozenset({"/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/rsync"})

# Split-attack rule: a sensitive open by a parent and an uncommon-port connect by a DIRECT forked child must fall
# within this window (ns). Generous enough for a deliberate delay, tight enough that a long-lived parent (an IDE
# that opened a config file hours ago) doesn't match every later dev server its terminal starts.
SPLIT_WINDOW_NS = 60 * 1_000_000_000

# ML-only flags (no semantic signal) are listed as low confidence, capped so they can't flood the report.
LOW_CONF_PRINT_CAP = 20

# security_label values that only say "this process gained root" (graphengine.py sets PRIVILEGE_ESCALATION on any
# uid != 0 -> 0 credential change, which every sudo / setuid helper does). On their own they are MEDIUM: shown in
# the report, not counted as alerts and not used as seeds for descendant inheritance (with an outbound connection
# in the process's lineage they are HIGH, see _network_origin() in analyze()). Every other label
# (CRITICAL_REVERSE_SHELL_FD_REDIRECT, INTENT_VIOLATION, ROOTKIT_HIDDEN, ...) stays HIGH.
MEDIUM_ONLY_LABELS = {"PRIVILEGE_ESCALATION"}
MEDIUM_PRINT_CAP = 20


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


@dataclass
class Descendant:
    """A process forked (directly or indirectly) by a HIGH seed; reported nested under it, not standalone."""
    node: Any
    row: int                 # index into Analysis.X / node_list
    parent: Any              # the process that DIRECTLY forked it (may be another descendant, not the seed)
    comm: str
    ran: Optional[str]       # basename of the program it execve'd, if the graph has an EXECUTES edge
    critical: List[str]      # short critical markers ("touched a sensitive target", ...)


@dataclass
class HighProcess:
    node: Any
    row: int
    comm: str
    # Why it is HIGH, in the precedence the report uses: "rule1" (same process read a sensitive file and
    # connected out, either order), "rule2" (split attack: this is the parent that opened the file), "privesc_network"
    # (privilege escalation by a process that connected out, or that descends from one), "kernel_label"
    # (kernel/intent engine labelled it), "rule2_child" (the forked child that made rule 2's connection).
    reason: str
    rule_text: Optional[str]
    security_label: Optional[str]
    split_parent: Optional[Any]
    votes: Dict[str, bool]   # per-model anomaly votes: {"IF": ..., "LOF": ..., "DBSCAN": ...}
    ml_flagged: bool         # ensemble verdict (>= MIN_VOTES)
    descendants: List[Descendant]
    root_cause: Any
    causal_chain: List[Any]
    mttrc_ms: float


@dataclass
class MediumFlag:
    """Carries only a MEDIUM_ONLY_LABELS kernel label (privilege escalation), with no other signal."""
    node: Any
    row: int
    comm: str
    security_label: str
    uid_change: Optional[str]   # e.g. "1000->0", if the graph recorded it


@dataclass
class LowFlag:
    """Flagged only by the ML ensemble, with no semantic signal."""
    node: Any
    row: int
    comm: str
    models: List[str]        # which models voted, e.g. ["LOF", "DBSCAN"]


@dataclass
class Analysis:
    X: np.ndarray
    node_list: List[Any]
    feature_names: List[str]
    comms: List[str] = field(default_factory=list)
    meta: Optional[dict] = None
    ensemble: Optional[dict] = None      # score_ensemble() output: per-model scores/predictions per row
    high: List[HighProcess] = field(default_factory=list)   # in node_list order
    medium: List[MediumFlag] = field(default_factory=list)  # in node_list order, uncapped
    low: List[LowFlag] = field(default_factory=list)        # in node_list order, uncapped

    def to_dict(self) -> dict:
        """JSON-serialisable summary (node ids become strings)."""
        return {
            "n_processes": len(self.node_list),
            "min_votes": self.ensemble["min_votes"] if self.ensemble else None,
            "model_votes": {
                name: int((self.ensemble[key] == -1).sum()) if self.ensemble else 0
                for name, key in _MODEL_KEYS
            },
            "high": [
                {
                    "node": str(h.node), "comm": h.comm, "reason": h.reason, "rule_text": h.rule_text,
                    "security_label": h.security_label,
                    "split_parent": None if h.split_parent is None else str(h.split_parent),
                    "votes": h.votes, "ml_flagged": h.ml_flagged,
                    "root_cause": None if h.root_cause is None else str(h.root_cause),
                    "descendants": [
                        {"node": str(d.node), "parent": str(d.parent), "comm": d.comm, "ran": d.ran,
                         "critical": d.critical}
                        for d in h.descendants
                    ],
                }
                for h in self.high
            ],
            "medium": [{"node": str(m.node), "comm": m.comm, "security_label": m.security_label,
                        "uid_change": m.uid_change} for m in self.medium],
            "low": [{"node": str(l.node), "comm": l.comm, "models": l.models} for l in self.low],
        }


_MODEL_KEYS = (("IF", "if_predictions"), ("LOF", "lof_predictions"), ("DBSCAN", "dbscan_predictions"))


def analyze(G: nx.DiGraph, features=None, model=None) -> Analysis:
    """
    Runs the detector on the given causal provenance graph and returns structured results (prints nothing).

    Three tiers:
      HIGH   - a semantic rule fired (sensitive read followed by an outbound connection, executed binary
               not allowlisted, or an allowlisted transfer tool uploading a secret) or the kernel/intent
               engine labelled the process (reverse shell / fd redirect, intent violation, ...). Also covers descendants of a HIGH process. These are the alerts.
      MEDIUM - the only signal is a privilege-escalation label (MEDIUM_ONLY_LABELS: sudo, setuid helpers).
               Listed after the alerts, not counted as one and NOT used as a seed for descendant
               inheritance. With another signal it is HIGH: a rule or the ML ensemble on the same process,
               or an outbound connection by the process or one it descends from (not allowlisted).
      LOW    - flagged only by the ML ensemble, with no semantic signal. Listed briefly at the end and
               NOT used as a seed for descendant inheritance (one noisy ML flag used to become ~11 alerts).

    `features` is an optional precomputed extract_features(G) result and `model` an optional load_model()
    result, so callers that already have them (run_detection, ml/evaluate.py) don't redo the work.
    """
    X, node_list, feature_names = features if features is not None else extract_features(G)
    if X.shape[0] == 0:
        return Analysis(X=X, node_list=node_list, feature_names=feature_names)

    clf, lof, dbscan, meta = model if model is not None else load_model()

    result = score_ensemble(X, clf, lof, dbscan, meta)
    predictions = result["predictions"]

    sensitive_idx = feature_names.index("contains_sensitive")
    correlated_idx = feature_names.index("sensitive_read_then_connect")
    uncommon_idx = feature_names.index("connected_uncommon_port")

    comms = [G.nodes[n].get("comm", "unknown") for n in node_list]

    # HIGH tier: semantic rules or kernel/intent label (independent of the ML models, which cannot
    # separate features that were constant in the baseline).
    row_of = {n: i for i, n in enumerate(node_list)}
    split_child = {}   # child -> parent, filled by rule 2

    def _runs_allowed_binary(node):
        """
        True if the program the process is running is in READ_THEN_CONNECT_ALLOW_BINARIES: its LAST execve
        (a PATH search leaves failed attempts such as /usr/local/bin/git before the one that worked) names
        an allowlisted path, and every connection came after it (a connection made earlier belongs to
        whatever ran before the exec). Missing timestamps => not allowlisted.
        """
        execs, conn_ts = [], []
        for _, target, data in G.out_edges(node, data=True):
            if data.get("relation") == "EXECUTES":
                execs.append((_edge_timestamp(data), str(target)))
            elif data.get("relation") == "CONNECTED_TO":
                conn_ts.append(_edge_timestamp(data))
        if not execs or any(ts is None for ts, _ in execs) or any(ts is None for ts in conn_ts):
            return False
        exec_ts, binary = max(execs)
        return binary in READ_THEN_CONNECT_ALLOW_BINARIES and all(ts >= exec_ts for ts in conn_ts)

    allowed = {n for n in node_list if _runs_allowed_binary(n)}

    def _connected(node):
        return any(data.get("relation") == "CONNECTED_TO" for _, _, data in G.out_edges(node, data=True))

    def _rsync_received(node, path):
        """
        True if this rsync downloaded `path`: it reads the old local copy to compute the delta, which looks like
        an upload, but only a receiving rsync forks a child (no exec) that writes the new copy, to the file
        itself or to a temp file named ".<name>.XXXXXX".
        """
        base = path.rsplit("/", 1)[-1]
        temp = re.compile(re.escape("." + base.removeprefix(".")) + r"\.[A-Za-z0-9]{6}")
        for _, child, data in G.out_edges(node, data=True):
            if data.get("relation") != "FORKED":
                continue
            out = list(G.out_edges(child, data=True))
            if any(d.get("relation") == "EXECUTES" for _, _, d in out):
                continue
            for _, t, d in out:
                name = str(t).rsplit("/", 1)[-1]
                if d.get("relation") == "OPENS" and d.get("write") and (name == base or temp.fullmatch(name)):
                    return True
        return False

    def _uploaded_secret(node):
        """
        The STRONG sensitive file an allowlisted transfer tool sent out, else None. The tool opens the local file
        itself, so the access mode gives the direction: an upload has to read it, a download opens it write-only.
        A missing `read` attribute (older captures) counts as a read. Open/connect order is ignored: scp opens
        the file after its ssh child has connected.
        """
        out = list(G.out_edges(node, data=True))
        exec_ts, binary = max((_edge_timestamp(d), str(t)) for _, t, d in out if d.get("relation") == "EXECUTES")
        if binary not in TRANSFER_BINARIES:
            return None
        if not _connected(node) and not (binary in SSH_CHILD_BINARIES and any(
                d.get("relation") == "FORKED" and c in allowed and _connected(c) for _, c, d in out)):
            return None
        for _, t, d in out:
            path, open_ts = str(t), _edge_timestamp(d)
            if (d.get("relation") != "OPENS" or open_ts is None or not d.get("read", True)
                    or not _is_strong_sensitive(path)):
                continue
            base = path.rsplit("/", 1)[-1]
            if ".ssh/" in path and (base.endswith(".pub") or base.startswith("known_hosts")
                                    or base in ("config", "authorized_keys")):
                continue   # not secret
            if open_ts >= exec_ts:
                if binary == "/usr/bin/ssh" and ".ssh/" in path:
                    continue   # ssh reading its own identity
            elif exec_ts - open_ts > config.READ_THEN_CONNECT_WINDOW_NS:
                continue   # just before the exec it is a redirect (`ssh host < secret`: the shell opens it, then execs)
            if binary == "/usr/bin/rsync" and _rsync_received(node, path):
                continue
            return path
        return None

    def _rule_reason(i, node):
        if node in allowed:
            secret = _uploaded_secret(node)
            return ("rule1", f"allowlisted transfer tool sent sensitive file {secret}") if secret else None
        # Rule 1: the same process read a sensitive file and connected out within the correlation window, in
        # either order (connecting first and reading afterwards used to evade it).
        if X[i][correlated_idx] == 1:
            return "rule1", "sensitive file read followed by outbound connection"
        if X[i][sensitive_idx] == 1 and _sensitive_read_then_connect(G, node, any_order=True):
            return "rule1", "outbound connection followed by sensitive file read"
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
                            or X[j][uncommon_idx] != 1 or child in allowed):
                        continue
                    conn_ts = [_edge_timestamp(data) for _, _, data in G.out_edges(child, data=True)
                               if data.get("relation") == "CONNECTED_TO"]
                    if any(c is not None and 0 <= c - o <= SPLIT_WINDOW_NS
                           for o in open_ts for c in conn_ts):
                        matches.append(child)
            if matches:
                for child in matches:
                    split_child[child] = node
                return "rule2", (f"sensitive file opened; forked child {matches[0]} connected to an uncommon "
                                 f"port within {SPLIT_WINDOW_NS // 10**9}s")
        return None

    rule_reason = {n: _rule_reason(i, n) for i, n in enumerate(node_list)}
    split_parents = {p for p in split_child.values()}

    def _network_origin(node):
        """
        The process whose outbound connection makes a privilege escalation by `node` suspicious: `node` itself
        or the nearest process it descends from (FORKED edges only) that has a CONNECTED_TO edge, else None.
        A shell spawned by a network-connected process and then gaining root is the classic remote-shell
        privesc; `sudo` typed into a terminal has no connecting ancestor (terminal, session manager) and
        stays MEDIUM. Connections made by an allowlisted binary don't count: fwupdmgr (systemd timer) drops
        root -> fwupd-refresh and then downloads metadata.
        """
        seen = set()
        while node is not None and node not in seen:
            seen.add(node)
            if node not in allowed and any(data.get("relation") == "CONNECTED_TO"
                                           for _, _, data in G.out_edges(node, data=True)):
                return node
            node = next((parent for parent, _, data in G.in_edges(node, data=True)
                         if data.get("relation") == "FORKED"), None)
        return None

    # privilege-escalation-only process -> the process in its lineage (possibly itself) that connected out
    privesc_origin = {}
    for n in node_list:
        if G.nodes[n].get("security_label") in MEDIUM_ONLY_LABELS:
            origin = _network_origin(n)
            if origin is not None:
                privesc_origin[n] = origin

    def _label_is_high(i, node):
        label = G.nodes[node].get("security_label")
        if not label:
            return False
        # A privilege-escalation-only label needs another signal to be HIGH: the ML ensemble on the same
        # process, or an outbound connection in its lineage.
        return label not in MEDIUM_ONLY_LABELS or predictions[i] == -1 or node in privesc_origin

    high = ({n for i, n in enumerate(node_list) if rule_reason[n] or _label_is_high(i, n)}
            | set(split_child))
    # Only rule 1 / kernel-label processes seed descendant inheritance. A split-rule parent can be a big
    # long-lived process (terminal, IDE) whose whole subtree is innocent.
    seeds = high - split_parents - set(split_child)

    # A process forked (directly or indirectly) by a HIGH process is suspect too: children of a reverse
    # shell often look like ordinary processes on their own. Depth/size are capped (see INHERIT_* above).
    inherited = {}
    children_of = {seed: [] for seed in seeds}   # seed -> ordered list of its inherited descendants, for the
                                                  # compact nested display (one full block per seed, not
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
        """Short critical markers for ONE nested descendant row (not the detailed parent block)."""
        bits = []
        if X[j][sensitive_idx] == 1:
            bits.append("touched a sensitive target")
        if X[j][correlated_idx] == 1:
            bits.append("read-then-exfil pattern")
        label = G.nodes[child_node].get("security_label")
        if label:
            bits.append(f"KERNEL VERDICT: {label}")
        return bits

    def _votes(i):
        return {name: bool(result[key][i] == -1) for name, key in _MODEL_KEYS}

    analysis = Analysis(X=X, node_list=node_list, feature_names=feature_names, comms=comms,
                        meta=meta, ensemble=result)
    for i, node in enumerate(node_list):
        sec_label = G.nodes[node].get("security_label")
        ml_flagged = bool(predictions[i] == -1)
        votes = _votes(i)
        if node not in high:
            if node not in inherited and sec_label in MEDIUM_ONLY_LABELS:
                analysis.medium.append(MediumFlag(node=node, row=i, comm=comms[i], security_label=sec_label,
                                                  uid_change=G.nodes[node].get("last_uid_change")))
            elif node not in inherited and ml_flagged:
                analysis.low.append(LowFlag(node=node, row=i, comm=comms[i],
                                            models=[name for name, hit in votes.items() if hit]))
            continue  # inherited descendants are reported nested under their seed, not standalone

        if rule_reason[node]:
            reason, rule_text = rule_reason[node]
        elif node in split_child and sec_label in MEDIUM_ONLY_LABELS and not ml_flagged:
            reason, rule_text = "rule2_child", None
        elif node in privesc_origin:
            origin = privesc_origin[node]
            who = "this process" if origin == node else f"its ancestor {origin}"
            reason, rule_text = "privesc_network", f"privilege escalation after {who} made an outbound connection"
        elif sec_label:
            reason, rule_text = "kernel_label", None
        else:
            reason, rule_text = "rule2_child", None

        root, chain, mttrc_ms = find_root_cause(G, node)
        analysis.high.append(HighProcess(
            node=node, row=i, comm=comms[i], reason=reason, rule_text=rule_text,
            security_label=sec_label or None, split_parent=split_child.get(node),
            votes=votes, ml_flagged=ml_flagged,
            descendants=[
                Descendant(node=child, row=row_of[child], parent=direct_parent_of[child],
                           comm=comms[row_of[child]], ran=_exec_target(child),
                           critical=_child_critical_bits(child, row_of[child]))
                for child in children_of.get(node, [])
            ],
            root_cause=root, causal_chain=chain, mttrc_ms=mttrc_ms,
        ))
    return analysis


def print_report(G: nx.DiGraph, analysis: Analysis) -> None:
    """Prints the threat report for an analyze() result (everything after the feature-matrix line)."""
    X, feature_names, meta, result = analysis.X, analysis.feature_names, analysis.meta, analysis.ensemble
    threshold = meta["threshold"]
    print(f"Using baseline model trained {meta['trained_at']} "
          f"(threshold={threshold:.4f}, target FPR={meta['threshold_fpr_target']:.2%})")

    scores = result["if_scores"]
    lof_scores = result["lof_scores"]
    dbscan_scores = result["dbscan_scores"]

    print("\nK-GUARD ML CONTENT-AWARE THREAT REPORT")
    mttrc_samples = []
    len_idx = feature_names.index("max_len")
    entropy_idx = feature_names.index("max_entropy")
    sensitive_idx = feature_names.index("contains_sensitive")
    sent_idx = feature_names.index("total_bytes_sent_log")
    ratio_idx = feature_names.index("send_recv_ratio")
    correlated_idx = feature_names.index("sensitive_read_then_connect")

    for h in analysis.high:
        i, node, sec_label = h.row, h.node, h.security_label
        print(f"[ANOMALY DETECTED] Process: {node}  comm={h.comm!r}")
        if h.rule_text:
            print(f"   -> TIER: HIGH (rule: {h.rule_text})")
        elif sec_label:
            print("   -> TIER: HIGH (kernel/intent verdict)")
        elif h.split_parent is not None:
            print(f"   -> TIER: HIGH (uncommon-port connect by child of {h.split_parent}, "
                  f"which opened a sensitive file)")
        else:
            print(f"   -> TIER: HIGH (inherited)")
        if h.ml_flagged:
            flagged_by = []
            if h.votes["IF"]:
                flagged_by.append(f"IsolationForest (score={scores[i]:.4f})")
            if h.votes["LOF"]:
                flagged_by.append(f"LOF (score={lof_scores[i]:.4f})")
            if h.votes["DBSCAN"]:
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

        root, chain, mttrc_ms = h.root_cause, h.causal_chain, h.mttrc_ms
        mttrc_samples.append(mttrc_ms)

        if root is not None and root != node:
            print(f"   -> ROOT CAUSE: {root}")
            print(f"   -> CAUSAL CHAIN ({len(chain)} hops): {format_chain(chain)}")
        else:
            print("   -> ROOT CAUSE: no traceable parent — this process is the root")
        print(f"   -> MTTRC: {mttrc_ms:.3f} ms")

        kids = h.descendants
        if kids:
            print(f"   -> Descendants of flagged process ({len(kids)}):")
            for d in kids:
                line = f"      - {d.node}  parent={d.parent}  comm={d.comm!r}"
                if d.ran and d.ran != d.comm:
                    line += f"  ran={d.ran!r}"
                if d.critical:
                    line += f"   [CRITICAL: {', '.join(d.critical)}]"
                print(line)

    medium = analysis.medium
    if medium:
        print(f"\nMEDIUM ({len(medium)}): ELEVATED PRIVILEGES (no other signal) — worth a glance")
        for m in medium[:MEDIUM_PRINT_CAP]:
            uid = f" (last uid change {m.uid_change})" if m.uid_change else ""
            print(f"   - {m.node} comm={m.comm!r} KERNEL VERDICT: {m.security_label}{uid}")
        if len(medium) > MEDIUM_PRINT_CAP:
            print(f"   ... and {len(medium) - MEDIUM_PRINT_CAP} more")

    low = analysis.low
    if low:
        print(f"\nLOW-CONFIDENCE ML-ONLY FLAGS ({len(low)}): no semantic signal, not counted as alerts")
        for l in low[:LOW_CONF_PRINT_CAP]:
            print(f"   - {l.node} comm={l.comm!r} flagged by {'+'.join(l.models)}")
        if len(low) > LOW_CONF_PRINT_CAP:
            print(f"   ... and {len(low) - LOW_CONF_PRINT_CAP} more")

    if mttrc_samples:
        mean_mttrc = sum(mttrc_samples) / len(mttrc_samples)
        print(f"\nMean Time To Root Cause across {len(mttrc_samples)} alert(s): "
              f"{mean_mttrc:.3f} ms")


def run_detection(G: nx.DiGraph):
    """Runs the detector on the given causal provenance graph and prints a report (see analyze())."""
    features = extract_features(G)
    X, _, feature_names = features
    print(f"Advanced data matrix prepared. Evaluated {X.shape[0]} footprints "
          f"with {X.shape[1]} metrics each: {feature_names}")

    if X.shape[0] == 0:
        print("No process nodes found in graph")
        return

    print_report(G, analyze(G, features=features))

def main():
    G = load_graph()
    run_detection(G)

if __name__ == "__main__":
    main()
"""
Shared machinery for ml.tune_if / ml.tune_lof / ml.tune_dbscan.

What the tuners do
------------------
ml/train.py reads three optional JSON files and falls back to defaults when they are missing:

    ml/if_best_params.json      -> {"threshold_fpr": ...}
    ml/lof_best_params.json     -> {"n_neighbors": ..., "threshold_fpr": ...}
    ml/dbscan_best_params.json  -> {"min_samples": ..., "threshold_fpr": ...}

The tuners search for those values using ONLY your clean baseline sessions (no attack data is
required), by simulating exactly what train.py does, repeatedly, on different session splits:

    sessions -> [ train | calibration | evaluation ]      (split by SESSION, not by row, so a
                                                           session is never half in train and
                                                           half in evaluation)

    1. fit the model on the train sessions
    2. set the alert threshold at the `threshold_fpr` percentile of the calibration sessions
       (this is what train.py does with its held-out sessions)
    3. measure the false-positive rate on the evaluation sessions the threshold has never seen
       -> a threshold that was calibrated on one set of clean sessions but fires a lot on others
          is over-fitted to those sessions, and this catches it
    4. measure recall on attack-like rows (see below)

The winner is the candidate with the best recall among those whose mean evaluation FPR stays
within --fpr-budget. If nothing fits the budget, the lowest-FPR candidate is chosen and the JSON
says `"budget_met": false`.

Attack-like rows
----------------
* If you pass --attack-dir (a folder of .gexf captures taken while running script/exfil.py,
  script/revsh.py, ...), the "attack" rows are the process nodes in those graphs that carry a
  kernel security_label or show the sensitive-read-then-connect pattern. This is the better option.
* Otherwise, synthetic rows modelled on the exfiltration / reverse-shell / recon signatures are
  used. That is only a SANITY CHECK that the thresholds are not so loose that obvious attacks slip
  through. It says nothing about real-world detection quality, and it is labelled as such in the
  output JSON (`"probe_source": "synthetic"`).
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Sequence

import networkx as nx
import numpy as np

from . import config
from .dedupe import MAX_COPIES_PER_ROW, dedupe_rows
from .features import FEATURE_NAMES, extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
ML_DIR = Path(__file__).resolve().parent
BASELINE_DIR = BASE_DIR / "output" / "baseline_captures"

# Candidate alert thresholds: the fraction of clean calibration rows allowed below the threshold.
THRESHOLD_FPR_GRID = (0.005, 0.01, 0.02, 0.03, 0.05)

# Maximum mean false-positive rate (on unseen clean sessions) a candidate may have to be selected.
DEFAULT_FPR_BUDGET = 0.02
DEFAULT_REPEATS = 20
MIN_ROWS = 30

_IDX = {name: i for i, name in enumerate(FEATURE_NAMES)}

Scorer = Callable[[np.ndarray], np.ndarray]       # X -> scores, LOWER = more anomalous
ScorerBuilder = Callable[[Optional[float], np.ndarray], Scorer]


# --------------------------------------------------------------------------------------------
# Data loading
# --------------------------------------------------------------------------------------------
def load_sessions(baseline_dir: Path, max_copies: int = MAX_COPIES_PER_ROW) -> dict[str, np.ndarray]:
    """One feature matrix per clean .gexf session (sessions with no process nodes are skipped).
    Repeated identical rows are collapsed (see ml/dedupe.py) so FPR reflects distinct behaviours."""
    paths = sorted(Path(baseline_dir).glob("*.gexf"))
    if not paths:
        raise FileNotFoundError(
            f"No .gexf files found in {baseline_dir}. Capture clean sessions first "
            f"(see 'Training the Baseline Model' in the README)."
        )
    sessions: dict[str, np.ndarray] = {}
    for p in paths:
        X, _, _ = extract_features(nx.read_gexf(p))
        n_raw = X.shape[0]
        X = dedupe_rows(X, max_copies)
        if X.shape[0] > 0:
            sessions[p.name] = X
            if X.shape[0] != n_raw:
                print(f"  {p.name}: {n_raw} rows -> {X.shape[0]} distinct")
    if not sessions:
        raise ValueError(f"No process nodes could be extracted from any session in {baseline_dir}.")
    return sessions


def load_attack_rows(attack_dir: Path) -> np.ndarray:
    """Feature rows of process nodes that look malicious in real attack captures."""
    rows = []
    for p in sorted(Path(attack_dir).glob("*.gexf")):
        G = nx.read_gexf(p)
        X, nodes, _ = extract_features(G)
        for x, node in zip(X, nodes):
            if G.nodes[node].get("security_label") or x[_IDX["sensitive_read_then_connect"]] == 1:
                rows.append(x)
    if not rows:
        raise ValueError(
            f"No attack-like process nodes (security_label or sensitive-read-then-connect) found "
            f"in {attack_dir}."
        )
    return np.array(rows)


def synthetic_attack_rows(n: int, seed: int) -> np.ndarray:
    """
    Attack-like feature rows modelled on the repo's attack simulators (see FEATURE_NAMES for the
    column order). A sanity probe only -- NOT evidence of real-world detection performance.
    """
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        kind = i % 3
        if kind == 0:      # exfiltration: read a sensitive file, then push bytes to an odd port
            sent = rng.uniform(math.log1p(200), math.log1p(5e6))
            row = [rng.randint(3, 10), rng.randint(4, 12), rng.randint(20, 45), rng.uniform(3.2, 4.4),
                   1, sent, sent, 1, 1, 1]
        elif kind == 1:    # reverse shell: short-lived interactive session to an odd port
            sent = rng.uniform(math.log1p(50), math.log1p(5e4))
            row = [rng.randint(2, 8), rng.randint(3, 10), rng.randint(8, 25), rng.uniform(2.5, 3.8),
                   0, sent, rng.uniform(0.2, 3.0), 1, 1, 0]
        else:              # recon: sweeping sensitive paths, no network
            row = [rng.randint(20, 120), rng.randint(20, 130), rng.randint(30, 90), rng.uniform(4.0, 5.0),
                   1, 0.0, 0.0, 0, 0, 0]
        rows.append(row)
    return np.array(rows, dtype=float)


# --------------------------------------------------------------------------------------------
# Splitting
# --------------------------------------------------------------------------------------------
def make_folds(sessions: dict[str, np.ndarray], repeats: int, seed: int):
    """
    Repeated train / calibration / evaluation splits.
    Returns (folds, mode) where mode is "session" (preferred) or "row" (fallback when fewer than
    3 sessions exist; rows of the same session then leak across splits, so FPR will look better
    than it really is).
    """
    names = sorted(sessions)
    rng = random.Random(seed)
    folds = []

    if len(names) >= 3:
        n_each = max(1, round(len(names) * 0.2))
        if len(names) - 2 * n_each < 1:
            n_each = 1
        for _ in range(repeats):
            shuffled = names[:]
            rng.shuffle(shuffled)
            ev = shuffled[:n_each]
            ca = shuffled[n_each:2 * n_each]
            tr = shuffled[2 * n_each:]
            folds.append(tuple(np.vstack([sessions[n] for n in grp]) for grp in (tr, ca, ev)))
        return folds, "session"

    X = np.vstack([sessions[n] for n in names])
    if X.shape[0] < MIN_ROWS:
        raise ValueError(f"Only {X.shape[0]} rows available; need at least {MIN_ROWS} to tune.")
    nprng = np.random.default_rng(seed)
    for _ in range(repeats):
        idx = nprng.permutation(X.shape[0])
        a, b = int(0.6 * len(idx)), int(0.8 * len(idx))
        folds.append((X[idx[:a]], X[idx[a:b]], X[idx[b:]]))
    return folds, "row"


# --------------------------------------------------------------------------------------------
# Evaluation + selection
# --------------------------------------------------------------------------------------------
def evaluate_grid(
    candidates: Sequence[Optional[float]],
    build_scorer: ScorerBuilder,
    folds,
    attack_rows: np.ndarray,
    fpr_grid: Sequence[float] = THRESHOLD_FPR_GRID,
) -> list[dict]:
    """
    For every (candidate param, threshold_fpr) pair return the mean/std evaluation FPR and the mean
    attack recall across all folds. `build_scorer(param, X_train)` must return a scoring function
    where LOWER scores are more anomalous (the convention used throughout ml/).
    """
    results: list[dict] = []
    for param in candidates:
        acc = {f: {"fpr": [], "recall": []} for f in fpr_grid}
        failures = 0
        for X_train, X_calib, X_eval in folds:
            try:
                with contextlib.redirect_stdout(io.StringIO()):     # scorers print fit diagnostics
                    score = build_scorer(param, X_train)
                s_cal, s_eval, s_atk = score(X_calib), score(X_eval), score(attack_rows)
            except Exception as exc:                                 # e.g. too few rows for this k
                failures += 1
                last_exc = exc
                continue
            for f in fpr_grid:
                thr = float(np.percentile(s_cal, f * 100))
                acc[f]["fpr"].append(float(np.mean(s_eval < thr)))
                acc[f]["recall"].append(float(np.mean(s_atk < thr)))
        if not acc[fpr_grid[0]]["fpr"]:
            print(f"  skipping {param}: failed on every fold ({last_exc})")
            continue
        for f in fpr_grid:
            results.append({
                "param": param,
                "threshold_fpr": f,
                "eval_fpr_mean": float(np.mean(acc[f]["fpr"])),
                "eval_fpr_std": float(np.std(acc[f]["fpr"])),
                "recall_mean": float(np.mean(acc[f]["recall"])),
                "folds_used": len(acc[f]["fpr"]),
                "folds_failed": failures,
            })
    return results


def select_best(results: list[dict], fpr_budget: float) -> tuple[dict, bool]:
    """Best recall within the FPR budget; ties -> lower FPR, then stricter threshold_fpr."""
    if not results:
        raise ValueError("No candidate could be evaluated (all failed).")
    feasible = [r for r in results if r["eval_fpr_mean"] <= fpr_budget]
    pool = feasible or results
    if feasible:
        key = lambda r: (-round(r["recall_mean"], 4), r["eval_fpr_mean"], r["threshold_fpr"])
    else:   # nothing fits the budget: minimise FPR first
        key = lambda r: (r["eval_fpr_mean"], -round(r["recall_mean"], 4), r["threshold_fpr"])
    return min(pool, key=key), bool(feasible)


# --------------------------------------------------------------------------------------------
# CLI driver shared by the three tuners
# --------------------------------------------------------------------------------------------
def run_tuner(
    *,
    model_name: str,                       # "IsolationForest" / "LOF" / "DBSCAN"
    param_key: Optional[str],              # "n_neighbors" / "min_samples" / None (IF only tunes threshold_fpr)
    candidates: Sequence[Optional[float]],
    build_scorer: ScorerBuilder,
    default_out: Path,
    description: str,
) -> dict:
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("--baseline-dir", type=Path, default=BASELINE_DIR,
                    help="folder of CLEAN .gexf sessions (default: output/baseline_captures)")
    ap.add_argument("--attack-dir", type=Path, default=None,
                    help="optional folder of .gexf captures taken DURING attacks; used to measure recall "
                         "instead of synthetic probes (recommended)")
    ap.add_argument("--fpr-budget", type=float, default=DEFAULT_FPR_BUDGET,
                    help="max mean false-positive rate on unseen clean sessions (default: %(default)s)")
    ap.add_argument("--repeats", type=int, default=DEFAULT_REPEATS,
                    help="number of random session splits to average over (default: %(default)s)")
    ap.add_argument("--max-copies", type=int, default=MAX_COPIES_PER_ROW,
                    help="keep at most this many identical rows per session (default: %(default)s; 0 disables "
                         "deduplication, which makes FPR look better than it really is)")
    ap.add_argument("--seed", type=int, default=config.RANDOM_STATE)
    ap.add_argument("--out", type=Path, default=default_out, help="where to write the JSON (default: %(default)s)")
    ap.add_argument("--dry-run", action="store_true", help="print the result but do not write the JSON")
    args = ap.parse_args()

    sessions = load_sessions(args.baseline_dir, args.max_copies)
    n_rows = sum(x.shape[0] for x in sessions.values())
    folds, split_mode = make_folds(sessions, args.repeats, args.seed)

    if args.attack_dir:
        attack_rows, probe_source = load_attack_rows(args.attack_dir), "real"
    else:
        attack_rows, probe_source = synthetic_attack_rows(150, args.seed), "synthetic"

    print(f"Tuning {model_name}: {len(sessions)} clean session(s), {n_rows} rows, "
          f"{len(folds)} {split_mode}-level splits, {len(attack_rows)} {probe_source} attack rows.")
    if split_mode == "row":
        print("WARNING: fewer than 3 sessions -> splitting by ROW. Rows of one session leak across "
              "splits, so the FPR below is optimistic. Capture more sessions.")
    elif len(sessions) < 6:
        print("NOTE: few sessions; expect noisy results. 6+ diverse clean sessions are better.")
    if probe_source == "real" and len(attack_rows) < 10:
        print(f"NOTE: only {len(attack_rows)} attack row(s) found in {args.attack_dir}; recall can only "
              f"take coarse values (0%, 50%, 100%, ...) so treat it as a rough signal.")
    if probe_source == "synthetic":
        print("NOTE: recall is measured on SYNTHETIC attack rows (a sanity check, not a performance "
              "claim). Use --attack-dir with real attack captures for a meaningful number.")

    results = evaluate_grid(candidates, build_scorer, folds, attack_rows)
    best, budget_met = select_best(results, args.fpr_budget)

    header = (f"{param_key or '-':>12} {'thr_fpr':>8} {'eval FPR (mean ± std)':>24} {'recall':>8}")
    print("\n" + header)
    for r in results:
        mark = "  <== chosen" if r is best else ""
        print(f"{str(r['param']) if param_key else '-':>12} {r['threshold_fpr']:>8.3f} "
              f"{r['eval_fpr_mean']:>14.3%} ± {r['eval_fpr_std']:<7.3%} {r['recall_mean']:>8.1%}{mark}")

    if not budget_met:
        print(f"\nWARNING: no candidate kept the mean evaluation FPR within {args.fpr_budget:.1%}. "
              f"Picked the lowest-FPR one. More / more varied clean sessions usually fixes this.")

    payload = {
        "threshold_fpr": best["threshold_fpr"],
        "tuned_at": datetime.now(timezone.utc).isoformat(),
        "actual_fpr": best["eval_fpr_mean"],          # mean FPR on clean sessions the threshold never saw
        "actual_fpr_std": best["eval_fpr_std"],
        "recall": best["recall_mean"],
        "probe_source": probe_source,
        "budget_met": budget_met,
        "fpr_budget": args.fpr_budget,
        "split_mode": split_mode,
        "n_sessions": len(sessions),
        "n_rows": n_rows,
        "repeats": len(folds),
        "dedupe_max_copies": args.max_copies,
        "seed": args.seed,
        "grid": results,
    }
    if param_key:
        payload[param_key] = int(best["param"])

    if args.dry_run:
        print("\n--dry-run: nothing written.")
    else:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2))
        print(f"\nWrote {args.out}. Now run `python3 -m ml.train` to use it.")
    return payload

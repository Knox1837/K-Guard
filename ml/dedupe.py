"""
Collapse repeated identical feature rows before training / tuning.

Why: most processes on a desktop are short-lived repeats of the same thing (e.g. the XFCE panel's
VPN-IP script spawns ~480 near-identical processes per minute). In real K-Guard baseline captures only
~1.4% of the rows were distinct. Left as is, that one behaviour dominates every detector's idea of
"normal", the rarer-but-legitimate behaviours (compiling, browsing, package installs) look anomalous
by comparison, and any false-positive rate measured per ROW looks great while a large share of
distinct normal behaviours would actually be flagged.

Detection time is unaffected: the detector still scores every process in a graph.
"""
from __future__ import annotations

import numpy as np

# 1 = keep one row per distinct behaviour. 0 (or None) disables deduplication.
MAX_COPIES_PER_ROW = 1


def dedupe_rows(X: np.ndarray, max_copies: int | None = MAX_COPIES_PER_ROW, decimals: int = 3) -> np.ndarray:
    """Keep at most `max_copies` rows per distinct (rounded) feature vector, preserving order."""
    if not max_copies or max_copies <= 0 or X.shape[0] == 0:
        return X
    _, group = np.unique(np.round(X, decimals), axis=0, return_inverse=True)
    group = np.asarray(group).ravel()
    seen = np.zeros(group.max() + 1, dtype=int)
    keep = np.zeros(len(X), dtype=bool)
    for i, g in enumerate(group):
        if seen[g] < max_copies:
            keep[i] = True
            seen[g] += 1
    return X[keep]

"""
Run: python3 -m pytest tests/test_tuning.py   (needs numpy, scikit-learn; no root / eBPF)
Tests the logic shared by ml.tune_if / ml.tune_lof / ml.tune_dbscan.
"""
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml import tuning  # noqa: E402


def _sessions(n, rows=60, seed=0):
    rng = np.random.default_rng(seed)
    return {f"s{i}.gexf": np.abs(rng.normal(3, 1, size=(rows, 10))) for i in range(n)}


def test_folds_split_by_session_without_overlap():
    sess = _sessions(8)
    folds, mode = tuning.make_folds(sess, repeats=5, seed=1)
    assert mode == "session" and len(folds) == 5
    for tr, ca, ev in folds:
        # 8 sessions * 60 rows: eval and calib get 2 sessions each, train the other 4
        assert (len(tr), len(ca), len(ev)) == (240, 120, 120)


def test_three_sessions_is_the_minimum_for_session_mode():
    _, mode = tuning.make_folds(_sessions(3), repeats=2, seed=1)
    assert mode == "session"


def test_fewer_than_three_sessions_falls_back_to_row_split():
    folds, mode = tuning.make_folds(_sessions(2), repeats=2, seed=1)
    assert mode == "row" and sum(len(x) for x in folds[0]) == 120


def test_too_little_data_is_rejected():
    with pytest.raises(ValueError):
        tuning.make_folds(_sessions(1, rows=10), repeats=2, seed=1)


def test_synthetic_attack_rows_have_feature_shape_and_all_three_kinds():
    rows = tuning.synthetic_attack_rows(30, seed=3)
    assert rows.shape == (30, 10)
    assert set(rows[:, tuning._IDX["sensitive_read_then_connect"]]) == {0.0, 1.0}


def test_select_best_prefers_recall_within_budget():
    res = [
        {"param": 1, "threshold_fpr": .01, "eval_fpr_mean": .01, "recall_mean": .5},
        {"param": 2, "threshold_fpr": .02, "eval_fpr_mean": .015, "recall_mean": .9},
        {"param": 3, "threshold_fpr": .05, "eval_fpr_mean": .06, "recall_mean": 1.0},   # over budget
    ]
    best, met = tuning.select_best(res, fpr_budget=.02)
    assert met and best["param"] == 2


def test_select_best_falls_back_to_lowest_fpr_when_budget_unreachable():
    res = [
        {"param": 1, "threshold_fpr": .01, "eval_fpr_mean": .05, "recall_mean": .9},
        {"param": 2, "threshold_fpr": .02, "eval_fpr_mean": .03, "recall_mean": .2},
    ]
    best, met = tuning.select_best(res, fpr_budget=.02)
    assert not met and best["param"] == 2


def test_evaluate_grid_catches_overfitted_threshold():
    """A scorer that separates attacks perfectly must reach recall 1.0 with FPR near the target."""
    sess = _sessions(8)
    attacks = np.full((20, 10), 50.0)                       # far outside the clean distribution
    build = lambda _p, X: (lambda Z: -np.linalg.norm(Z - X.mean(axis=0), axis=1))
    folds, _ = tuning.make_folds(sess, repeats=5, seed=2)
    res = tuning.evaluate_grid([None], build, folds, attacks, fpr_grid=(0.05,))
    assert res[0]["recall_mean"] == 1.0
    assert res[0]["eval_fpr_mean"] < 0.15


def test_evaluate_grid_skips_candidates_that_always_fail():
    def build(p, X):
        if p == "bad":
            raise RuntimeError("boom")
        return lambda Z: -np.abs(Z).sum(axis=1)
    folds, _ = tuning.make_folds(_sessions(5), repeats=3, seed=0)
    res = tuning.evaluate_grid(["bad", "ok"], build, folds, np.ones((5, 10)), fpr_grid=(0.05,))
    assert [r["param"] for r in res] == ["ok"]

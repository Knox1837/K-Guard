"""Run: python3 -m pytest tests/test_dedupe.py   (needs numpy only)"""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.dedupe import dedupe_rows  # noqa: E402

A, B = [1.0, 2.0, 0.0], [5.0, 0.5, 1.0]


def test_keeps_one_row_per_distinct_behaviour_in_original_order():
    X = np.array([A, A, B, A, B])
    out = dedupe_rows(X)
    assert out.tolist() == [A, B]


def test_max_copies_allows_some_repeats():
    X = np.array([A] * 5 + [B])
    assert len(dedupe_rows(X, max_copies=2)) == 3


def test_zero_or_none_disables_dedupe_and_empty_is_safe():
    X = np.array([A, A, A])
    assert len(dedupe_rows(X, max_copies=0)) == 3
    assert len(dedupe_rows(X, max_copies=None)) == 3
    assert dedupe_rows(np.empty((0, 3))).shape == (0, 3)


def test_rows_equal_after_rounding_count_as_the_same_behaviour():
    X = np.array([[1.0001, 2.0], [1.0004, 2.0], [1.5, 2.0]])
    assert len(dedupe_rows(X, decimals=3)) == 2

"""
Tune the DBSCAN-style novelty scorer (min_samples and threshold_fpr) for ml/train.py.

    python3 -m ml.tune_dbscan
    python3 -m ml.tune_dbscan --attack-dir output/attack_captures
    python3 -m ml.tune_dbscan --dry-run

Writes ml/dbscan_best_params.json, which train.py picks up automatically. See ml/tuning.py.
"""
from __future__ import annotations

from .dbscan_novelty import DBSCANNoveltyScorer
from .tuning import ML_DIR, run_tuner

MIN_SAMPLES_GRID = (5, 10, 20, 30, 50)


def _build(min_samples, X_train):
    # Same clamp as ml/train.py: never ask for more neighbours than there are training rows - 1
    k = min(int(min_samples), max(1, X_train.shape[0] - 1))
    scorer = DBSCANNoveltyScorer(min_samples=k)
    scorer.fit(X_train)
    return scorer.decision_function


def main():
    run_tuner(
        model_name="DBSCAN",
        param_key="min_samples",
        candidates=MIN_SAMPLES_GRID,
        build_scorer=_build,
        default_out=ML_DIR / "dbscan_best_params.json",
        description="Tune DBSCAN min_samples and threshold_fpr used by ml/train.py.",
    )


if __name__ == "__main__":
    main()

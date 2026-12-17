"""
Tune the LOF scorer (n_neighbors and threshold_fpr) for ml/train.py.

    python3 -m ml.tune_lof
    python3 -m ml.tune_lof --attack-dir output/attack_captures
    python3 -m ml.tune_lof --dry-run

Writes ml/lof_best_params.json, which train.py picks up automatically. See ml/tuning.py.
"""
from __future__ import annotations

from . import config
from .lof_novelty import LOFNoveltyScorer
from .tuning import ML_DIR, run_tuner

N_NEIGHBORS_GRID = (5, 10, 15, 20, 30, 50)


def _build(n_neighbors, X_train):
    lof = LOFNoveltyScorer(n_neighbors=int(n_neighbors), contamination=config.CONTAMINATION)
    lof.fit(X_train)
    return lof.decision_function


def main():
    run_tuner(
        model_name="LOF",
        param_key="n_neighbors",
        candidates=N_NEIGHBORS_GRID,
        build_scorer=_build,
        default_out=ML_DIR / "lof_best_params.json",
        description="Tune LOF n_neighbors and threshold_fpr used by ml/train.py.",
    )


if __name__ == "__main__":
    main()

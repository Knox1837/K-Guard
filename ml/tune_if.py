"""
Tune the IsolationForest alert threshold (threshold_fpr) for ml/train.py.

    python3 -m ml.tune_if                      # uses output/baseline_captures/*.gexf
    python3 -m ml.tune_if --attack-dir output/attack_captures
    python3 -m ml.tune_if --dry-run            # just print, don't write

Writes ml/if_best_params.json, which train.py picks up automatically. See ml/tuning.py for how the
search works and what it does / doesn't tell you.
"""
from __future__ import annotations

from sklearn.ensemble import IsolationForest

from . import config
from .tuning import ML_DIR, run_tuner


def _build(_param, X_train):
    # Same settings as ml/train.py
    clf = IsolationForest(contamination=config.CONTAMINATION, random_state=config.RANDOM_STATE,
                          n_estimators=200)
    clf.fit(X_train)
    return clf.decision_function


def main():
    # IsolationForest has no hyper-parameter that train.py reads from JSON; only the threshold varies.
    run_tuner(
        model_name="IsolationForest",
        param_key=None,
        candidates=[None],
        build_scorer=_build,
        default_out=ML_DIR / "if_best_params.json",
        description="Tune the IsolationForest threshold_fpr used by ml/train.py.",
    )


if __name__ == "__main__":
    main()

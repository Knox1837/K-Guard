"""
Does the ML ensemble vote on the scenarios in benchmarks/mimicry/adaptive_attacker.py?

Scope: the IsolationForest + LOF + DBSCAN vote only (score_ensemble()), not alerts. For what reaches the HIGH
tier see tests/test_mimicry_alert_level.py.

Run: python3 -m pytest tests/test_mimicry_gadgets.py
(needs networkx, scikit-learn==1.9.0, joblib; requires ml/models/baseline_model.joblib to
exist -- train one with `python3 -m ml.train` first if it's missing. No root required.)
"""
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

pytest.importorskip("networkx")
pytest.importorskip("sklearn")
pytest.importorskip("joblib")

from ml.detector import load_model  # noqa: E402
from benchmarks.mimicry.adaptive_attacker import (  # noqa: E402
    GADGETS,
    build_scenario,
    evaluate_scenario,
    DEFAULT_MODEL_PATH,
)

if not DEFAULT_MODEL_PATH.exists():
    pytest.skip(
        f"no trained model at {DEFAULT_MODEL_PATH}; run `python3 -m ml.train` first",
        allow_module_level=True,
    )

MODEL = load_model(DEFAULT_MODEL_PATH)


def _detected(gadgets):
    clf, lof, dbscan, meta = MODEL
    G = build_scenario(gadgets)
    result = evaluate_scenario(G, clf, lof, dbscan, meta)
    return result["any_node_detected"]


def test_naive_attack_is_detected():
    """script/exfil.py's naive shape (read secret, connect immediately) must still be caught."""
    assert _detected(()) is True


# The next two results are MODEL-DEPENDENT: they pin what the current baseline_model.joblib (trained 2026-12-20,
# 86 rows) votes, and will need updating on retrain. An earlier model (trained 2026-08-23) gave both only one
# vote (DBSCAN), i.e. not flagged. A change here is not by itself a detection regression or improvement.
def test_fully_adaptive_ml_vote_result():
    """All four gadgets composed: LOF and DBSCAN currently both vote on the exfiltrating child."""
    assert _detected(GADGETS) is True


def test_path_obfuscation_ml_vote_result():
    """No sensitive path opened: LOF and DBSCAN currently still both vote on the exfiltrating node."""
    assert _detected(("path_obfuscation",)) is True


@pytest.mark.parametrize("gadget", ["timing", "port"])
def test_timing_and_port_alone_do_not_evade(gadget):
    """
    Delaying past the correlation window or using a well-known port alone isn't enough: LOF and
    DBSCAN still flag the node via its other (sensitive-path) features.
    """
    assert _detected((gadget,)) is True


def test_split_process_alone_does_not_fully_hide_the_exfil_node():
    """
    Splitting OPENS and CONNECTED_TO across parent/child defeats the per-node correlation
    feature, but the child node performing the network leg is still anomalous enough (uncommon
    port, bytes sent) to be caught on its own -- composition with other gadgets is required.
    """
    assert _detected(("split_process",)) is True

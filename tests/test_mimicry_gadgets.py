"""
Regression test for benchmarks/mimicry/adaptive_attacker.py.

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


def test_fully_adaptive_attacker_evades():
    """Composing all four gadgets must drop every node below MIN_VOTES."""
    assert _detected(GADGETS) is False


def test_path_obfuscation_alone_evades():
    """
    contains_sensitive is the strongest single lever: never opening a matching path on the
    exfiltrating node, by itself, already drops the exfiltrating node below MIN_VOTES.
    """
    assert _detected(("path_obfuscation",)) is False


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

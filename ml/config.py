"""
ml/config.py 
 Tunables for the K-Guard ML anomaly detector.
"""
# Tuning for further accuracy

import sys
from pathlib import Path

_USER_SRC = Path(__file__).resolve().parents[1] / "src" / "user"
if str(_USER_SRC) not in sys.path:
    sys.path.insert(0, str(_USER_SRC))

from sensitive_paths import get_sensitive_paths_config  # noqa: E402

# Sensitive keywords considered sensitive, loaded from config/sensitive_paths.yaml (the single source of truth shared with the kernel-side monitor and the intent-validation pipeline) rather than hardcoded here. Only the path `match` substrings are used (not the task-description `keywords`).
SENSITIVE_KEYWORDS = get_sensitive_paths_config().flat_matches()

# Ports considered "well known"
# expected for outbound traffic
WELL_KNOWN_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995}

# Max seconds between a READ and a CONNECT to consider them part of the same window (~5 seconds)
READ_THEN_CONNECT_WINDOW_NS = 5 * 1_000_000_000

# IsolationForest params
CONTAMINATION = 0.05
RANDOM_STATE = 42

# Log-scale large byte counts before feeding them to the model so a single huge exfil transfer doesn't totally dominate every other feature scale
LOG_SCALE_BYTES = True

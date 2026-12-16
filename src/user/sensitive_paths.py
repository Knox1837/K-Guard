"""
sensitive_paths.py: loader for config/sensitive_paths.yaml, the single source of truth for K-Guard's sensitive-path detection.

Every consumer that used to hardcode its own copy of the sensitive-path/keyword
list reads it from here instead:
  - intent_validation_core.py (Section 3.6.3 intent validation)
  - ml/config.py (ML anomaly-detection features)
  - graphengine.py / graphengine_live.py (fallback OPENS highlighting)
  - script/gen_sensitive_keywords_header.py (generates the C table compiled
    into monitor.c, keeping the kernel-side check in sync too)
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SENSITIVE_PATHS_CONFIG = REPO_ROOT / "config" / "sensitive_paths.yaml"

@dataclass(frozen=True)
class SensitivePattern:
    """One sensitive-path rule: a substring match, its description, the task
    phrases that justify accessing it, and its enforcement override."""

    match: str
    description: str
    keywords: tuple[str, ...] = ()
    enforcement: Optional[str] = None

@dataclass(frozen=True)
class SensitivePathsConfig:
    patterns: tuple[SensitivePattern, ...]
    default_enforcement: Optional[str] = None
    # Substrings of paths that are never worth recording as a sensitive OPEN (e.g. compiled bytecode).
    ignore_paths: tuple[str, ...] = ()

    def pattern_for(self, path: str) -> Optional[SensitivePattern]:
        """Return the first pattern whose `match` is a substring of `path`, or None."""
        if not path:
            return None
        for pattern in self.patterns:
            if pattern.match in path:
                return pattern
        return None

    def by_match(self, match: str) -> Optional[SensitivePattern]:
        return next((p for p in self.patterns if p.match == match), None)

    def enforcement_for(self, match: str) -> Optional[str]:
        """Per-pattern enforcement override, falling back to `default_enforcement`."""
        pattern = self.by_match(match)
        if pattern and pattern.enforcement:
            return pattern.enforcement
        return self.default_enforcement

    def flat_matches(self) -> list[str]:
        """De-duplicated list of the `match` substrings ONLY. Use this when matching against file
        PATHS (graph-engine OPENS highlighting, ML features, the generated C table). `keywords` are
        words from a task's declared description that justify an access ("token", "ssh", "dotenv");
        matching them against raw paths flags harmless files like asttokens/ or secrets.pyc."""
        return list(dict.fromkeys(p.match for p in self.patterns))

    def is_ignored(self, path: str) -> bool:
        """True if `path` contains one of the `ignore_paths` substrings."""
        return bool(path) and any(frag in path for frag in self.ignore_paths)

    def flat_keywords(self) -> list[str]:
        """De-duplicated flat list of every match + keyword, for substring-only
        consumers (ml/features.py, the graph-engine fallback check, and the
        generated C table in monitor.c)."""
        seen: dict[str, None] = {}
        for pattern in self.patterns:
            for kw in (pattern.match, *pattern.keywords):
                seen.setdefault(kw, None)
        return list(seen)

def _parse(raw: dict) -> SensitivePathsConfig:
    patterns = tuple(
        SensitivePattern(
            match=str(entry["match"]),
            description=str(entry.get("description", entry["match"])),
            keywords=tuple(str(k) for k in entry.get("keywords", ())),
            enforcement=(str(entry["enforcement"]).lower().strip() if entry.get("enforcement") else None),
        )
        for entry in raw.get("patterns", [])
    )
    default_enforcement = raw.get("default_enforcement")
    return SensitivePathsConfig(
        patterns=patterns,
        default_enforcement=str(default_enforcement).lower().strip() if default_enforcement else None,
        ignore_paths=tuple(str(x) for x in raw.get("ignore_paths", ()) or ()),
    )

@lru_cache(maxsize=None)
def _load_cached(config_path: str) -> SensitivePathsConfig:
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Sensitive-paths config not found: {path}")
    raw = yaml.safe_load(path.read_text()) or {}
    return _parse(raw)

def get_sensitive_paths_config(config_path: str | Path | None = None) -> SensitivePathsConfig:
    """Load (and cache) the sensitive-paths config. Pass `config_path` to override
    the default location, e.g. for tests."""
    return _load_cached(str(config_path) if config_path else str(DEFAULT_SENSITIVE_PATHS_CONFIG))

def reset_sensitive_paths_cache() -> None:
    _load_cached.cache_clear()

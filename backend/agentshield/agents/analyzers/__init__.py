"""Deterministic analyzers: one per named analyst role (D-010). No LLM, no I/O, no writes."""

from __future__ import annotations

import re
from typing import Any

TIERS = ["R0", "R1", "R2", "R3", "R4"]
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:@/-]{1,80}$")


def tier_index(t: Any) -> int:
    return TIERS.index(t) if t in TIERS else -1


def safe_ident(v: Any) -> str:
    """Identifiers from the registry/audit (tool names, agent names) are untrusted strings too.
    Only short identifier-shaped values are echoed into reports."""
    if v is None:
        return "-"
    s = str(v)
    return s if _SAFE_ID.match(s) else "[non-identifier value withheld]"

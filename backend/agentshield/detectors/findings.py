from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    """A detector or gateway finding. `message` never contains the offending value."""

    code: str
    severity: str  # info | low | medium | high | critical
    message: str
    evidence_ref: str | None = None
    detector: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if d["detector"] is None:
            d.pop("detector")
        return d

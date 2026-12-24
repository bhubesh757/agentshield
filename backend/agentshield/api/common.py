from __future__ import annotations

import base64
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, and_, or_

from agentshield.api.errors import ApiError
from agentshield.audit.writer import fmt_ts


def clamp_limit(limit: int | None, default: int = 50) -> int:
    if limit is None:
        return default
    if limit < 1 or limit > 100:
        raise ApiError(400, "BAD_LIMIT", "limit must be between 1 and 100.")
    return limit


def encode_cursor(data: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> dict[str, Any] | None:
    if not cursor:
        return None
    try:
        pad = "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(cursor + pad))
        if not isinstance(data, dict):
            raise TypeError
        return data
    except Exception:  # noqa: BLE001
        raise ApiError(400, "BAD_CURSOR", "Invalid cursor.") from None


def parse_ts(value: str | None, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise ApiError(400, "BAD_TIMESTAMP", f"{field} must be ISO-8601.") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_window(window: str) -> timedelta:
    m = re.fullmatch(r"(\d{1,4})([mhd])", window or "")
    if not m:
        raise ApiError(400, "BAD_WINDOW", "window must look like 15m, 24h or 7d.")
    n, unit = int(m.group(1)), m.group(2)
    td = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    if td > timedelta(days=90) or td <= timedelta(0):
        raise ApiError(400, "BAD_WINDOW", "window must be between 1m and 90d.")
    return td


def keyset_desc(stmt: Select[Any], created_col: Any, id_col: Any, cursor: str | None) -> Select[Any]:
    c = decode_cursor(cursor)
    if c:
        try:
            ts = datetime.fromisoformat(str(c["ts"]))
            cid = uuid.UUID(str(c["id"]))
        except Exception:  # noqa: BLE001
            raise ApiError(400, "BAD_CURSOR", "Invalid cursor.") from None
        stmt = stmt.where(or_(created_col < ts, and_(created_col == ts, id_col < cid)))
    return stmt.order_by(created_col.desc(), id_col.desc())


def page(rows: list[Any], limit: int, to_json: Any, created_attr: str = "created_at") -> dict[str, Any]:
    more = len(rows) > limit
    rows = rows[:limit]
    nxt = None
    if more and rows:
        last = rows[-1]
        nxt = encode_cursor({"ts": fmt_ts(getattr(last, created_attr)), "id": str(last.id)})
    return {"items": [to_json(r) for r in rows], "next_cursor": nxt}


def now_iso() -> str:
    return fmt_ts(datetime.now(UTC))

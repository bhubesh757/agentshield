"""Canonical JSON (RFC 8785 / JCS style) and sha256 helpers.

Rules: object keys sorted by UTF-16 code units, no insignificant whitespace, strings and keys
Unicode NFC-normalised, numbers serialised like ECMAScript (1.0 -> "1", 1e-7 -> "1e-7"),
NaN/Infinity rejected, duplicate keys after NFC normalisation rejected. Anything that is not
JSON data (bytes, sets, objects) is rejected. Every error raises CanonicalizationError so that
callers fail closed.
"""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from typing import Any

MAX_DEPTH = 64


class CanonicalizationError(ValueError):
    pass


def _es_number(x: float) -> str:
    if not math.isfinite(x):
        raise CanonicalizationError("NaN and Infinity are not valid JSON numbers")
    if x == 0:
        return "0"
    if x.is_integer() and abs(x) < 1e21:
        return str(int(x))
    sign = "-" if x < 0 else ""
    r = repr(abs(x))
    if "e" in r:
        mant, exp_s = r.split("e")
        exp = int(exp_s)
    else:
        mant, exp = r, 0
    ip, _, fp = mant.partition(".")
    if fp == "0":
        fp = ""
    ip_stripped = ip.lstrip("0")
    if ip_stripped:
        n = len(ip_stripped) + exp
    else:
        n = exp - (len(fp) - len(fp.lstrip("0")))
    digits = (ip + fp).lstrip("0").rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e2 = n - 1
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e2 >= 0 else "-") + str(abs(e2))
    return sign + s


def _str(s: str) -> str:
    return json.dumps(unicodedata.normalize("NFC", s), ensure_ascii=False)


def _ser(obj: Any, out: list[str], depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CanonicalizationError("document nested too deeply")
    if obj is None:
        out.append("null")
    elif obj is True:
        out.append("true")
    elif obj is False:
        out.append("false")
    elif isinstance(obj, int):
        out.append(str(obj))
    elif isinstance(obj, float):
        out.append(_es_number(obj))
    elif isinstance(obj, str):
        out.append(_str(obj))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, item in enumerate(obj):
            if i:
                out.append(",")
            _ser(item, out, depth + 1)
        out.append("]")
    elif isinstance(obj, dict):
        normalised: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CanonicalizationError("object keys must be strings")
            nk = unicodedata.normalize("NFC", k)
            if nk in normalised:
                raise CanonicalizationError("duplicate key after NFC normalisation")
            normalised[nk] = v
        out.append("{")
        for i, k in enumerate(sorted(normalised, key=lambda s: s.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(_str(k))
            out.append(":")
            _ser(normalised[k], out, depth + 1)
        out.append("}")
    else:
        raise CanonicalizationError(f"unsupported type {type(obj).__name__}")


def canonical_json(obj: Any) -> str:
    out: list[str] = []
    _ser(obj, out, 0)
    return "".join(out)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_hash(obj: Any) -> str:
    """'sha256:<hex>' of the canonical JSON of obj."""
    return "sha256:" + sha256_hex(canonical_json(obj))

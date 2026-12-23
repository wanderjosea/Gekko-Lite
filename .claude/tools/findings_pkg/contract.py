"""Strict logical JSON contract helpers for findings (spec 070).

Use ``loads_exact`` when numeric precision or duplicate-key detection matters.
The returned Decimal values are intentionally not passed to json.dumps. Persist
them with ``dumps_exact`` and use ``canonical`` for comparisons across stores.
"""
from __future__ import annotations

import json
import math
from decimal import Decimal, InvalidOperation
from typing import Any

STATUSES = ("hypothesis", "triaged", "confirmed", "needs_validation", "refuted", "remediated")
SEVERITIES = ("info", "low", "medium", "high", "critical")
VERSION_KEY = "schema_version"
COMPATIBILITY_REASONS = frozenset({"duplicate_key", "unknown_version", "v1_required_field", "v1_value", "v1_evidence"})


class ContractError(ValueError):
    """Safe contract error; callers may display only ``code``."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("duplicate_key")
        result[key] = value
    return result


def _invalid_number(_literal):
    raise ContractError("invalid_number")


def _parse_decimal(literal):
    number = Decimal(literal)
    if not math.isfinite(float(number)):
        raise ContractError("invalid_number")
    return number


def loads_exact(text: str) -> Any:
    """Parse JSON preserving decimal numbers and rejecting duplicate keys/constants."""
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_float=_parse_decimal,
                          parse_int=int, parse_constant=_invalid_number)
    except ContractError:
        raise
    except (ValueError, TypeError, RecursionError, InvalidOperation):
        raise ContractError("invalid_json") from None


def validate_v1(row: Any) -> bool:
    """Return true for a valid declared V1 row; legacy rows are not validated here."""
    if not isinstance(row, dict):
        raise ContractError("row_type")
    if VERSION_KEY not in row:
        return False
    if type(row[VERSION_KEY]) is not int or row[VERSION_KEY] != 1:
        raise ContractError("unknown_version")
    required = {
        "id": str, "status": str, "severity": str, "title": str, "target": str,
        "evidence": dict, "created": str, "updated": str, "kb": list, "repro": list,
    }
    for key, typ in required.items():
        if key not in row or not isinstance(row[key], typ):
            raise ContractError("v1_required_field")
    if row["status"] not in STATUSES or row["severity"] not in SEVERITIES or not row["id"]:
        raise ContractError("v1_value")
    for field in ("kb", "repro"):
        if any(not isinstance(item, str) for item in row[field]):
            raise ContractError("v1_value")
    evidence = row["evidence"]
    for field in ("command", "output"):
        if not isinstance(evidence.get(field), str):
            raise ContractError("v1_evidence")
    if "artifact" not in evidence or not isinstance(evidence["artifact"], (type(None), str)):
        raise ContractError("v1_evidence")
    if "quote" in evidence and not isinstance(evidence["quote"], str):
        raise ContractError("v1_evidence")
    return True


def _number(value):
    number = Decimal(str(value)) if type(value) is float else Decimal(value)
    if not number.is_finite():
        raise ContractError("invalid_number")
    return number


def _is_number(value):
    return type(value) in (int, float, Decimal)


def cvss_value(value):
    """Keep the usual CVSS API type when the conversion is lossless on disk."""
    if type(value) is Decimal:
        candidate = float(value)
        if _number(candidate) == value:
            return candidate
    return value


def equivalent(a: Any, b: Any) -> bool:
    """Structural JSON equality, with exact decimals and booleans distinct from numbers."""
    if type(a) is bool or type(b) is bool:
        return type(a) is bool and type(b) is bool and a is b
    if _is_number(a) and _is_number(b):
        return _number(a) == _number(b)
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(equivalent(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(equivalent(x, y) for x, y in zip(a, b))
    return a == b


def canonical(value: Any) -> bytes:
    """Typed canonical encoding suitable for stable fingerprints."""
    if value is None:
        return b"null"
    if type(value) is bool:
        return b"true" if value else b"false"
    if _is_number(value):
        number = _number(value)
        if number.is_zero():
            return b"0"
        sign, digits, exponent = number.as_tuple()
        coefficient = "".join(map(str, digits)).rstrip("0")
        power = exponent + len(digits) - len(coefficient)
        return f"{'-' if sign else ''}{coefficient}e{power}".encode("ascii")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True).encode("ascii")
    if isinstance(value, list):
        return b"[" + b",".join(canonical(x) for x in value) + b"]"
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise ContractError("invalid_value")
        return b"{" + b",".join(canonical(k) + b":" + canonical(value[k]) for k in sorted(value)) + b"}"
    raise ContractError("invalid_value")


def dumps_exact(value: Any, *, ensure_ascii=False) -> str:
    """JSON encoder for values from loads_exact, retaining Decimal text exactly."""
    if value is None or type(value) in (bool, int, str):
        return json.dumps(value, ensure_ascii=ensure_ascii)
    if _is_number(value):
        _number(value)
        # Preserve the decimal type on reread even when its exponent is zero.
        # That distinction is significant for the version declaration.
        token = str(value)
        return token + ".0" if type(value) is Decimal and "e" not in token.lower() and "." not in token else token
    if isinstance(value, list):
        return "[" + ", ".join(dumps_exact(x, ensure_ascii=ensure_ascii) for x in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise ContractError("invalid_value")
        return "{" + ", ".join(
            json.dumps(k, ensure_ascii=ensure_ascii) + ": " + dumps_exact(v, ensure_ascii=ensure_ascii)
            for k, v in value.items()
        ) + "}"
    raise ContractError("invalid_value")

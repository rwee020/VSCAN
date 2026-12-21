"""保守的純 Python 版本條件判斷。"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


_NUMERIC_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_VALID_STATUSES = frozenset({"affected", "unaffected", "unknown"})


def _numeric_parts(version: str) -> tuple[int, ...] | None:
    if not isinstance(version, str) or _NUMERIC_VERSION.fullmatch(version) is None:
        return None
    return tuple(int(part) for part in version.split("."))


def compare_versions(left: str, right: str) -> int | None:
    """比較純數字分段版本；不支援的格式回傳 None。"""
    left_parts = _numeric_parts(left)
    right_parts = _numeric_parts(right)
    if left_parts is None or right_parts is None:
        return None

    if len(left_parts) != len(right_parts):
        return None

    if left_parts < right_parts:
        return -1
    if left_parts > right_parts:
        return 1
    return 0


def _compare_range_versions(left: str, right: str) -> int | None:
    """比較區間內版本；不同長度僅在共同前綴已不同時可判斷。"""
    left_parts = _numeric_parts(left)
    right_parts = _numeric_parts(right)
    if left_parts is None or right_parts is None:
        return None

    common_length = min(len(left_parts), len(right_parts))
    if left_parts[:common_length] < right_parts[:common_length]:
        return -1
    if left_parts[:common_length] > right_parts[:common_length]:
        return 1
    if len(left_parts) == len(right_parts):
        return 0
    return None


def _status(value: Any) -> str:
    return value if isinstance(value, str) and value in _VALID_STATUSES else "unknown"


def _rule_result(
    version_kind: str,
    matched: bool | None,
    status: str | None,
    reason: str,
) -> dict[str, Any]:
    return {
        "version_kind": version_kind,
        "matched": matched,
        "version_status": status,
        "status": status,
        "reason": reason,
    }


def match_version_rule(
    version: str | None,
    rule: Mapping[str, Any],
    condition: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """判斷單一版本規則。unsupported 會保守回傳 unresolved。"""
    condition = condition or {}
    kind = rule.get("version_kind")
    if kind not in {"exact", "range", "all", "unresolved"}:
        return _rule_result("unresolved", None, "unknown", "unknown_version_kind")

    if kind == "unresolved":
        return _rule_result("unresolved", None, "unknown", "unresolved")

    changes = rule.get("changes", [])
    if changes not in (None, []):
        return _rule_result("unresolved", None, "unknown", "unsupported_changes")

    #if rule.get("version_interpretation") == "inferred_upper_bound":
    #    return _rule_result("unresolved", None, "unknown", "inferred_upper_bound")

    if not isinstance(version, str) or _numeric_parts(version) is None:
        return _rule_result("unresolved", None, "unknown", "unsupported_version")

    status = _status(rule.get("version_status"))
    if kind == "all":
        if rule.get("version_start") is not None or rule.get("version_end") is not None:
            return _rule_result("unresolved", None, "unknown", "invalid_all")
        return _rule_result("all", True, status, "matched_all")

    if kind == "exact":
        start = rule.get("version_start")
        end = rule.get("version_end")
        if (
            not isinstance(start, str)
            or not isinstance(end, str)
            or compare_versions(start, end) != 0
            or rule.get("start_inclusive") is not True
            or rule.get("end_inclusive") is not True
        ):
            return _rule_result("unresolved", None, "unknown", "invalid_exact")

        comparison = compare_versions(version, start)
        if comparison is None:
            return _rule_result("unresolved", None, "unknown", "unsupported_version")
        if comparison == 0:
            return _rule_result("exact", True, status, "matched_exact")
        return _rule_result("exact", False, None, "not_matched")

    start = rule.get("version_start")
    end = rule.get("version_end")
    if start is None and end is None:
        return _rule_result("unresolved", None, "unknown", "invalid_range")
    if start is not None:
        if (
            not isinstance(start, str)
            or _numeric_parts(start) is None
            or not isinstance(rule.get("start_inclusive"), bool)
        ):
            return _rule_result("unresolved", None, "unknown", "invalid_start")
    if end is not None:
        if (
            not isinstance(end, str)
            or _numeric_parts(end) is None
            or not isinstance(rule.get("end_inclusive"), bool)
        ):
            return _rule_result("unresolved", None, "unknown", "invalid_end")
    if start is not None and end is not None:
        end_parts = _numeric_parts(end)
        zero_lower_bound = (
            start == "0"
            and rule["start_inclusive"] is True
            and end_parts is not None
            and end_parts[0] > 0
        )
        bound_comparison = (
            None
            if zero_lower_bound
            else compare_versions(start, end)
        )
        if zero_lower_bound:
            bound_comparison = -1
        if bound_comparison is None:
            return _rule_result("unresolved", None, "unknown", "invalid_range")
        if bound_comparison == 1:
            return _rule_result("unresolved", None, "unknown", "invalid_range")
        if (
            bound_comparison == 0
            and (
                rule["start_inclusive"] is False
                or rule["end_inclusive"] is False
            )
        ):
            return _rule_result("unresolved", None, "unknown", "invalid_range")

    if start is not None and not (
        start == "0" and rule["start_inclusive"] is True
    ):
        comparison = _compare_range_versions(version, start)
        if comparison is None:
            return _rule_result("unresolved", None, "unknown", "unsupported_version")
        if comparison < 0 or (
            comparison == 0 and rule["start_inclusive"] is False
        ):
            return _rule_result("range", False, None, "not_matched")

    if end is not None:
        comparison = _compare_range_versions(version, end)
        if comparison is None:
            return _rule_result("unresolved", None, "unknown", "unsupported_version")
        if comparison > 0 or (
            comparison == 0 and rule["end_inclusive"] is False
        ):
            return _rule_result("range", False, None, "not_matched")

    return _rule_result("range", True, status, "matched_range")


def match_version_condition(
    version: str | None,
    condition: Mapping[str, Any],
) -> dict[str, Any]:
    """判斷一個 CNA 或 ADP condition，不合併不同來源條件。"""
    vulnerability_conditions = condition.get("vulnerability_conditions")
    if not isinstance(vulnerability_conditions, Mapping):
        return {
            "version_kind": "unresolved",
            "matched": None,
            "version_status": "unknown",
            "status": "unknown",
            "default_status": None,
            "reason": "missing_vulnerability_conditions",
        }

    rules = vulnerability_conditions.get("versions")
    default_status = vulnerability_conditions.get("default_status")
    if not isinstance(rules, list) or not rules:
        return {
            "version_kind": "unresolved",
            "matched": None,
            "version_status": "unknown",
            "status": "unknown",
            "default_status": default_status,
            "reason": "missing_versions",
        }

    results = [
        match_version_rule(version, rule, condition)
        for rule in rules
        if isinstance(rule, Mapping)
    ]
    if len(results) != len(rules):
        return {
            "version_kind": "unresolved",
            "matched": None,
            "version_status": "unknown",
            "status": "unknown",
            "default_status": default_status,
            "reason": "invalid_version_rule",
        }

    if any(result["version_kind"] == "unresolved" for result in results):
        return {
            "version_kind": "unresolved",
            "matched": None,
            "version_status": "unknown",
            "status": "unknown",
            "default_status": default_status,
            "reason": "unsupported_version_rule",
        }

    kinds = {result["version_kind"] for result in results}
    kind = next(iter(kinds)) if len(kinds) == 1 else "mixed"
    matched = [result for result in results if result["matched"] is True]
    if matched:
        statuses = {result["version_status"] for result in matched}
        status = next(iter(statuses)) if len(statuses) == 1 else "unknown"
        return {
            "version_kind": kind,
            "matched": True,
            "version_status": status,
            "status": status,
            "default_status": default_status,
            "reason": "matched_version_rule",
        }

    status = _status(default_status)
    return {
        "version_kind": kind,
        "matched": False,
        "version_status": status,
        "status": status,
        "default_status": default_status,
        "reason": "default_status",
    }


match_version = match_version_condition

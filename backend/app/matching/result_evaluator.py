"""整合 Version Matcher 產生的 condition_results。"""

from __future__ import annotations

from collections.abc import Mapping


_VALID_STATUSES = frozenset({"affected", "unaffected", "unknown"})


def evaluate_version_results(condition_results: list[dict]) -> str:
    """依 status 整合版本層級結果，不修改輸入資料。"""
    statuses = []
    for result in condition_results:
        if not isinstance(result, Mapping):
            statuses.append("unknown")
            continue

        status = result.get("status")
        statuses.append(
            status
            if isinstance(status, str) and status in _VALID_STATUSES
            else "unknown"
        )

    if "affected" in statuses and "unaffected" in statuses:
        return "conflict"
    if "affected" in statuses:
        return "affected"
    if statuses and all(status == "unaffected" for status in statuses):
        return "unaffected"
    return "unknown"

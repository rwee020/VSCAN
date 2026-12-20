"""版本條件的特殊規則正規化。"""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any, Mapping


VERSION_URL = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//")


def normalize_version_rule(
    version_rule: Mapping[str, Any],
    affected_rule: Mapping[str, Any],
) -> dict[str, Any]:
    """將原始單一上界條件整理成推定的版本範圍。"""
    result = deepcopy(version_rule)
    bound_keys = [
        key
        for key in ("lessThan", "lessThanOrEqual")
        if key in affected_rule
    ]
    if len(bound_keys) != 1:
        return result

    if bound_keys[0] == "lessThanOrEqual":
        return result

    version = affected_rule.get("version")
    bound = affected_rule.get("lessThan")
    explicit_version = (
        isinstance(version, str)
        and bool(version.strip())
        and version.strip().casefold() not in {"all", "various", "*", "-"}
        and "*" not in version
        and "?" not in version
        and not VERSION_URL.match(version.lstrip())
    )
    if (
        not explicit_version
        or version != bound
        or affected_rule.get("changes")
        or version_rule.get("changes")
        or version_rule.get("version_kind") not in {"exact", "unresolved"}
        or version_rule.get("version_start") != version
        or version_rule.get("version_end") != version
        or affected_rule.get("status") is None
        or version_rule.get("version_status") != affected_rule.get("status")
    ):
        return result

    result.update(
        {
            "version_kind": "range",
            "version_start": None,
            "start_inclusive": None,
            "version_end": version,
            "end_inclusive": False,
            "version_interpretation": "inferred_upper_bound",
        }
    )
    return result

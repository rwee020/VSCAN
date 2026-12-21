"""以 PostgreSQL 候選與 Python Version Matcher 進行唯讀版本比對。"""

from __future__ import annotations

import argparse
import json
import logging
from copy import deepcopy
from collections.abc import Mapping
from typing import Any

import psycopg

from ..database import connect_db
from ..matching.result_evaluator import evaluate_version_results
from ..matching.version_matcher import match_version_condition


logger = logging.getLogger(__name__)


class MatcherDatabaseError(RuntimeError):
    """Raised when the read-only matching query fails."""


_MATCH_QUERY = """
SELECT
    m.software_oid,
    m.vulnerability_oid,
    m.vendor,
    m.product,
    m.cve_id,
    m.regex_pattern,
    s.search_name,
    s.version,
    v.conditions
FROM public.matchproductnames(
    %s::INTEGER,
    %s::INTEGER
) AS m
JOIN public.software AS s
    ON s.oid = m.software_oid
JOIN public.vulnerability AS v
    ON v.oid = m.vulnerability_oid
ORDER BY m.software_oid, m.vulnerability_oid;
"""

_MATCH_BATCH_SOFTWARE_QUERY = """
SELECT
    m.software_oid,
    m.vulnerability_oid,
    m.vendor,
    m.product,
    m.cve_id,
    m.regex_pattern,
    s.search_name,
    s.version,
    v.conditions
FROM unnest(%s::INTEGER[]) AS software(software_oid)
JOIN LATERAL public.matchproductnames(
    software.software_oid,
    %s::INTEGER
) AS m ON TRUE
JOIN public.software AS s
    ON s.oid = m.software_oid
JOIN public.vulnerability AS v
    ON v.oid = m.vulnerability_oid
ORDER BY m.software_oid, m.vulnerability_oid;
"""

_MATCH_BATCH_SOFTWARE_FILTER_QUERY = """
SELECT
    m.software_oid,
    m.vulnerability_oid,
    m.vendor,
    m.product,
    m.cve_id,
    m.regex_pattern,
    s.search_name,
    s.version,
    v.conditions
FROM unnest(%s::INTEGER[]) AS software(software_oid)
JOIN LATERAL public.matchproductnames(
    software.software_oid,
    NULL::INTEGER
) AS m ON TRUE
JOIN public.software AS s
    ON s.oid = m.software_oid
JOIN public.vulnerability AS v
    ON v.oid = m.vulnerability_oid
WHERE m.vulnerability_oid = ANY(%s::INTEGER[])
ORDER BY m.software_oid, m.vulnerability_oid;
"""

_MATCH_BATCH_VULNERABILITY_QUERY = """
SELECT
    m.software_oid,
    m.vulnerability_oid,
    m.vendor,
    m.product,
    m.cve_id,
    m.regex_pattern,
    s.search_name,
    s.version,
    v.conditions
FROM unnest(%s::INTEGER[]) AS vulnerability(vulnerability_oid)
JOIN LATERAL public.matchproductnames(
    %s::INTEGER,
    vulnerability.vulnerability_oid
) AS m ON TRUE
JOIN public.software AS s
    ON s.oid = m.software_oid
JOIN public.vulnerability AS v
    ON v.oid = m.vulnerability_oid
ORDER BY m.software_oid, m.vulnerability_oid;
"""


def _normalize_oid_range(
    oid_range: int | list[int] | None,
    oid_name: str,
) -> int | list[int] | None:
    if oid_range is None:
        return None
    if isinstance(oid_range, int) and not isinstance(oid_range, bool):
        if oid_range <= 0:
            raise ValueError(f"{oid_name} must be a positive integer")
        return oid_range
    if isinstance(oid_range, list):
        normalized: list[int] = []
        seen: set[int] = set()
        for oid in oid_range:
            if (
                isinstance(oid, bool)
                or not isinstance(oid, int)
                or oid <= 0
            ):
                raise ValueError(f"{oid_name} must contain positive integers")
            if oid not in seen:
                normalized.append(oid)
                seen.add(oid)
        return normalized
    raise ValueError(f"{oid_name} must be int, list[int], or None")


def _unknown_condition_result(
    condition_index: int,
    sources: Any,
    reason: str,
) -> dict[str, Any]:
    return {
        "condition_index": condition_index,
        "sources": deepcopy(sources),
        "version_kind": "unresolved",
        "matched": None,
        "version_status": "unknown",
        "status": "unknown",
        "default_status": None,
        "reason": reason,
    }


def _condition_result(
    condition_index: int,
    condition: Any,
    version: str | None,
) -> dict[str, Any]:
    if not isinstance(condition, Mapping):
        return _unknown_condition_result(
            condition_index,
            [],
            "invalid_condition",
        )

    sources = deepcopy(condition.get("sources", []))
    version_interpretation = _version_interpretation(condition)
    result = match_version_condition(version, condition)
    return {
        "condition_index": condition_index,
        "sources": sources,
        "version_kind": result.get("version_kind"),
        "matched": result.get("matched"),
        "version_status": result.get("version_status"),
        "status": result.get("status"),
        "default_status": result.get("default_status"),
        "reason": result.get("reason"),
        "version_interpretation": version_interpretation,
    }


def _version_interpretation(condition: Mapping[str, Any]) -> Any:
    vulnerability_conditions = condition.get("vulnerability_conditions")
    if not isinstance(vulnerability_conditions, Mapping):
        return None

    versions = vulnerability_conditions.get("versions")
    if not isinstance(versions, list):
        return None

    interpretations = [
        deepcopy(rule.get("version_interpretation"))
        for rule in versions
        if isinstance(rule, Mapping)
        and rule.get("version_interpretation") is not None
    ]
    if not interpretations:
        return None
    if len(interpretations) == 1:
        return interpretations[0]
    return interpretations


def _candidate_result(row: Any) -> dict[str, Any]:
    (
        software_oid,
        vulnerability_oid,
        vendor,
        product,
        cve_id,
        regex_pattern,
        search_name,
        version,
        conditions,
    ) = row

    condition_results: list[dict[str, Any]] = []
    if isinstance(conditions, list):
        condition_results = [
            _condition_result(index, condition, version)
            for index, condition in enumerate(conditions)
        ]
    else:
        condition_results.append(
            _unknown_condition_result(
                0,
                [],
                "invalid_conditions",
            )
        )

    return {
        "software_oid": software_oid,
        "vulnerability_oid": vulnerability_oid,
        "search_name": search_name,
        "version": version,
        "vendor": vendor,
        "product": product,
        "cve_id": cve_id,
        "regex_pattern": regex_pattern,
        "condition_results": condition_results,
        "version_result": evaluate_version_results(condition_results),
    }


def match_vulnerabilities_with_cursor(
    cursor: Any,
    software_oid: int | list[int] | None = None,
    vulnerability_oid: int | list[int] | None = None,
) -> list[dict]:
    """使用既有 cursor 查詢並判斷候選 vulnerability conditions。"""
    software_oid = _normalize_oid_range(software_oid, "software_oid")
    vulnerability_oid = _normalize_oid_range(
        vulnerability_oid,
        "vulnerability_oid",
    )
    if software_oid == [] or vulnerability_oid == []:
        return []

    if isinstance(software_oid, list):
        if isinstance(vulnerability_oid, list):
            cursor.execute(
                _MATCH_BATCH_SOFTWARE_FILTER_QUERY,
                (software_oid, vulnerability_oid),
            )
        else:
            cursor.execute(
                _MATCH_BATCH_SOFTWARE_QUERY,
                (software_oid, vulnerability_oid),
            )
    elif isinstance(vulnerability_oid, list):
        cursor.execute(
            _MATCH_BATCH_VULNERABILITY_QUERY,
            (vulnerability_oid, software_oid),
        )
    else:
        cursor.execute(_MATCH_QUERY, (software_oid, vulnerability_oid))

    rows = cursor.fetchall()
    return [_candidate_result(row) for row in rows]


def match_vulnerabilities(
    software_oid: int | list[int] | None = None,
    vulnerability_oid: int | list[int] | None = None,
) -> list[dict]:
    """執行一次唯讀候選查詢並逐一判斷 vulnerability conditions。"""
    software_oid = _normalize_oid_range(software_oid, "software_oid")
    vulnerability_oid = _normalize_oid_range(
        vulnerability_oid,
        "vulnerability_oid",
    )
    if software_oid == [] or vulnerability_oid == []:
        return []

    try:
        with connect_db() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION READ ONLY")
                    results = match_vulnerabilities_with_cursor(
                        cursor,
                        software_oid,
                        vulnerability_oid,
                    )
            except psycopg.Error:
                connection.rollback()
                raise
            else:
                connection.rollback()
    except psycopg.Error as error:
        logger.warning(
            "Matcher database query failed (%s, SQLSTATE %s)",
            type(error).__name__,
            error.sqlstate or "unknown",
        )
        raise MatcherDatabaseError("Matcher database query failed") from error

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--software-oid", type=int)
    parser.add_argument("--vulnerability-oid", type=int)
    args = parser.parse_args()

    results = match_vulnerabilities(
        software_oid=args.software_oid,
        vulnerability_oid=args.vulnerability_oid,
    )
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

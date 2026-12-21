"""Synchronize complete matcher candidates into the PostgreSQL result table."""

from __future__ import annotations

import logging
import time
from typing import Any

import psycopg

from ..database import connect_db
from .matcher_service import (
    _normalize_oid_range,
    match_vulnerabilities_with_cursor,
)


logger = logging.getLogger(__name__)


class ResultDatabaseError(RuntimeError):
    """Raised when result synchronization fails in PostgreSQL."""


class ResultValidationError(ValueError):
    """Raised when matcher result input or candidate data is invalid."""


_VALID_STATUSES = frozenset(
    {"affected", "unaffected", "unknown", "conflict"}
)

_UPSERT_RESULT = """
INSERT INTO public.result (
    software_oid,
    vulnerability_oid,
    status
)
VALUES (%s, %s, %s)
ON CONFLICT (software_oid, vulnerability_oid)
DO UPDATE SET
    status = EXCLUDED.status,
    last_checked_at = CURRENT_TIMESTAMP;
"""

_DELETE_RESULT = """
DELETE FROM public.result
WHERE software_oid = %s
    AND vulnerability_oid = %s;
"""

_UPDATE_SOFTWARE_CHECKED_AT = """
UPDATE public.software
SET last_checked_at = CURRENT_TIMESTAMP
WHERE oid = ANY(%s::INTEGER[]);
"""


def _existing_software_oids_query(
    software_oid: int | list[int] | None,
) -> tuple[str, tuple[Any, ...]]:
    sql = "SELECT oid FROM public.software\n"
    params: tuple[Any, ...] = ()
    if software_oid is not None:
        if isinstance(software_oid, list):
            sql += "WHERE oid = ANY(%s::INTEGER[])\n"
        else:
            sql += "WHERE oid = %s\n"
        params = (software_oid,)
    return sql + "ORDER BY oid;", params


def _unchecked_software_oids_query(
    software_oid: int | list[int] | None,
) -> tuple[str, tuple[Any, ...]]:
    sql = """
SELECT oid
FROM public.software
WHERE last_checked_at IS NULL
"""
    params: tuple[Any, ...] = ()
    if software_oid is not None:
        if isinstance(software_oid, list):
            sql += "    AND oid = ANY(%s::INTEGER[])\n"
        else:
            sql += "    AND oid = %s\n"
        params = (software_oid,)
    return sql + "ORDER BY oid;", params


def _existing_results_query(
    software_oid: int | list[int] | None,
    vulnerability_oid: int | list[int] | None,
) -> tuple[str, tuple[Any, ...]]:
    sql = """
SELECT software_oid, vulnerability_oid
FROM public.result
"""
    params: tuple[Any, ...] = ()
    if software_oid is not None and vulnerability_oid is not None:
        if isinstance(software_oid, list):
            sql += "WHERE software_oid = ANY(%s::INTEGER[])\n"
            params = (software_oid,)
        else:
            sql += "WHERE software_oid = %s\n"
            params = (software_oid,)
        if isinstance(vulnerability_oid, list):
            sql += "    AND vulnerability_oid = ANY(%s::INTEGER[])\n"
            params += (vulnerability_oid,)
        else:
            sql += "    AND vulnerability_oid = %s\n"
            params += (vulnerability_oid,)
    elif software_oid is not None:
        if isinstance(software_oid, list):
            sql += "WHERE software_oid = ANY(%s::INTEGER[])\n"
        else:
            sql += "WHERE software_oid = %s\n"
        params = (software_oid,)
    elif vulnerability_oid is not None:
        if isinstance(vulnerability_oid, list):
            sql += "WHERE vulnerability_oid = ANY(%s::INTEGER[])\n"
        else:
            sql += "WHERE vulnerability_oid = %s\n"
        params = (vulnerability_oid,)
    return sql + "ORDER BY software_oid, vulnerability_oid;", params


def _validate_candidates(
    candidates: list[dict[str, Any]],
    software_oid: int | list[int] | None = None,
    vulnerability_oid: int | list[int] | None = None,
) -> dict[str, int]:
    try:
        software_oid = _normalize_oid_range(software_oid, "software_oid")
        vulnerability_oid = _normalize_oid_range(
            vulnerability_oid,
            "vulnerability_oid",
        )
    except ValueError as error:
        raise ResultValidationError(str(error)) from error

    counts = {
        "affected": 0,
        "unaffected": 0,
        "unknown": 0,
        "conflict": 0,
    }
    candidate_pairs: set[tuple[int, int]] = set()
    for candidate in candidates:
        candidate_software_oid = candidate.get("software_oid")
        candidate_vulnerability_oid = candidate.get("vulnerability_oid")
        for oid_name, oid in (
            ("software_oid", candidate_software_oid),
            ("vulnerability_oid", candidate_vulnerability_oid),
        ):
            if (
                isinstance(oid, bool)
                or not isinstance(oid, int)
                or oid <= 0
            ):
                raise ResultValidationError(f"Invalid candidate {oid_name}")

        if (
            software_oid is not None
            and (
                candidate_software_oid not in software_oid
                if isinstance(software_oid, list)
                else candidate_software_oid != software_oid
            )
        ) or (
            vulnerability_oid is not None
            and (
                candidate_vulnerability_oid not in vulnerability_oid
                if isinstance(vulnerability_oid, list)
                else candidate_vulnerability_oid != vulnerability_oid
            )
        ):
            raise ResultValidationError(
                "Candidate outside requested result range"
            )

        pair = (candidate_software_oid, candidate_vulnerability_oid)
        if pair in candidate_pairs:
            raise ResultValidationError(
                "Duplicate matcher result candidate pair"
            )
        candidate_pairs.add(pair)

        status = candidate.get("version_result")
        if not isinstance(status, str) or status not in _VALID_STATUSES:
            raise ResultValidationError("Invalid matcher result status")
        counts[status] += 1
    return counts


def sync_results(
    software_oid: int | list[int] | None = None,
    vulnerability_oid: int | list[int] | None = None,
    *,
    only_unchecked: bool = False,
) -> dict:
    """Synchronize the requested candidate range in one transaction."""
    started = time.perf_counter()
    try:
        software_oid = _normalize_oid_range(software_oid, "software_oid")
        vulnerability_oid = _normalize_oid_range(
            vulnerability_oid,
            "vulnerability_oid",
        )
    except ValueError as error:
        raise ResultValidationError(str(error)) from error

    if only_unchecked and vulnerability_oid is not None:
        raise ResultValidationError(
            "only_unchecked cannot be combined with vulnerability_oid"
        )

    if software_oid == [] or vulnerability_oid == []:
        duration = time.perf_counter() - started
        return {
            "candidate_count": 0,
            "affected_count": 0,
            "unaffected_count": 0,
            "unknown_count": 0,
            "conflict_count": 0,
            "upserted_count": 0,
            "removed_count": 0,
            "duration_seconds": duration,
        }

    try:
        with connect_db() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT pg_advisory_xact_lock(
                            hashtext('vscan:sync-results')::BIGINT
                        )
                        """
                    )
                    software_oids: list[int] = []
                    if only_unchecked:
                        software_sql, software_params = (
                            _unchecked_software_oids_query(software_oid)
                        )
                        cursor.execute(software_sql, software_params)
                        software_oids = [
                            row[0] for row in cursor.fetchall()
                        ]
                        logger.info(
                            "Unchecked Software discovered | Software Count=%d",
                            len(software_oids),
                        )
                    elif vulnerability_oid is None:
                        software_sql, software_params = (
                            _existing_software_oids_query(software_oid)
                        )
                        cursor.execute(software_sql, software_params)
                        software_oids = [
                            row[0] for row in cursor.fetchall()
                        ]

                    if only_unchecked and not software_oids:
                        candidates = []
                        status_counts = {
                            "affected": 0,
                            "unaffected": 0,
                            "unknown": 0,
                            "conflict": 0,
                        }
                        stale_pairs: set[tuple[int, int]] = set()
                    else:
                        match_software_oid = (
                            software_oids if only_unchecked else software_oid
                        )
                        candidates = match_vulnerabilities_with_cursor(
                            cursor,
                            match_software_oid,
                            vulnerability_oid,
                        )
                        status_counts = _validate_candidates(
                            candidates,
                            match_software_oid,
                            vulnerability_oid,
                        )

                        existing_software_oid = (
                            software_oids if only_unchecked else software_oid
                        )
                        existing_vulnerability_oid = (
                            None if only_unchecked else vulnerability_oid
                        )
                        existing_sql, existing_params = _existing_results_query(
                            existing_software_oid,
                            existing_vulnerability_oid,
                        )
                        cursor.execute(existing_sql, existing_params)
                        existing_pairs = {
                            (row[0], row[1]) for row in cursor.fetchall()
                        }

                        candidate_pairs = {
                            (
                                candidate["software_oid"],
                                candidate["vulnerability_oid"],
                            )
                            for candidate in candidates
                        }
                        for candidate in candidates:
                            cursor.execute(
                                _UPSERT_RESULT,
                                (
                                    candidate["software_oid"],
                                    candidate["vulnerability_oid"],
                                    candidate["version_result"],
                                ),
                            )

                        stale_pairs = existing_pairs - candidate_pairs
                        for stale_software_oid, stale_vulnerability_oid in sorted(
                            stale_pairs
                        ):
                            cursor.execute(
                                _DELETE_RESULT,
                                (
                                    stale_software_oid,
                                    stale_vulnerability_oid,
                                ),
                            )

                    if vulnerability_oid is None and not (
                        only_unchecked and not software_oids
                    ):
                        cursor.execute(
                            _UPDATE_SOFTWARE_CHECKED_AT,
                            (software_oids,),
                        )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
    except psycopg.Error as error:
        logger.warning(
            "Result synchronization database failure "
            "(%s, SQLSTATE %s)",
            type(error).__name__,
            error.sqlstate or "unknown",
        )
        raise ResultDatabaseError(
            "Result synchronization database failure"
        ) from error

    duration = time.perf_counter() - started
    metrics = {
        "candidate_count": len(candidates),
        "affected_count": status_counts["affected"],
        "unaffected_count": status_counts["unaffected"],
        "unknown_count": status_counts["unknown"],
        "conflict_count": status_counts["conflict"],
        "upserted_count": len(candidates),
        "removed_count": len(stale_pairs),
        "duration_seconds": duration,
    }
    logger.info(
        "Result synchronization completed | Software OID=%s"
        " | Vulnerability OID=%s | Software Count=%d"
        " | Candidates=%d | Affected=%d"
        " | Unaffected=%d | Unknown=%d | Conflict=%d"
        " | Upserted=%d | Removed=%d | Duration=%.3fs",
        software_oid,
        vulnerability_oid,
        len(software_oids),
        metrics["candidate_count"],
        metrics["affected_count"],
        metrics["unaffected_count"],
        metrics["unknown_count"],
        metrics["conflict_count"],
        metrics["upserted_count"],
        metrics["removed_count"],
        duration,
    )
    return metrics

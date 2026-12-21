from __future__ import annotations

from copy import deepcopy
from unittest.mock import MagicMock

import psycopg
import pytest

from backend.app.services import matcher_service


def condition(sources, status="affected", start="120.0", end="121.0"):
    return {
        "sources": sources,
        "vulnerability_conditions": {
            "versions": [
                {
                    "version_kind": "range",
                    "version_start": start,
                    "start_inclusive": True,
                    "version_end": end,
                    "end_inclusive": False,
                    "version_status": status,
                    "version_type": "custom",
                    "changes": [],
                }
            ],
            "default_status": None,
        },
    }


def candidate(
    software_oid=10,
    vulnerability_oid=20,
    version="120.5",
    conditions=None,
):
    return (
        software_oid,
        vulnerability_oid,
        "google",
        "chrome",
        "CVE-2026-0001",
        "chrome",
        "google chrome",
        version,
        conditions if conditions is not None else [condition([{"source_container": "cna"}])],
    )


def install_connection(monkeypatch, rows):
    cursor = MagicMock()
    cursor.fetchall.return_value = rows
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    connect = MagicMock(return_value=connection)
    monkeypatch.setattr(matcher_service, "connect_db", connect)
    return connection, cursor, connect


def test_complete_match_query(monkeypatch):
    connection, cursor, connect = install_connection(monkeypatch, [candidate()])

    result = matcher_service.match_vulnerabilities()

    assert len(result) == 1
    connect.assert_called_once_with()
    assert cursor.execute.call_args_list[1].args[1] == (None, None)
    assert "FROM public.matchproductnames(" in cursor.execute.call_args_list[1].args[0]
    assert "ORDER BY m.software_oid, m.vulnerability_oid" in (
        cursor.execute.call_args_list[1].args[0]
    )
    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid"),
    [
        (10, None),
        (None, 20),
        (10, 20),
    ],
)
def test_specific_oid_queries(monkeypatch, software_oid, vulnerability_oid):
    _, cursor, _ = install_connection(monkeypatch, [])

    assert matcher_service.match_vulnerabilities(
        software_oid=software_oid,
        vulnerability_oid=vulnerability_oid,
    ) == []
    assert cursor.execute.call_args_list[1].args[1] == (
        software_oid,
        vulnerability_oid,
    )


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid", "expected_params"),
    [
        ([10, 11], None, ([10, 11], None)),
        (None, [20, 21], ([20, 21], None)),
        (10, [20, 21], ([20, 21], 10)),
        ([10, 11], 20, ([10, 11], 20)),
        ([10, 11], [20, 21], ([10, 11], [20, 21])),
    ],
)
def test_batch_oid_queries(
    monkeypatch,
    software_oid,
    vulnerability_oid,
    expected_params,
):
    _, cursor, _ = install_connection(monkeypatch, [])

    assert matcher_service.match_vulnerabilities(
        software_oid=software_oid,
        vulnerability_oid=vulnerability_oid,
    ) == []

    sql, params = cursor.execute.call_args_list[1].args
    assert "unnest(%s::INTEGER[])" in sql
    assert "JOIN LATERAL public.matchproductnames(" in sql
    assert params == expected_params


def test_batch_query_filters_second_range_without_cartesian_product(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [])

    matcher_service.match_vulnerabilities([10, 11], [20, 21])

    sql, params = cursor.execute.call_args_list[1].args
    assert "FROM unnest(%s::INTEGER[]) AS software" in sql
    assert "m.vulnerability_oid = ANY(%s::INTEGER[])" in sql
    assert params == ([10, 11], [20, 21])


def test_duplicate_oids_are_removed_without_modifying_input(monkeypatch):
    software_oids = [10, 10, 11]
    vulnerability_oids = [20, 20, 21]
    _, cursor, _ = install_connection(monkeypatch, [])

    matcher_service.match_vulnerabilities(
        software_oids,
        vulnerability_oids,
    )

    assert software_oids == [10, 10, 11]
    assert vulnerability_oids == [20, 20, 21]
    assert cursor.execute.call_args_list[1].args[1] == (
        [10, 11],
        [20, 21],
    )


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid"),
    [
        ([], None),
        (None, []),
        ([], []),
    ],
)
def test_empty_oid_list_does_not_connect(
    monkeypatch,
    software_oid,
    vulnerability_oid,
):
    _, _, connect = install_connection(monkeypatch, [])

    assert matcher_service.match_vulnerabilities(
        software_oid,
        vulnerability_oid,
    ) == []

    connect.assert_not_called()


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid"),
    [
        (True, None),
        (0, None),
        (-10, None),
        ("10", None),
        (10.0, None),
        ([10, True], None),
        ([10, 0], None),
        (None, True),
        (None, 0),
        (None, -20),
        (None, "20"),
        (None, 20.0),
        (None, [20, True]),
        (None, [20, 0]),
    ],
)
def test_invalid_oid_range_does_not_connect(
    monkeypatch,
    software_oid,
    vulnerability_oid,
):
    _, _, connect = install_connection(monkeypatch, [])

    with pytest.raises(ValueError):
        matcher_service.match_vulnerabilities(
            software_oid,
            vulnerability_oid,
        )

    connect.assert_not_called()


def test_sql_is_parameterized(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [])

    matcher_service.match_vulnerabilities(10, 20)

    sql, params = cursor.execute.call_args_list[1].args
    assert "%s::INTEGER" in sql
    assert params == (10, 20)
    assert "10" not in sql
    assert "20" not in sql


def test_cna_and_adp_conditions_are_independent(monkeypatch):
    conditions = [
        condition([{"source_container": "cna"}], start="120.0", end="121.0"),
        condition([{"source_container": "adp[0]"}], start="0", end="120.0"),
    ]
    _, _, _ = install_connection(monkeypatch, [candidate(conditions=conditions)])

    result = matcher_service.match_vulnerabilities()

    results = result[0]["condition_results"]
    assert results[0]["sources"] == [{"source_container": "cna"}]
    assert results[0]["version_status"] == "affected"
    assert results[1]["sources"] == [{"source_container": "adp[0]"}]
    assert results[1]["version_status"] == "unknown"


def test_affected_unaffected_and_unknown_are_preserved(monkeypatch):
    conditions = [
        condition([{"source_container": "cna"}], status="affected"),
        condition([{"source_container": "adp"}], status="unaffected"),
        condition([{"source_container": "adp"}], status="affected"),
    ]
    conditions[1]["vulnerability_conditions"]["versions"][0]["version_start"] = "121.0"
    conditions[1]["vulnerability_conditions"]["versions"][0]["version_end"] = "122.0"
    conditions[1]["vulnerability_conditions"]["default_status"] = "unaffected"
    conditions[2]["vulnerability_conditions"]["versions"][0]["version_start"] = "22.6R2"
    conditions[2]["vulnerability_conditions"]["versions"][0]["version_end"] = "22.6R3"
    _, _, _ = install_connection(monkeypatch, [candidate(conditions=conditions)])

    result = matcher_service.match_vulnerabilities()

    statuses = [
        item["version_status"]
        for item in result[0]["condition_results"]
    ]
    assert statuses == ["affected", "unaffected", "unknown"]
    assert result[0]["version_result"] == "conflict"


def test_inferred_upper_bound_is_preserved_and_integrated(monkeypatch):
    conditions = [condition([{"source_container": "cna"}], status="affected")]
    conditions[0]["vulnerability_conditions"]["versions"][0][
        "version_interpretation"
    ] = "inferred_upper_bound"
    install_connection(monkeypatch, [candidate(conditions=conditions)])

    result = matcher_service.match_vulnerabilities()

    assert result[0]["condition_results"][0]["version_interpretation"] == (
        "inferred_upper_bound"
    )
    assert result[0]["version_result"] == "affected"


def test_special_version_does_not_stop_other_candidates(monkeypatch):
    rows = [
        candidate(software_oid=10, version="22.6R2"),
        candidate(software_oid=11, version="120.5"),
    ]
    _, _, _ = install_connection(monkeypatch, rows)

    result = matcher_service.match_vulnerabilities()

    assert result[0]["condition_results"][0]["version_status"] == "unknown"
    assert result[1]["condition_results"][0]["version_status"] == "affected"


def test_no_candidates_returns_empty_list(monkeypatch):
    install_connection(monkeypatch, [])

    assert matcher_service.match_vulnerabilities() == []


def test_original_conditions_are_not_modified(monkeypatch):
    conditions = [condition([{"source_container": "cna"}])]
    original = deepcopy(conditions)
    install_connection(monkeypatch, [candidate(conditions=conditions)])

    matcher_service.match_vulnerabilities()

    assert conditions == original


def test_only_read_only_sql_is_executed(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [])

    matcher_service.match_vulnerabilities()

    statements = [call.args[0] for call in cursor.execute.call_args_list]
    assert statements[0].strip() == "SET TRANSACTION READ ONLY"
    assert all(
        not statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
        for statement in statements
    )


def test_database_error_does_not_leak_sensitive_details(monkeypatch):
    cursor = MagicMock()
    cursor.execute.side_effect = psycopg.Error("password=secret")
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        matcher_service,
        "connect_db",
        MagicMock(return_value=connection),
    )

    with pytest.raises(matcher_service.MatcherDatabaseError) as error:
        matcher_service.match_vulnerabilities()

    assert str(error.value) == "Matcher database query failed"
    assert "secret" not in str(error.value)

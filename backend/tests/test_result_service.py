from __future__ import annotations

from unittest.mock import MagicMock

import psycopg
import pytest

from backend.app.services import result_service


def candidate(software_oid=10, vulnerability_oid=20, status="affected"):
    return {
        "software_oid": software_oid,
        "vulnerability_oid": vulnerability_oid,
        "version_result": status,
    }


def install_connection(
    monkeypatch,
    candidates,
    existing=(),
    software_oids=None,
):
    cursor = MagicMock()
    if software_oids is None:
        software_oids = [
            candidate_data["software_oid"] for candidate_data in candidates
        ]
        if not software_oids:
            software_oids = list(dict.fromkeys(row[0] for row in existing))

    def fetchall():
        sql = cursor.execute.call_args_list[-1].args[0]
        if "SELECT oid" in sql and "FROM public.software" in sql:
            return [(oid,) for oid in software_oids]
        return existing

    cursor.fetchall.side_effect = fetchall
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        result_service,
        "connect_db",
        MagicMock(return_value=connection),
    )
    match = MagicMock(return_value=candidates)
    monkeypatch.setattr(
        result_service,
        "match_vulnerabilities_with_cursor",
        match,
    )
    return connection, cursor, match


def assert_no_result_writes(cursor):
    assert not any(
        call.args[0].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
        for call in cursor.execute.call_args_list
    )


def find_execute(cursor, sql_prefix):
    return next(
        call
        for call in cursor.execute.call_args_list
        if call.args[0].lstrip().upper().startswith(sql_prefix)
    )


@pytest.mark.parametrize(
    "status",
    ["affected", "unaffected", "unknown", "conflict"],
)
def test_all_valid_statuses_are_upserted(monkeypatch, status):
    _, cursor, _ = install_connection(monkeypatch, [candidate(status=status)])

    metrics = result_service.sync_results()

    assert metrics[f"{status}_count"] == 1
    assert metrics["upserted_count"] == 1
    upsert = find_execute(cursor, "INSERT")
    assert upsert.args[1] == (10, 20, status)


def test_repeated_candidate_uses_single_upsert_and_preserves_since_at(
    monkeypatch,
):
    _, cursor, _ = install_connection(
        monkeypatch,
        [candidate(status="affected")],
        existing=[(10, 20)],
    )

    result_service.sync_results()

    upsert_sql = find_execute(cursor, "INSERT").args[0]
    assert "ON CONFLICT (software_oid, vulnerability_oid)" in upsert_sql
    assert "status = EXCLUDED.status" in upsert_sql
    assert "last_checked_at = CURRENT_TIMESTAMP" in upsert_sql
    assert "since_at" not in upsert_sql


def test_mock_upsert_verifies_last_checked_at_but_not_database_time(
    monkeypatch,
):
    _, cursor, _ = install_connection(monkeypatch, [candidate()])

    result_service.sync_results()

    upsert_sql = find_execute(cursor, "INSERT").args[0]
    assert "last_checked_at = CURRENT_TIMESTAMP" in upsert_sql
    assert "since_at" not in upsert_sql


def test_status_change_does_not_delete_candidate(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [candidate(status="unaffected")],
        existing=[(10, 20)],
    )

    result_service.sync_results()

    upsert = find_execute(cursor, "INSERT")
    assert upsert.args[1] == (10, 20, "unaffected")


def test_unknown_to_affected_is_upserted(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [candidate(status="affected")],
        existing=[(10, 20)],
    )

    result_service.sync_results()

    assert find_execute(cursor, "INSERT").args[1] == (
        10,
        20,
        "affected",
    )


def test_stale_candidate_is_removed(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [candidate(software_oid=10, vulnerability_oid=20)],
        existing=[(10, 20), (10, 21)],
    )

    metrics = result_service.sync_results(software_oid=10)

    assert metrics["removed_count"] == 1
    delete = find_execute(cursor, "DELETE")
    assert delete.args[1] == (10, 21)
    assert "DELETE FROM public.result" in delete.args[0]


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid", "expected_params"),
    [
        (10, None, (10,)),
        (None, 20, (20,)),
        (10, 20, (10, 20)),
        (None, None, ()),
    ],
)
def test_oid_query_ranges(
    monkeypatch,
    software_oid,
    vulnerability_oid,
    expected_params,
):
    _, cursor, match = install_connection(monkeypatch, [])

    result_service.sync_results(software_oid, vulnerability_oid)

    match.assert_called_once_with(cursor, software_oid, vulnerability_oid)
    existing_index = 2 if vulnerability_oid is None else 1
    existing = cursor.execute.call_args_list[existing_index]
    assert existing.args[1] == expected_params


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid", "expected_params"),
    [
        ([10, 11], None, ([10, 11],)),
        (None, [20, 21], ([20, 21],)),
        ([10, 11], [20, 21], ([10, 11], [20, 21])),
    ],
)
def test_batch_oid_query_ranges(
    monkeypatch,
    software_oid,
    vulnerability_oid,
    expected_params,
):
    _, cursor, match = install_connection(monkeypatch, [])

    result_service.sync_results(software_oid, vulnerability_oid)

    match.assert_called_once_with(
        cursor,
        software_oid,
        vulnerability_oid,
    )
    existing_index = 2 if vulnerability_oid is None else 1
    existing = cursor.execute.call_args_list[existing_index]
    assert existing.args[1] == expected_params
    assert "ANY(%s::INTEGER[])" in existing.args[0]


def test_duplicate_oids_are_removed_without_modifying_input(monkeypatch):
    software_oids = [10, 10, 11]
    vulnerability_oids = [20, 20, 21]
    _, cursor, match = install_connection(monkeypatch, [])

    result_service.sync_results(software_oids, vulnerability_oids)

    assert software_oids == [10, 10, 11]
    assert vulnerability_oids == [20, 20, 21]
    match.assert_called_once_with(cursor, [10, 11], [20, 21])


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
    connect = MagicMock()
    monkeypatch.setattr(result_service, "connect_db", connect)

    metrics = result_service.sync_results(
        software_oid,
        vulnerability_oid,
    )

    assert metrics["candidate_count"] == 0
    assert metrics["upserted_count"] == 0
    assert metrics["removed_count"] == 0
    connect.assert_not_called()


@pytest.mark.parametrize(
    ("software_oid", "software_oids", "expected_params"),
    [
        (10, [10], (10,)),
        ([10, 11], [10, 11], ([10, 11],)),
        (None, [10, 11], ()),
    ],
)
def test_complete_match_updates_only_existing_software(
    monkeypatch,
    software_oid,
    software_oids,
    expected_params,
):
    _, cursor, _ = install_connection(
        monkeypatch,
        [],
        software_oids=software_oids,
    )

    result_service.sync_results(software_oid=software_oid)

    software_query = cursor.execute.call_args_list[1]
    assert "SELECT oid FROM public.software" in software_query.args[0]
    assert software_query.args[1] == expected_params
    software_update = find_execute(cursor, "UPDATE")
    assert "last_checked_at = CURRENT_TIMESTAMP" in software_update.args[0]
    assert software_update.args[1] == (software_oids,)


def test_complete_match_updates_only_software_existing_before_match(
    monkeypatch,
):
    _, cursor, _ = install_connection(
        monkeypatch,
        [],
        software_oids=[10],
    )

    result_service.sync_results(software_oid=[10, 11])

    software_update = find_execute(cursor, "UPDATE")
    assert software_update.args[1] == ([10],)


def test_only_unchecked_matches_pending_software(monkeypatch):
    _, cursor, match = install_connection(
        monkeypatch,
        [],
        software_oids=[10],
    )

    metrics = result_service.sync_results(only_unchecked=True)

    assert metrics["candidate_count"] == 0
    pending_query = cursor.execute.call_args_list[1]
    assert "last_checked_at IS NULL" in pending_query.args[0]
    assert pending_query.args[1] == ()
    match.assert_called_once_with(cursor, [10], None)
    software_update = find_execute(cursor, "UPDATE")
    assert software_update.args[1] == ([10],)


def test_only_unchecked_without_pending_software_does_not_match(monkeypatch):
    connection, cursor, match = install_connection(
        monkeypatch,
        [],
        software_oids=[],
    )

    metrics = result_service.sync_results(only_unchecked=True)

    assert metrics["candidate_count"] == 0
    match.assert_not_called()
    assert_no_result_writes(cursor)
    connection.commit.assert_called_once_with()
    connection.rollback.assert_not_called()


def test_only_unchecked_scopes_pending_software(monkeypatch):
    _, cursor, match = install_connection(
        monkeypatch,
        [],
        software_oids=[10],
    )

    result_service.sync_results(
        software_oid=[10, 11],
        only_unchecked=True,
    )

    pending_query = cursor.execute.call_args_list[1]
    assert "last_checked_at IS NULL" in pending_query.args[0]
    assert "oid = ANY(%s::INTEGER[])" in pending_query.args[0]
    assert pending_query.args[1] == ([10, 11],)
    match.assert_called_once_with(cursor, [10], None)
    software_update = find_execute(cursor, "UPDATE")
    assert software_update.args[1] == ([10],)


def test_only_unchecked_rejects_vulnerability_range(monkeypatch):
    connect = MagicMock()
    monkeypatch.setattr(result_service, "connect_db", connect)

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results(
            vulnerability_oid=20,
            only_unchecked=True,
        )

    connect.assert_not_called()


def test_only_unchecked_advisory_lock_precedes_pending_query(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [],
        software_oids=[],
    )

    result_service.sync_results(only_unchecked=True)

    assert "vscan:sync-results" in cursor.execute.call_args_list[0].args[0]
    assert "last_checked_at IS NULL" in cursor.execute.call_args_list[1].args[0]


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid"),
    [
        (None, 20),
        (10, 20),
    ],
)
def test_vulnerability_only_match_does_not_update_software(
    monkeypatch,
    software_oid,
    vulnerability_oid,
):
    _, cursor, _ = install_connection(monkeypatch, [])

    result_service.sync_results(software_oid, vulnerability_oid)

    assert not any(
        "SELECT oid FROM public.software" in call.args[0]
        for call in cursor.execute.call_args_list
    )
    assert not any(
        call.args[0].lstrip().upper().startswith("UPDATE")
        for call in cursor.execute.call_args_list
    )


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
    connect = MagicMock()
    monkeypatch.setattr(result_service, "connect_db", connect)

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results(
            software_oid,
            vulnerability_oid,
        )

    connect.assert_not_called()


def test_out_of_scope_results_are_not_removed(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [],
        existing=[(10, 20)],
    )

    result_service.sync_results(software_oid=10)

    assert find_execute(cursor, "DELETE").args[1] == (10, 20)
    assert cursor.execute.call_args_list[2].args[1] == (10,)


def test_successful_empty_match_removes_scoped_results(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [], existing=[(10, 20)])

    metrics = result_service.sync_results(software_oid=10)

    assert metrics["candidate_count"] == 0
    assert metrics["removed_count"] == 1
    assert find_execute(cursor, "DELETE").args[1] == (10, 20)


def test_match_failure_rolls_back_without_deleting(monkeypatch):
    connection, cursor, match = install_connection(monkeypatch, [])
    match.side_effect = psycopg.Error("password=secret")

    with pytest.raises(result_service.ResultDatabaseError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert not any(
        call.args[0].lstrip().upper().startswith("DELETE")
        for call in cursor.execute.call_args_list
    )


def test_write_failure_rolls_back_complete_transaction(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [candidate()])
    cursor.execute.side_effect = [
        None,
        None,
        psycopg.Error("password=secret"),
    ]
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        result_service,
        "connect_db",
        MagicMock(return_value=connection),
    )

    with pytest.raises(result_service.ResultDatabaseError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()


def test_software_update_failure_rolls_back_complete_transaction(monkeypatch):
    connection, cursor, _ = install_connection(monkeypatch, [candidate()])
    cursor.execute.side_effect = [
        None,
        None,
        None,
        None,
        psycopg.Error("password=secret"),
    ]

    with pytest.raises(result_service.ResultDatabaseError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()


def test_batch_write_failure_rolls_back_complete_transaction(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [
            candidate(software_oid=10),
            candidate(software_oid=11),
        ],
    )
    cursor.execute.side_effect = [
        None,
        None,
        psycopg.Error("password=secret"),
    ]
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        result_service,
        "connect_db",
        MagicMock(return_value=connection),
    )

    with pytest.raises(result_service.ResultDatabaseError):
        result_service.sync_results([10, 11])

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()


def test_all_sql_is_parameterized(monkeypatch):
    _, cursor, _ = install_connection(monkeypatch, [candidate()])

    result_service.sync_results(10, 20)

    for call in cursor.execute.call_args_list:
        sql = call.args[0]
        assert "10" not in sql
        assert "20" not in sql
    assert "vscan:sync-results" in cursor.execute.call_args_list[0].args[0]
    assert "%s" in cursor.execute.call_args_list[1].args[0]
    assert "%s" in cursor.execute.call_args_list[2].args[0]


def test_database_error_does_not_leak_sensitive_details(monkeypatch):
    _, _, match = install_connection(monkeypatch, [])
    match.side_effect = psycopg.Error("password=secret")

    with pytest.raises(result_service.ResultDatabaseError) as error:
        result_service.sync_results()

    assert str(error.value) == "Result synchronization database failure"
    assert "secret" not in str(error.value)


def test_invalid_status_rolls_back_before_write(monkeypatch):
    _, cursor, _ = install_connection(
        monkeypatch,
        [candidate(status="invalid")],
    )
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        result_service,
        "connect_db",
        MagicMock(return_value=connection),
    )

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert_no_result_writes(cursor)


@pytest.mark.parametrize(
    ("field", "invalid_oid"),
    [
        ("software_oid", True),
        ("software_oid", None),
        ("software_oid", "10"),
        ("software_oid", 10.0),
        ("software_oid", 0),
        ("software_oid", -10),
        ("vulnerability_oid", True),
        ("vulnerability_oid", None),
        ("vulnerability_oid", "20"),
        ("vulnerability_oid", 20.0),
        ("vulnerability_oid", 0),
        ("vulnerability_oid", -20),
    ],
)
def test_invalid_candidate_oid_rolls_back_before_write(
    monkeypatch,
    field,
    invalid_oid,
):
    candidate_data = candidate()
    candidate_data[field] = invalid_oid
    connection, cursor, _ = install_connection(
        monkeypatch,
        [candidate_data],
    )

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert_no_result_writes(cursor)


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid", "candidate_data"),
    [
        (10, 20, candidate(software_oid=11, vulnerability_oid=20)),
        (10, 20, candidate(software_oid=10, vulnerability_oid=21)),
    ],
)
def test_candidate_outside_requested_range_rolls_back_before_write(
    monkeypatch,
    software_oid,
    vulnerability_oid,
    candidate_data,
):
    connection, cursor, _ = install_connection(
        monkeypatch,
        [candidate_data],
    )

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results(software_oid, vulnerability_oid)

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert_no_result_writes(cursor)


@pytest.mark.parametrize(
    ("software_oid", "vulnerability_oid", "candidate_data"),
    [
        ([10, 11], [20, 21], candidate(software_oid=12)),
        ([10, 11], [20, 21], candidate(vulnerability_oid=22)),
    ],
)
def test_batch_candidate_outside_range_rolls_back_before_write(
    monkeypatch,
    software_oid,
    vulnerability_oid,
    candidate_data,
):
    connection, cursor, _ = install_connection(
        monkeypatch,
        [candidate_data],
    )

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results(software_oid, vulnerability_oid)

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert_no_result_writes(cursor)


def test_duplicate_candidate_pair_rolls_back_before_write(monkeypatch):
    connection, cursor, _ = install_connection(
        monkeypatch,
        [
            candidate(status="affected"),
            candidate(status="unaffected"),
        ],
    )

    with pytest.raises(result_service.ResultValidationError):
        result_service.sync_results()

    connection.rollback.assert_called_once_with()
    connection.commit.assert_not_called()
    assert_no_result_writes(cursor)


def test_matcher_read_only_public_function_is_unchanged(monkeypatch):
    from backend.app.services import matcher_service

    cursor = MagicMock()
    cursor.fetchall.return_value = []
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(
        matcher_service,
        "connect_db",
        MagicMock(return_value=connection),
    )

    assert matcher_service.match_vulnerabilities() == []

    assert cursor.execute.call_args_list[0].args[0] == (
        "SET TRANSACTION READ ONLY"
    )
    connection.rollback.assert_called_once_with()

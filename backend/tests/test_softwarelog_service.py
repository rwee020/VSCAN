from datetime import datetime, timezone
from unittest.mock import MagicMock

import psycopg
import pytest
from psycopg.types.json import Jsonb

from backend.app.services import softwarelog_service as service


UPLOAD = {
    "schema_version": "3.0",
    "scanned_at": "2026-12-17T04:07:15+08:00",
    "summary": {"total": 0, "hklm64": 0, "hklm32": 0, "hkcu": 0},
    "software": [],
}
UPLOADED_AT = datetime(2026, 12, 17, 12, 7, 15, tzinfo=timezone.utc)


def install_connection(monkeypatch, fetchone_values, *, execute_errors=None, commit_error=None):
    cursor = MagicMock()
    cursor.fetchone.side_effect = fetchone_values
    if execute_errors is not None:
        cursor.execute.side_effect = execute_errors

    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    if commit_error is not None:
        connection.commit.side_effect = commit_error
    monkeypatch.setattr(service, "connect_db", lambda: connection)
    return connection, cursor


def create():
    return service.create_softwarelog(
        device_oid=501,
        uploadby=41,
        message_id="line-message-1",
        file_name="software.json",
        file_size=128,
        raw_json=UPLOAD,
        uploaded_at=UPLOADED_AT,
    )


def test_create_inserts_softwarelog_and_adapts_raw_json_as_jsonb(monkeypatch):
    connection, cursor = install_connection(monkeypatch, [(1,), (723,)])

    log_id = create()

    assert log_id == 723
    authorization_sql, authorization_params = cursor.execute.call_args_list[0].args
    assert "public.orel" in authorization_sql
    assert "FOR KEY SHARE" in authorization_sql
    assert authorization_params == (41, 501)

    insert_sql, insert_params = cursor.execute.call_args_list[1].args
    assert "INSERT INTO public.softwarelog" in insert_sql
    assert "ON CONFLICT (message_id) DO NOTHING" in insert_sql
    assert "'processing', NULL" in insert_sql
    assert insert_params[:5] == (501, 41, "line-message-1", "software.json", 128)
    assert isinstance(insert_params[5], Jsonb)
    assert insert_params[5].obj == UPLOAD
    assert insert_params[6] == UPLOADED_AT
    assert connection.commit.call_count == 1
    connection.rollback.assert_not_called()


def test_create_rejects_member_without_device_relationship_and_rolls_back(monkeypatch):
    connection, cursor = install_connection(monkeypatch, [None])

    with pytest.raises(service.SoftwareLogDeviceAccessDeniedError):
        create()

    assert cursor.execute.call_count == 1
    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()


def test_create_rolls_back_and_wraps_database_write_failure(monkeypatch):
    connection, cursor = install_connection(
        monkeypatch,
        [(1,)],
        execute_errors=[None, psycopg.errors.CheckViolation("invalid row")],
    )

    with pytest.raises(service.SoftwareLogDatabaseError):
        create()

    assert cursor.execute.call_count == 2
    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()


def test_create_rolls_back_and_logs_safe_unexpected_failure(monkeypatch, caplog):
    connection, cursor = install_connection(
        monkeypatch,
        [(1,)],
        execute_errors=[None, RuntimeError("secret database field value")],
    )

    with pytest.raises(service.SoftwareLogUnexpectedError):
        create()

    assert "Unexpected SoftwareLog failure (RuntimeError)" in caplog.text
    assert "softwarelog_service.py" in caplog.text
    assert "secret database field value" not in caplog.text
    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()


def test_duplicate_message_id_returns_existing_id_when_upload_matches(monkeypatch):
    connection, cursor = install_connection(monkeypatch, [(1,), None, (723,)])

    assert create() == 723

    lookup_sql, lookup_params = cursor.execute.call_args_list[2].args
    assert "SELECT log_id" in lookup_sql
    assert "device_oid = %s" in lookup_sql
    assert "uploadby = %s" in lookup_sql
    assert lookup_params[:5] == (
        "line-message-1",
        501,
        41,
        "software.json",
        128,
    )
    assert isinstance(lookup_params[5], Jsonb)
    assert lookup_params[5].obj == UPLOAD
    assert lookup_params[6] == UPLOADED_AT
    connection.commit.assert_called_once()


@pytest.mark.parametrize(
    ("conflicting_owner", "conflicting_device"),
    [(99, 501), (41, 999)],
)
def test_duplicate_message_id_conflicts_for_another_member_or_device(
    monkeypatch,
    conflicting_owner,
    conflicting_device,
):
    connection, cursor = install_connection(monkeypatch, [(1,), None, None])

    with pytest.raises(service.SoftwareLogDataConflictError):
        create()

    lookup_sql, lookup_params = cursor.execute.call_args_list[2].args
    assert "device_oid = %s" in lookup_sql
    assert "uploadby = %s" in lookup_sql
    assert lookup_params[1:3] == (501, 41)
    assert (conflicting_device, conflicting_owner) != lookup_params[1:3]
    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()


def test_retry_after_uncertain_commit_returns_original_log_id(monkeypatch):
    first_cursor = MagicMock()
    first_cursor.fetchone.side_effect = [(1,), (723,)]
    first_connection = MagicMock()
    first_connection.__enter__.return_value = first_connection
    first_connection.cursor.return_value.__enter__.return_value = first_cursor
    first_connection.commit.side_effect = psycopg.OperationalError(
        "connection lost during commit"
    )

    retry_connection, retry_cursor = install_connection(
        monkeypatch,
        [(1,), None, (723,)],
    )
    monkeypatch.setattr(
        service,
        "connect_db",
        MagicMock(side_effect=[first_connection, retry_connection]),
    )

    with pytest.raises(service.SoftwareLogTransientDatabaseError):
        create()
    assert create() == 723

    first_connection.rollback.assert_called_once()
    retry_connection.commit.assert_called_once()
    assert "ON CONFLICT (message_id) DO NOTHING" in (
        retry_cursor.execute.call_args_list[1].args[0]
    )

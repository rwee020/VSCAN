from datetime import datetime, timezone
from unittest.mock import MagicMock

import psycopg
import pytest
from psycopg.types.json import Jsonb

from backend.app.services import software_service as service


UPLOADED_AT = datetime(2026, 12, 17, 12, 7, 15, tzinfo=timezone.utc)
RECORDS = [{"name": "Example Software", "search_name": "example software"}]


def install_connections(monkeypatch, *, fetchone_values, rowcount=1):
    cursor = MagicMock()
    cursor.fetchone.side_effect = fetchone_values
    cursor.rowcount = rowcount
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor

    failure_cursor = MagicMock()
    failure_cursor.rowcount = 1
    failure_connection = MagicMock()
    failure_connection.__enter__.return_value = failure_connection
    failure_connection.cursor.return_value.__enter__.return_value = failure_cursor

    monkeypatch.setattr(
        service,
        "connect_db",
        MagicMock(side_effect=[connection, failure_connection]),
    )
    return connection, cursor, failure_connection, failure_cursor


def test_success_syncs_full_jsonb_and_completes_in_one_transaction(monkeypatch):
    connection, cursor, _, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            (1,),
            None,
            (77,),
        ],
    )

    count = service.process_software_inventory(701, 41, 501, RECORDS)

    assert count == 77
    assert "pg_advisory_xact_lock" in cursor.execute.call_args_list[0].args[0]
    assert "hashtext('vscan:ensure-software')" in (
        cursor.execute.call_args_list[0].args[0]
    )
    sync_sql, sync_params = cursor.execute.call_args_list[4].args
    assert "public.syncDeviceSoftware" in sync_sql
    assert sync_params[0] == 501
    assert isinstance(sync_params[1], Jsonb)
    assert sync_params[1].obj == RECORDS
    complete_sql, complete_params = cursor.execute.call_args_list[5].args
    assert "status = 'completed'" in complete_sql
    assert "error_message = NULL" in complete_sql
    assert complete_params == (701,)
    connection.commit.assert_called_once()
    connection.rollback.assert_not_called()


def test_empty_inventory_is_passed_as_complete_jsonb_array(monkeypatch):
    connection, cursor, _, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            (1,),
            None,
            (0,),
        ],
    )

    assert service.process_software_inventory(701, 41, 501, []) == 0

    sync_params = cursor.execute.call_args_list[4].args[1]
    assert isinstance(sync_params[1], Jsonb)
    assert sync_params[1].obj == []
    connection.commit.assert_called_once()


def test_sql_function_failure_rolls_back_and_marks_original_log_failed(monkeypatch):
    connection, cursor, failure_connection, failure_cursor = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            (1,),
            None,
        ],
    )
    cursor.execute.side_effect = [
        None,
        None,
        None,
        None,
        psycopg.errors.RaiseException("function failed"),
    ]

    with pytest.raises(service.SoftwareInventoryDatabaseError):
        service.process_software_inventory(701, 41, 501, RECORDS)

    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()
    failure_connection.commit.assert_called_once()
    failed_sql, failed_params = failure_cursor.execute.call_args.args
    assert "status = 'failed'" in failed_sql
    assert "AND status = 'processing'" in failed_sql
    assert failed_params == (
        "software_sync_failure",
        701,
        501,
        41,
    )


def test_completed_update_failure_rolls_back_sync_and_marks_failed(monkeypatch):
    connection, cursor, failure_connection, failure_cursor = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            (1,),
            None,
            (77,),
        ],
    )

    def execute(sql, params=None):
        if "status = 'completed'" in sql:
            cursor.rowcount = 0

    cursor.execute.side_effect = execute

    with pytest.raises(service.SoftwareInventoryStateError):
        service.process_software_inventory(701, 41, 501, RECORDS)

    connection.rollback.assert_called_once()
    connection.commit.assert_not_called()
    failure_connection.commit.assert_called_once()
    assert "status = 'failed'" in failure_cursor.execute.call_args.args[0]


def test_no_device_access_does_not_call_sync(monkeypatch):
    connection, cursor, failure_connection, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            None,
        ],
    )

    with pytest.raises(service.SoftwareInventoryAccessDeniedError):
        service.process_software_inventory(701, 41, 501, RECORDS)

    assert not any(
        "syncDeviceSoftware" in call.args[0]
        for call in cursor.execute.call_args_list
    )
    connection.rollback.assert_called_once()
    failure_connection.commit.assert_called_once()


def test_newer_completed_upload_marks_old_log_failed_without_sync(monkeypatch):
    connection, cursor, failure_connection, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("processing", UPLOADED_AT),
            (1,),
            (1,),
        ],
    )

    with pytest.raises(service.SoftwareInventoryStaleError):
        service.process_software_inventory(701, 41, 501, RECORDS)

    assert not any(
        "syncDeviceSoftware" in call.args[0]
        for call in cursor.execute.call_args_list
    )
    stale_update = cursor.execute.call_args_list[4].args
    assert "superseded_by_newer_completed_upload" in stale_update[0]
    assert stale_update[1] == (701, 501, 41)
    connection.commit.assert_called_once()
    connection.rollback.assert_not_called()
    failure_connection.commit.assert_not_called()


def test_completed_log_is_not_resynced_and_returns_none(monkeypatch):
    connection, cursor, failure_connection, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("completed", UPLOADED_AT),
            (1,),
        ],
    )

    assert service.process_software_inventory(701, 41, 501, RECORDS) is None

    assert not any(
        "syncDeviceSoftware" in call.args[0]
        for call in cursor.execute.call_args_list
    )
    assert len(cursor.execute.call_args_list) == 3
    connection.commit.assert_called_once()
    failure_connection.commit.assert_not_called()


def test_failed_state_is_not_reclassified_as_success(monkeypatch):
    connection, cursor, failure_connection, _ = install_connections(
        monkeypatch,
        fetchone_values=[
            ("failed", UPLOADED_AT),
            (1,),
        ],
    )

    with pytest.raises(service.SoftwareInventoryStateError):
        service.process_software_inventory(701, 41, 501, RECORDS)

    assert not any(
        "syncDeviceSoftware" in call.args[0]
        for call in cursor.execute.call_args_list
    )
    connection.rollback.assert_called_once()
    failure_connection.commit.assert_called_once()

from unittest.mock import MagicMock

import psycopg
import pytest

from backend.app.services import member_service


def install_member_query(monkeypatch, row=None, error=None):
    cursor = MagicMock()
    cursor.fetchone.return_value = row
    if error is not None:
        cursor.execute.side_effect = error

    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.cursor.return_value.__enter__.return_value = cursor
    monkeypatch.setattr(member_service, "connect_db", lambda: connection)
    return cursor


def test_get_member_by_line_user_id_returns_member_and_personal_class(monkeypatch):
    cursor = install_member_query(monkeypatch, (41, "Member Name", "picture", [141]))

    result = member_service.get_member_by_line_user_id("U-41")

    assert result == {
        "id": 41,
        "display_name": "Member Name",
        "picture_url": "picture",
        "personal_cid": 141,
    }
    assert cursor.execute.call_args.args[1] == ("Member", "U-41")
    assert "m.line_user_id = %s" in cursor.execute.call_args.args[0]
    assert not any(
        word in cursor.execute.call_args.args[0].upper()
        for word in ("INSERT", "UPDATE", "DELETE")
    )


def test_get_member_by_line_user_id_returns_none_when_member_is_missing(monkeypatch):
    install_member_query(monkeypatch)

    assert member_service.get_member_by_line_user_id("U-missing") is None


def test_get_member_by_line_user_id_distinguishes_missing_personal_class(monkeypatch):
    install_member_query(monkeypatch, (41, "Member Name", "picture", []))

    with pytest.raises(member_service.MemberClassMissingError) as error:
        member_service.get_member_by_line_user_id("U-41")

    assert error.value.member == {
        "id": 41,
        "display_name": "Member Name",
        "picture_url": "picture",
    }


def test_get_member_by_line_user_id_rejects_ambiguous_personal_class(monkeypatch):
    install_member_query(monkeypatch, (41, "Member Name", "picture", [141, 142]))

    with pytest.raises(member_service.MemberClassAmbiguousError):
        member_service.get_member_by_line_user_id("U-41")


def test_get_member_by_line_user_id_wraps_database_errors(monkeypatch):
    install_member_query(monkeypatch, error=psycopg.OperationalError("database down"))

    with pytest.raises(member_service.MemberDatabaseError):
        member_service.get_member_by_line_user_id("U-41")

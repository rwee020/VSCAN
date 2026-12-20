import asyncio
from datetime import datetime, timezone

import httpx
import jwt
import psycopg
import pytest
from fastapi import FastAPI

from backend.app import auth
from backend.app.routers import uploads


class FakeCursor:
    def __init__(self, one_rows=(), rows=(), execute_error_at=None):
        self.one_rows = list(one_rows)
        self.rows = list(rows)
        self.execute_error_at = execute_error_at
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.queries.append((query, params))
        if self.execute_error_at == len(self.queries) - 1:
            raise psycopg.OperationalError("simulated database failure")

    def fetchone(self):
        return self.one_rows.pop(0)

    def fetchall(self):
        if self.rows:
            return self.rows.pop(0)
        return []


class FakeConnection:
    def __init__(self, cursor):
        self.cursor_value = cursor

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def cursor(self):
        return self.cursor_value


@pytest.fixture
def api(monkeypatch):
    secret = "test-secret-with-more-than-32-bytes-long"
    monkeypatch.setenv("VSCAN_JWT_SECRET", secret)
    auth_cursor = FakeCursor(one_rows=[(42, "Test Member", None, [99])])
    query_cursor = FakeCursor(
        one_rows=[
            (7, "Upload"),
            (True,),
            (1,),
        ],
        rows=[
            [(6, 20)],
            [
                (
                    8,
                    20,
                    "PC1",
                    42,
                    "Test Member",
                    "software.json",
                    128,
                    14,
                    "completed",
                    datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 19, 10, 1, tzinfo=timezone.utc),
                ),
                (
                    7,
                    20,
                    "PC1",
                    42,
                    "Test Member",
                    "software.json",
                    64,
                    7,
                    "completed",
                    datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 18, 10, 1, tzinfo=timezone.utc),
                ),
            ],
        ],
    )
    monkeypatch.setattr(
        auth,
        "connect_db",
        lambda: FakeConnection(auth_cursor),
    )
    monkeypatch.setattr(
        uploads,
        "connect_db",
        lambda: FakeConnection(query_cursor),
    )
    app = FastAPI()
    app.include_router(uploads.router)
    return app, auth_cursor, query_cursor


def request(app, path, token=None):
    async def send():
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.get(path, headers=headers)

    return asyncio.run(send())


def test_member_can_query_upload_records_for_owned_device(api):
    app, _, query_cursor = api

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == [
        {
            "log_id": 8,
            "device_oid": 20,
            "device_name": "PC1",
            "uploadby": 42,
            "uploader_name": "Test Member",
            "file_name": "software.json",
            "file_size": 128,
            "software_count": 14,
            "status": "completed",
            "uploaded_at": "2026-12-19T10:00:00Z",
            "processed_at": "2026-12-19T10:01:00Z",
        },
        {
            "log_id": 7,
            "device_oid": 20,
            "device_name": "PC1",
            "uploadby": 42,
            "uploader_name": "Test Member",
            "file_name": "software.json",
            "file_size": 64,
            "software_count": 7,
            "status": "completed",
            "uploaded_at": "2026-12-18T10:00:00Z",
            "processed_at": "2026-12-18T10:01:00Z",
        },
    ]
    assert query_cursor.queries[0][1] == (7,)
    assert query_cursor.queries[1][1] == ("Member", 42, 7)
    assert query_cursor.queries[2][1] == (7,)
    assert query_cursor.queries[3][1] == (42, 20)
    assert query_cursor.queries[4][1] == (20,)

    upload_query = " ".join(query_cursor.queries[4][0].split())
    assert "FROM public.vd_softwarelog" in upload_query
    assert "ORDER BY uploaded_at DESC, log_id DESC" in upload_query
    assert "error_message" not in upload_query
    assert "raw_json" not in upload_query
    assert "message_id" not in upload_query
    assert "SELECT *" not in upload_query


def test_empty_device_uploads_return_empty_array(api):
    app, _, query_cursor = api
    query_cursor.rows[-1] = []

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.parametrize(
    ("class_row", "status"),
    [
        (None, 404),
        ((7, "Software"), 400),
    ],
)
def test_missing_or_wrong_type_cid_is_rejected(api, class_row, status):
    app, _, query_cursor = api
    query_cursor.one_rows = [class_row]

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == status
    assert len(query_cursor.queries) == 1


@pytest.mark.parametrize("token_kind", ["missing", "invalid", "expired"])
def test_uploads_requires_valid_jwt(api, token_kind):
    token = None
    if token_kind == "invalid":
        token = "not-a-jwt"
    elif token_kind == "expired":
        token = jwt.encode(
            {"sub": "42", "iss": "vscan", "iat": 1, "exp": 2},
            auth.get_jwt_secret(),
            algorithm="HS256",
        )

    response = request(api[0], "/api/uploads/7", token)

    assert response.status_code == 401


def test_member_without_class_access_is_forbidden(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [(7, "Upload"), (False,)]

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 403
    assert len(query_cursor.queries) == 2


def test_member_without_device_orel_is_forbidden(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [(7, "Upload"), (True,), None]

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 403
    assert len(query_cursor.queries) == 4


def test_ambiguous_device_relationship_is_unavailable(api):
    app, _, query_cursor = api
    query_cursor.rows = [[], []]

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 503
    assert len(query_cursor.queries) == 3


def test_database_failure_is_unavailable(api):
    app, _, query_cursor = api
    query_cursor.execute_error_at = 4

    response = request(app, "/api/uploads/7", auth.create_app_token(42))

    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}

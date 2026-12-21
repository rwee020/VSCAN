import asyncio

import httpx
import jwt
import pytest
from fastapi import FastAPI

from backend.app import auth
from backend.app.routers import co


class FakeCursor:
    def __init__(self, one_rows=(), rows=()):
        self.one_rows = list(one_rows)
        self.rows = list(rows)
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.queries.append((query, params))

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
    # Software CID 7 has direct parent PC1 (CID 6);
    # PC1's parent is Device.
    query_cursor = FakeCursor(
        one_rows=[
            (7, "Software"),
            (True,),
            (1,),
        ],
        rows=[
            [(6, 20)],
            [
                (
                    7,
                    "Software",
                    20,
                    "Discord",
                    "software",
                    {
                        "publisher": "Discord Inc.",
                        "version": "1.0.9268",
                    },
                )
            ],
        ],
    )
    monkeypatch.setattr(
        auth,
        "connect_db",
        lambda: FakeConnection(auth_cursor),
    )
    monkeypatch.setattr(
        co,
        "connect_db",
        lambda: FakeConnection(query_cursor),
    )
    app = FastAPI()
    app.include_router(co.router)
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


def test_member_can_query_software_for_owned_device(api):
    app, _, query_cursor = api

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == [
        {
            "cid": 7,
            "class_name": "Software",
            "oid": 20,
            "name": "Discord",
            "object_type": "software",
            "entity_data": {
                "publisher": "Discord Inc.",
                "version": "1.0.9268",
            },
        }
    ]
    assert query_cursor.queries[0][1] == (7,)
    assert query_cursor.queries[1][1] == ("Member", 42, 7)
    assert query_cursor.queries[2][1] == (7,)
    assert query_cursor.queries[3][1] == (42, 20)
    assert query_cursor.queries[4][1] == (7, 20)
    device_query = " ".join(query_cursor.queries[2][0].split())
    assert "AND device_object.object_type = 'device'" in device_query
    assert "lower(btrim(parent.name))" not in device_query
    assert "JOIN public.vd_device_software" in query_cursor.queries[4][0]
    co_query = " ".join(query_cursor.queries[4][0].split())
    assert (
        "ORDER BY co.oid, co.entity_data ->> 'cve_id', "
        "co.entity_data ->> 'vulnerability_oid'"
    ) in co_query


def test_empty_device_software_returns_empty_array(api):
    app, _, query_cursor = api
    query_cursor.rows[-1] = []

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == []


def test_member_can_query_result_for_owned_device(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [
        (7, "rEsUlT"),
        (True,),
        (1,),
    ]
    query_cursor.rows = [
        [(6, 20)],
        [
            (
                7,
                "Result",
                20,
                "Discord",
                "software",
                {
                    "publisher": "Discord Inc.",
                    "version": "1.0.9268",
                    "vulnerability_oid": 101,
                    "cve_id": "CVE-2025-0001",
                    "status": "affected",
                    "since_at": "2025-01-01T00:00:00Z",
                    "last_checked_at": "2025-01-02T00:00:00Z",
                },
            ),
            (
                7,
                "Result",
                20,
                "Discord",
                "software",
                {
                    "publisher": "Discord Inc.",
                    "version": "1.0.9268",
                    "vulnerability_oid": 102,
                    "cve_id": "CVE-2025-0002",
                    "status": "unaffected",
                    "since_at": "2025-01-03T00:00:00Z",
                    "last_checked_at": "2025-01-04T00:00:00Z",
                },
            ),
            (
                7,
                "Result",
                20,
                "Discord",
                "software",
                {
                    "publisher": "Discord Inc.",
                    "version": "1.0.9268",
                    "vulnerability_oid": 103,
                    "cve_id": "CVE-2025-0003",
                    "status": "unknown",
                    "since_at": "2025-01-05T00:00:00Z",
                    "last_checked_at": "2025-01-06T00:00:00Z",
                },
            ),
            (
                7,
                "Result",
                20,
                "Discord",
                "software",
                {
                    "publisher": "Discord Inc.",
                    "version": "1.0.9268",
                    "vulnerability_oid": 104,
                    "cve_id": "CVE-2025-0004",
                    "status": "conflict",
                    "since_at": "2025-01-07T00:00:00Z",
                    "last_checked_at": "2025-01-08T00:00:00Z",
                },
            ),
        ],
    ]

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 200
    result_rows = response.json()
    assert len(result_rows) == 4
    assert [row["oid"] for row in result_rows] == [20, 20, 20, 20]
    assert [row["entity_data"]["cve_id"] for row in result_rows] == [
        "CVE-2025-0001",
        "CVE-2025-0002",
        "CVE-2025-0003",
        "CVE-2025-0004",
    ]
    assert [row["entity_data"]["status"] for row in result_rows] == [
        "affected",
        "unaffected",
        "unknown",
        "conflict",
    ]
    assert result_rows[0]["entity_data"] == {
        "publisher": "Discord Inc.",
        "version": "1.0.9268",
        "vulnerability_oid": 101,
        "cve_id": "CVE-2025-0001",
        "status": "affected",
        "since_at": "2025-01-01T00:00:00Z",
        "last_checked_at": "2025-01-02T00:00:00Z",
    }
    assert query_cursor.queries[4][1] == (7, 20)


def test_empty_result_returns_empty_array(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [
        (7, "Result"),
        (True,),
        (1,),
    ]
    query_cursor.rows = [
        [(6, 20)],
        [],
    ]

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.parametrize("token_kind", ["missing", "invalid", "expired"])
def test_co_requires_valid_jwt(api, token_kind):
    token = None
    if token_kind == "invalid":
        token = "not-a-jwt"
    elif token_kind == "expired":
        token = jwt.encode(
            {"sub": "42", "iss": "vscan", "iat": 1, "exp": 2},
            auth.get_jwt_secret(),
            algorithm="HS256",
        )

    response = request(api[0], "/api/co/7", token)

    assert response.status_code == 401


def test_member_cannot_query_other_member_software_class(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [
        (7, "Software"),
        (False,),
    ]

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 403
    assert len(query_cursor.queries) == 2


def test_unsupported_class_returns_bad_request(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [(7, "Unsupported")]

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 400
    assert len(query_cursor.queries) == 1


def test_missing_class_returns_not_found(api):
    app, _, query_cursor = api
    query_cursor.one_rows = [None]

    response = request(app, "/api/co/7", auth.create_app_token(42))

    assert response.status_code == 404
    assert len(query_cursor.queries) == 1

import asyncio

import httpx
import jwt
import pytest
from fastapi import FastAPI

from backend.app import auth
from backend.app.routers import line_auth, subclass


class FakeCursor:
    def __init__(self, rows=(), one_row=None):
        self.rows = rows
        self.one_row = one_row
        self.query = None
        self.params = None
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.query = query
        self.params = params
        self.queries.append((query, params))

    def fetchone(self):
        return self.one_row

    def fetchall(self):
        return self.rows


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def cursor(self):
        return self._cursor


@pytest.fixture
def api(monkeypatch):
    secret = "test-secret-with-more-than-32-bytes-long"
    monkeypatch.setenv("VSCAN_JWT_SECRET", secret)
    auth_cursor = FakeCursor(one_row=(42, "Test Member", None, [99]))
    query_cursor = FakeCursor(
        rows=[
            (0, "Hardware", 1, "Computer"),
            (0, "Hardware", 2, "Network"),
        ]
    )
    monkeypatch.setattr(
        auth,
        "connect_db",
        lambda: FakeConnection(auth_cursor),
    )
    monkeypatch.setattr(
        subclass,
        "connect_db",
        lambda: FakeConnection(query_cursor),
    )
    app = FastAPI()
    app.include_router(line_auth.router)
    app.include_router(subclass.router)
    return app, auth_cursor, query_cursor


def request(app, path, token=None, method="GET", json_body=None):
    async def send():
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.request(method, path, headers=headers, json=json_body)

    return asyncio.run(send())


def test_authenticated_member_can_query_root_subclasses(api):
    app, auth_cursor, query_cursor = api
    token = auth.create_app_token(42)

    response = request(app, "/api/subclass/pcid/0", token)

    assert response.status_code == 200
    assert response.json() == [
        {
            "pcid": 0,
            "parent_name": "Hardware",
            "cid": 1,
            "child_name": "Computer",
        },
        {
            "pcid": 0,
            "parent_name": "Hardware",
            "cid": 2,
            "child_name": "Network",
        },
    ]
    assert auth_cursor.params == ("Member", 42)
    assert " ".join(query_cursor.query.split()) == (
        "SELECT pcid, parent_name, cid, child_name "
        "FROM public.vd_subclass WHERE pcid = %s ORDER BY cid;"
    )
    assert query_cursor.params == (0,)
    assert len(query_cursor.queries) == 1


@pytest.mark.parametrize("cid", [99, 100, 101])
def test_member_can_query_personal_class_and_descendants(api, cid):
    app, auth_cursor, query_cursor = api
    query_cursor.one_row = (True,)
    query_cursor.rows = [(cid, "Member Class", cid + 1, "Child")]

    response = request(app, f"/api/subclass/pcid/{cid}", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == [
        {
            "pcid": cid,
            "parent_name": "Member Class",
            "cid": cid + 1,
            "child_name": "Child",
        }
    ]
    access_query, access_params = query_cursor.queries[0]
    normalized_query = " ".join(access_query.split())
    assert "WITH RECURSIVE member_root" in normalized_query
    assert "ANY(member_tree.visited)" in normalized_query
    assert "public.co AS ownership" in normalized_query
    assert access_params == ("Member", 42, cid)
    assert "Test Member" not in access_query
    assert query_cursor.params == (cid,)


@pytest.mark.parametrize("cid", [1, 202, 302])
def test_member_cannot_query_member_root_or_other_member_tree(api, cid):
    app, _, query_cursor = api
    query_cursor.one_row = (False,)

    response = request(app, f"/api/subclass/pcid/{cid}", auth.create_app_token(42))

    assert response.status_code == 403
    assert len(query_cursor.queries) == 1
    assert query_cursor.params == ("Member", 42, cid)


@pytest.mark.parametrize("token_kind", ["missing", "invalid", "expired"])
def test_subclass_requires_valid_jwt(api, token_kind):
    token = None
    if token_kind == "invalid":
        token = "not-a-jwt"
    elif token_kind == "expired":
        token = jwt.encode(
            {"sub": "42", "iss": "vscan", "iat": 1, "exp": 2},
            auth.get_jwt_secret(),
            algorithm="HS256",
        )

    response = request(api[0], "/api/subclass/pcid/0", token)
    assert response.status_code == 401


def test_other_class_is_forbidden(api):
    response = request(api[0], "/api/subclass/pcid/5", auth.create_app_token(42))
    assert response.status_code == 403
    assert len(api[2].queries) == 1
    assert "WITH RECURSIVE" in api[2].query


def test_empty_subclass_result_returns_empty_array(api, monkeypatch):
    query_cursor = FakeCursor(rows=[])
    query_cursor.one_row = (True,)
    monkeypatch.setattr(
        subclass,
        "connect_db",
        lambda: FakeConnection(query_cursor),
    )

    response = request(api[0], "/api/subclass/pcid/0", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == []


def test_line_login_and_current_user_routes_remain_available(api, monkeypatch):
    async def verify_line_id_token(id_token):
        assert id_token == "test-line-token"
        return {"sub": "line-user"}

    monkeypatch.setattr(line_auth, "verify_line_id_token", verify_line_id_token)
    monkeypatch.setattr(
        line_auth,
        "upsert_line_member",
        lambda claims: {
            "id": 42,
            "display_name": "Test Member",
            "picture_url": None,
            "personal_cid": 99,
        },
    )

    login_response = request(
        api[0],
        "/api/auth/line",
        method="POST",
        json_body={"id_token": "test-line-token"},
    )

    assert login_response.status_code == 200
    assert login_response.json()["user"]["personal_cid"] == 99
    token = login_response.json()["access_token"]
    me_response = request(api[0], "/api/auth/me", token)
    assert me_response.status_code == 200
    assert me_response.json() == {
        "id": 42,
        "display_name": "Test Member",
        "picture_url": None,
        "personal_cid": 99,
    }


def test_current_user_reports_missing_personal_class(api):
    app, auth_cursor, _ = api
    auth_cursor.one_row = (42, "Test Member", None, [])

    response = request(app, "/api/auth/me", auth.create_app_token(42))

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Member personal class is missing or ambiguous"
    }

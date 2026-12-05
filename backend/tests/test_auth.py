import asyncio
import os
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import jwt
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql

from backend.app import auth
from backend.app.routers import auth as auth_router


@pytest.fixture
def test_app():
    app = FastAPI()
    app.include_router(auth_router.router)
    return app


@pytest.fixture
def test_database(monkeypatch):
    database_url = os.getenv("VSCAN_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("Set VSCAN_TEST_DATABASE_URL to an isolated PostgreSQL test database")

    schema = f"vscan_auth_test_{uuid4().hex}"
    with psycopg.connect(database_url, autocommit=True) as connection:
        if "test" not in connection.info.dbname.lower():
            pytest.fail("VSCAN_TEST_DATABASE_URL must point to a database with 'test' in its name")
        connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        connection.execute(
            sql.SQL(
                """
                CREATE TABLE {}.member (
                    mid SERIAL PRIMARY KEY,
                    line_user_id VARCHAR NOT NULL UNIQUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    display_name TEXT,
                    picture_url TEXT,
                    updated_at TIMESTAMP,
                    last_login_at TIMESTAMP
                )
                """
            ).format(sql.Identifier(schema))
        )

    test_connection_string = psycopg.conninfo.make_conninfo(
        database_url,
        options=f"-c search_path={schema}",
    )

    def connect_test_database():
        return psycopg.connect(test_connection_string)

    monkeypatch.setattr(auth, "connect_db", connect_test_database)
    try:
        yield connect_test_database
    finally:
        with psycopg.connect(database_url, autocommit=True) as connection:
            connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def mock_line_verification(monkeypatch, responses):
    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode())
        assert form["client_id"] == ["test-line-channel"]
        token = form["id_token"][0]
        status, payload = responses[token]
        return httpx.Response(status, json=payload)

    monkeypatch.setattr(
        auth_router,
        "_line_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


def request(app, method, path, **kwargs):
    async def send():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(send())


def test_line_login_upserts_existing_user_and_issues_app_jwt(
    monkeypatch, test_app, test_database
):
    monkeypatch.setenv("VSCAN_JWT_SECRET", "test-secret-with-more-than-32-bytes-long")
    monkeypatch.setenv("LINE_LOGIN_CHANNEL_ID", "test-line-channel")
    connect = test_database

    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO member (line_user_id, display_name)
                VALUES (%s, %s)
                RETURNING mid
                """,
                ("U-existing", "Old Name"),
            )
            existing_id = cursor.fetchone()[0]

    mock_line_verification(
        monkeypatch,
        {
            "existing-token": (200, {
                "sub": "U-existing",
                "name": "Updated Name",
                "picture": "https://example.test/avatar.png",
            }),
            "new-token": (200, {"sub": "U-new", "name": "New User"}),
        },
    )

    existing_response = request(
        test_app,
        "POST",
        "/api/auth/line",
        json={"id_token": "existing-token"},
    )
    assert existing_response.status_code == 200
    existing_login = existing_response.json()
    assert existing_login["user"]["id"] == existing_id
    assert existing_login["user"]["display_name"] == "Updated Name"

    new_response = request(
        test_app,
        "POST",
        "/api/auth/line",
        json={"id_token": "new-token"},
    )
    assert new_response.status_code == 200
    new_login = new_response.json()
    assert new_login["user"]["id"] != existing_id

    claims = jwt.decode(
        existing_login["access_token"],
        "test-secret-with-more-than-32-bytes-long",
        algorithms=["HS256"],
        issuer="vscan",
    )
    assert claims["sub"] == str(existing_id)

    me_response = request(
        test_app,
        "GET",
        "/api/auth/me",
        headers={"Authorization": f"Bearer {existing_login['access_token']}"},
    )
    assert me_response.status_code == 200
    assert me_response.json() == {
        "id": existing_id,
        "display_name": "Updated Name",
        "picture_url": "https://example.test/avatar.png",
    }

    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM member WHERE line_user_id = %s", ("U-existing",))
            assert cursor.fetchone()[0] == 1
            cursor.execute("SELECT count(*) FROM member WHERE line_user_id = %s", ("U-new",))
            assert cursor.fetchone()[0] == 1


def test_invalid_line_id_token_returns_401(monkeypatch, test_app):
    monkeypatch.setenv("VSCAN_JWT_SECRET", "test-secret-with-more-than-32-bytes-long")
    monkeypatch.setenv("LINE_LOGIN_CHANNEL_ID", "test-line-channel")
    mock_line_verification(monkeypatch, {"expired-token": (400, {"error": "invalid_request"})})

    response = request(
        test_app,
        "POST",
        "/api/auth/line",
        json={"id_token": "expired-token"},
    )
    assert response.status_code == 401


def test_line_verification_connection_failure_returns_502(monkeypatch, test_app):
    monkeypatch.setenv("VSCAN_JWT_SECRET", "test-secret-with-more-than-32-bytes-long")
    monkeypatch.setenv("LINE_LOGIN_CHANNEL_ID", "test-line-channel")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("LINE is unavailable", request=request)

    monkeypatch.setattr(
        auth_router,
        "_line_http_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    response = request(
        test_app,
        "POST",
        "/api/auth/line",
        json={"id_token": "opaque-token"},
    )
    assert response.status_code == 502


@pytest.mark.parametrize("token", [None, "not-a-jwt", "expired"])
def test_me_rejects_missing_invalid_and_expired_app_tokens(
    monkeypatch, test_app, token
):
    secret = "test-secret-with-more-than-32-bytes-long"
    monkeypatch.setenv("VSCAN_JWT_SECRET", secret)
    headers = {}
    if token == "expired":
        expired_token = jwt.encode(
            {"sub": "1", "iss": "vscan", "iat": 1, "exp": 2},
            secret,
            algorithm="HS256",
        )
        headers["Authorization"] = f"Bearer {expired_token}"
    elif token is not None:
        headers["Authorization"] = f"Bearer {token}"

    response = request(test_app, "GET", "/api/auth/me", headers=headers)
    assert response.status_code == 401
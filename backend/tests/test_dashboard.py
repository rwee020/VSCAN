import asyncio
from datetime import datetime, timezone

import httpx
import jwt
import psycopg
import pytest
from fastapi import FastAPI

from backend.app import auth
from backend.app.routers import dashboard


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
        rows=[
            [
                (20, "PC1", 14, 3),
                (21, "PC2", 7, 1),
            ],
            [
                (
                    20,
                    "PC1",
                    100,
                    "Discord",
                    "1.0.9268",
                    501,
                    "CVE-2025-0001",
                    "affected",
                    datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
                ),
                (
                    20,
                    "PC1",
                    100,
                    "Discord",
                    "1.0.9268",
                    502,
                    "CVE-2025-0002",
                    "affected",
                    datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc),
                ),
                (
                    21,
                    "PC2",
                    100,
                    "Discord",
                    "1.0.9268",
                    501,
                    "CVE-2025-0001",
                    "affected",
                    datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc),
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
        dashboard,
        "connect_db",
        lambda: FakeConnection(query_cursor),
    )
    app = FastAPI()
    app.include_router(dashboard.router)
    return app, query_cursor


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


def test_dashboard_requires_valid_jwt(api):
    response = request(api[0], "/api/dashboard")

    assert response.status_code == 401


def test_dashboard_returns_summary_devices_and_affected_results(api):
    app, query_cursor = api

    response = request(app, "/api/dashboard", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == {
        "summary": {
            "device_count": 2,
            "software_count": 21,
            "affected_count": 4,
            "affected_device_count": 2,
        },
        "affected_results": [
            {
                "device_oid": 20,
                "device_name": "PC1",
                "software_oid": 100,
                "software_name": "Discord",
                "version": "1.0.9268",
                "vulnerability_oid": 501,
                "cve_id": "CVE-2025-0001",
                "status": "affected",
                "last_checked_at": "2026-12-20T10:00:00Z",
            },
            {
                "device_oid": 20,
                "device_name": "PC1",
                "software_oid": 100,
                "software_name": "Discord",
                "version": "1.0.9268",
                "vulnerability_oid": 502,
                "cve_id": "CVE-2025-0002",
                "status": "affected",
                "last_checked_at": "2026-12-19T10:00:00Z",
            },
            {
                "device_oid": 21,
                "device_name": "PC2",
                "software_oid": 100,
                "software_name": "Discord",
                "version": "1.0.9268",
                "vulnerability_oid": 501,
                "cve_id": "CVE-2025-0001",
                "status": "affected",
                "last_checked_at": "2026-12-18T10:00:00Z",
            },
        ],
        "devices": [
            {
                "device_oid": 20,
                "device_name": "PC1",
                "software_count": 14,
                "affected_count": 3,
            },
            {
                "device_oid": 21,
                "device_name": "PC2",
                "software_count": 7,
                "affected_count": 1,
            },
        ],
    }


def test_dashboard_without_devices_returns_zero_summary(api):
    app, query_cursor = api
    query_cursor.rows = [[], []]

    response = request(app, "/api/dashboard", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json() == {
        "summary": {
            "device_count": 0,
            "software_count": 0,
            "affected_count": 0,
            "affected_device_count": 0,
        },
        "affected_results": [],
        "devices": [],
    }


@pytest.mark.parametrize(
    "device_row",
    [
        (20, "PC1", 0, 0),
        (20, "PC1", 14, 0),
    ],
)
def test_dashboard_with_no_software_or_no_affected_returns_devices(
    api,
    device_row,
):
    app, query_cursor = api
    query_cursor.rows = [[device_row], []]

    response = request(app, "/api/dashboard", auth.create_app_token(42))

    assert response.status_code == 200
    assert response.json()["summary"] == {
        "device_count": 1,
        "software_count": device_row[2],
        "affected_count": 0,
        "affected_device_count": 0,
    }
    assert response.json()["affected_results"] == []
    assert response.json()["devices"] == [
        {
            "device_oid": 20,
            "device_name": "PC1",
            "software_count": device_row[2],
            "affected_count": 0,
        }
    ]


def test_dashboard_uses_logged_in_member_oid_and_only_read_queries(api):
    app, query_cursor = api

    response = request(app, "/api/dashboard", auth.create_app_token(42))

    assert response.status_code == 200
    assert len(query_cursor.queries) == 2
    assert query_cursor.queries[0][1] == (42,)
    assert query_cursor.queries[1][1] == (42,)
    for query, _ in query_cursor.queries:
        normalized = " ".join(query.split())
        assert "INSERT" not in normalized
        assert "UPDATE" not in normalized
        assert "DELETE" not in normalized
    first_query = " ".join(query_cursor.queries[0][0].split())
    second_query = " ".join(query_cursor.queries[1][0].split())
    assert "FROM public.vd_dashboard" in first_query
    assert "WHERE member_oid = %s" in first_query
    assert "SELECT DISTINCT" in second_query
    assert "WHERE d.member_oid = %s" in second_query
    assert "AND r.status = 'affected'" in second_query


def test_dashboard_database_failure_is_unavailable(api):
    app, query_cursor = api
    query_cursor.execute_error_at = 1

    response = request(app, "/api/dashboard", auth.create_app_token(42))

    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}

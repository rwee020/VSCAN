import asyncio
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Lock

import httpx
import psycopg
import pytest
from fastapi import FastAPI

from backend.app import auth
from backend.app.routers import devices
from backend.app.services import device_service


class FakeDatabase:
    def __init__(self):
        self.members = {41: (141, 241), 42: (142, 242)}
        self.objects = {}
        self.device_rows = {}
        self.class_names = {}
        self.inheritance = set()
        self.co = set()
        self.orel = set()
        self.next_oid = 501
        self.next_cid = 601
        self.advisory_locks = {}
        self.meta_lock = Lock()
        self.fail_on = None
        self.insert_class_return_cid = None

    def connect(self):
        return FakeConnection(self)

    def lock_for(self, key):
        with self.meta_lock:
            return self.advisory_locks.setdefault(key, Lock())

    def snapshot(self):
        return {
            "objects": deepcopy(self.objects),
            "device_rows": deepcopy(self.device_rows),
            "class_names": deepcopy(self.class_names),
            "inheritance": deepcopy(self.inheritance),
            "co": deepcopy(self.co),
            "orel": deepcopy(self.orel),
            "next_oid": self.next_oid,
            "next_cid": self.next_cid,
        }

    def restore(self, snapshot):
        for key, value in snapshot.items():
            setattr(self, key, value)


class FakeConnection:
    def __init__(self, database):
        self.database = database
        self.snapshot = None
        self.held_locks = []
        self.mutated = False

    def __enter__(self):
        self.snapshot = self.database.snapshot()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is not None and self.mutated:
                self.database.restore(self.snapshot)
        finally:
            for lock in reversed(self.held_locks):
                lock.release()
        return False

    def cursor(self):
        return FakeCursor(self)


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.database = connection.database
        self.result = None
        self.results = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params=()):
        normalized = " ".join(query.split())
        self.result = None
        self.results = []

        failure = self.database.fail_on
        if failure:
            if isinstance(failure, tuple):
                matches_failure = (
                    failure[0] in normalized
                    and len(params) > 2
                    and params[2] == failure[1]
                )
            else:
                matches_failure = failure in normalized
            if matches_failure:
                raise psycopg.OperationalError("simulated database failure")

        if "SELECT child.cid" in normalized:
            member_oid, personal_cid = params
            member = self.database.members.get(member_oid)
            if member is not None and member[0] == personal_cid:
                self.results = [(member[1],)]
            return

        if normalized == "SELECT 1 FROM public.member WHERE oid = %s":
            (member_oid,) = params
            self.result = (1,) if member_oid in self.database.members else None
            return

        if "pg_advisory_xact_lock" in normalized:
            lock = self.database.lock_for(params[0])
            lock.acquire()
            self.connection.held_locks.append(lock)
            return

        if "FROM public.class AS device_class" in normalized:
            parent_cid, name = params
            key = (parent_cid, name.strip().casefold())
            cid = self.database.class_names.get(key)
            self.result = None if cid is None else (cid,)
            return

        if normalized.startswith("SELECT 1 FROM public.co"):
            (cid,) = params
            self.result = (1,) if any(existing_cid == cid for existing_cid, _ in self.database.co) else None
            return

        if normalized.startswith("INSERT INTO public.object"):
            name = params[0]
            oid = self.database.next_oid
            self.database.next_oid += 1
            self.database.objects[oid] = {"name": name, "object_type": "device"}
            self.connection.mutated = True
            self.result = (oid,)
            return

        if normalized.startswith("INSERT INTO public.device"):
            oid = params[0]
            self.database.device_rows[oid] = None
            self.connection.mutated = True
            return

        if "FROM public.device AS d" in normalized:
            (oid,) = params
            device = self.database.device_rows.get(oid, ...)
            object_row = self.database.objects.get(oid)
            if (
                device is not ...
                and object_row is not None
                and object_row["object_type"] == "device"
            ):
                self.result = (1,)
            return

        if normalized.startswith("SELECT public.insertClass"):
            parent_cid, parent_name, name = params
            if (
                parent_name == "Device"
                and self.database.insert_class_return_cid is not None
            ):
                self.result = (self.database.insert_class_return_cid,)
                return
            key = (parent_cid, name.strip().casefold())
            cid = self.database.class_names.get(key)
            if cid is None:
                cid = self.database.next_cid
                self.database.next_cid += 1
                self.database.class_names[key] = cid
                self.database.inheritance.add((parent_cid, cid))
                self.connection.mutated = True
            self.result = (cid,)
            return

        if normalized.startswith("INSERT INTO public.co"):
            cid, oid = params
            self.database.co.add((cid, oid))
            self.connection.mutated = True
            return

        if normalized.startswith("INSERT INTO public.orel"):
            source_oid, target_oid = params
            self.database.orel.add((source_oid, target_oid))
            self.connection.mutated = True
            return

        if "FROM public.vd_member_device" in normalized:
            member_oid = params[0]
            device_oid = params[1] if len(params) == 2 else None
            rows = []
            for source_oid, target_oid in self.database.orel:
                if source_oid != member_oid or (
                    device_oid is not None and target_oid != device_oid
                ):
                    continue
                object_row = self.database.objects.get(target_oid)
                device_row = self.database.device_rows.get(target_oid, ...)
                if (
                    source_oid in self.database.members
                    and object_row is not None
                    and object_row["object_type"] == "device"
                    and device_row is not ...
                ):
                    rows.append((target_oid, object_row["name"], device_row))
            if "ORDER BY device_oid" in normalized:
                rows.sort(key=lambda row: row[0])
            self.results = rows
            return

        raise AssertionError(f"Unexpected SQL: {normalized}")

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.results


class FakeAuthCursor:
    def __init__(self, database):
        self.database = database
        self.member = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        _, member_oid = params
        personal_cid, _ = self.database.members[member_oid]
        self.member = (member_oid, "Test Member", None, [personal_cid])

    def fetchone(self):
        return self.member


class FakeAuthConnection:
    def __init__(self, database):
        self.database = database

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def cursor(self):
        return FakeAuthCursor(self.database)


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("VSCAN_JWT_SECRET", "test-secret-with-more-than-32-bytes-long")
    database = FakeDatabase()
    app = FastAPI()
    app.include_router(devices.router)
    monkeypatch.setattr(device_service, "connect_db", database.connect)
    monkeypatch.setattr(auth, "connect_db", lambda: FakeAuthConnection(database))
    return app, database


def request(app, member_oid=41, token=True, json_body=None):
    async def send():
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {auth.create_app_token(member_oid)}"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            return await client.post("/api/devices", headers=headers, json=json_body)

    return asyncio.run(send())


def test_valid_jwt_creates_device_and_all_required_classes(api):
    app, database = api

    response = request(app, json_body={"name": "PC1"})

    assert response.status_code == 201
    body = response.json()
    assert body == {"oid": 501, "cid": 601, "name": "PC1"}
    assert database.objects[501] == {"name": "PC1", "object_type": "device"}
    assert database.device_rows[501] is None
    assert database.co == {(601, 501)}
    assert database.orel == {(41, 501)}
    assert database.inheritance == {(241, 601), (601, 602), (601, 603), (601, 604)}
    assert {
        name for (parent_cid, name) in database.class_names if parent_cid == 601
    } == {"upload", "software", "result"}


def test_associated_device_class_returns_conflict_and_rolls_back(api):
    app, database = api
    database.insert_class_return_cid = 701
    database.co.add((701, 999))

    response = request(app, json_body={"name": "PC1"})

    assert response.status_code == 409
    assert response.json() == {
        "detail": "Device class is already associated with an object",
    }
    assert database.objects == {}
    assert database.device_rows == {}
    assert database.co == {(701, 999)}
    assert database.class_names == {}
    assert database.inheritance == set()
    assert database.orel == set()


def test_device_creation_requires_jwt(api):
    response = request(api[0], token=False, json_body={"name": "PC1"})

    assert response.status_code == 401
    assert api[1].objects == {}


def test_same_member_cannot_create_case_or_whitespace_variant(api):
    app, database = api
    assert request(app, json_body={"name": "PC1"}).status_code == 201

    response = request(app, json_body={"name": " pc1 "})

    assert response.status_code == 409
    assert database.objects == {
        501: {"name": "PC1", "object_type": "device"},
    }
    assert database.orel == {(41, 501)}


def test_different_members_can_create_same_device_name(api):
    app, database = api

    first = request(app, member_oid=41, json_body={"name": "PC1"})
    second = request(app, member_oid=42, json_body={"name": "PC1"})

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["oid"] != second.json()["oid"]
    assert first.json()["cid"] != second.json()["cid"]
    assert len(database.objects) == 2


def test_request_cannot_select_another_members_directory(api):
    response = request(
        api[0],
        member_oid=41,
        json_body={"name": "PC1", "cid": 242, "oid": 42},
    )

    assert response.status_code == 422
    assert api[1].objects == {}


@pytest.mark.parametrize("name", ["", "   ", "x" * 101])
def test_invalid_device_name_is_rejected(api, name):
    response = request(api[0], json_body={"name": name})

    assert response.status_code == 422
    assert api[1].objects == {}


def test_database_failure_rolls_back_all_device_writes(api):
    app, database = api
    database.fail_on = ("SELECT public.insertClass", "Software")

    response = request(app, json_body={"name": "PC1"})

    assert response.status_code == 503
    assert database.objects == {}
    assert database.device_rows == {}
    assert database.class_names == {}
    assert database.inheritance == set()
    assert database.co == set()
    assert database.orel == set()


@pytest.mark.parametrize("name", ["", "   ", "x" * 101, None])
def test_device_service_rejects_invalid_name_before_database_access(api, name):
    with pytest.raises(device_service.DeviceNameValidationError):
        device_service.create_device(member_oid=41, personal_cid=141, name=name)

    assert api[1].objects == {}


def test_parallel_same_name_requests_create_only_one_device(api):
    app, database = api

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(
            executor.map(
                lambda _: request(app, json_body={"name": "PC1"}),
                range(2),
            )
        )

    assert sorted(response.status_code for response in responses) == [201, 409]
    assert len(database.objects) == 1
    assert len(database.device_rows) == 1
    assert len(database.co) == 1
    assert len(database.orel) == 1
    assert len(database.class_names) == 4


def test_orel_failure_rolls_back_all_device_writes(api):
    app, database = api
    database.fail_on = "INSERT INTO public.orel"

    response = request(app, json_body={"name": "PC1"})

    assert response.status_code == 503
    assert database.objects == {}
    assert database.device_rows == {}
    assert database.class_names == {}
    assert database.inheritance == set()
    assert database.co == set()
    assert database.orel == set()


def test_get_devices_returns_all_member_devices_in_oid_order(api):
    app, database = api
    assert request(app, json_body={"name": "PC2"}).status_code == 201
    assert request(app, json_body={"name": "PC1"}).status_code == 201

    assert device_service.get_devices(41) == [
        {"oid": 501, "name": "PC2", "os_name": None},
        {"oid": 502, "name": "PC1", "os_name": None},
    ]


def test_get_devices_returns_empty_list_for_member_without_devices(api):
    assert device_service.get_devices(41) == []


def test_get_devices_rejects_nonexistent_member(api):
    with pytest.raises(device_service.DeviceMemberNotFoundError):
        device_service.get_devices(999)


def test_verify_device_access_rejects_other_members_device(api):
    app, database = api
    assert request(app, member_oid=41, json_body={"name": "PC1"}).status_code == 201

    with pytest.raises(device_service.DeviceAccessDeniedError):
        device_service.verify_device_access(42, 501)


def test_verify_device_access_rejects_nonexistent_device(api):
    with pytest.raises(device_service.DeviceAccessDeniedError):
        device_service.verify_device_access(41, 999)


def test_device_can_be_managed_by_multiple_members(api):
    app, database = api
    assert request(app, member_oid=41, json_body={"name": "PC1"}).status_code == 201
    database.orel.add((42, 501))

    assert device_service.verify_device_access(41, 501) == {
        "oid": 501,
        "name": "PC1",
        "os_name": None,
    }
    assert device_service.verify_device_access(42, 501) == {
        "oid": 501,
        "name": "PC1",
        "os_name": None,
    }


def test_non_member_orel_source_does_not_grant_device_access(api):
    app, database = api
    assert request(app, json_body={"name": "PC1"}).status_code == 201
    database.orel.remove((41, 501))
    database.orel.add((777, 501))

    with pytest.raises(device_service.DeviceAccessDeniedError):
        device_service.verify_device_access(41, 501)


def test_device_queries_report_database_failures(api):
    _, database = api
    database.fail_on = "FROM public.vd_member_device"

    with pytest.raises(device_service.DeviceDatabaseError):
        device_service.get_devices(41)
    with pytest.raises(device_service.DeviceDatabaseError):
        device_service.verify_device_access(41, 501)


def test_create_device_rejects_nonexistent_member(api):
    with pytest.raises(device_service.DeviceMemberNotFoundError):
        device_service.create_device(member_oid=999, personal_cid=141, name="PC1")

    assert api[1].objects == {}
    assert api[1].orel == set()

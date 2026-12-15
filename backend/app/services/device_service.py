from typing import Any

import psycopg

from ..database import connect_db


class DeviceNameValidationError(Exception):
    pass


class DeviceParentClassError(Exception):
    pass


class DeviceClassCreationError(Exception):
    pass


class DeviceCreationError(Exception):
    pass


class DeviceAlreadyExistsError(Exception):
    pass


class DeviceClassAlreadyAssociatedError(Exception):
    pass


class DeviceDatabaseError(Exception):
    pass


class DeviceMemberNotFoundError(Exception):
    pass


class DeviceAccessDeniedError(Exception):
    pass


def _insert_class(cursor: Any, parent_cid: int, parent_name: str, name: str) -> int:
    cursor.execute(
        "SELECT public.insertClass(%s, %s, %s);",
        (parent_cid, parent_name, name),
    )
    row = cursor.fetchone()
    if row is None or type(row[0]) is not int or row[0] <= 0:
        raise DeviceClassCreationError
    return row[0]


def create_device(member_oid: int, personal_cid: int, name: str) -> dict[str, Any]:
    if not isinstance(name, str):
        raise DeviceNameValidationError
    name = name.strip()
    if not 1 <= len(name) <= 100:
        raise DeviceNameValidationError

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT 1 FROM public.member WHERE oid = %s",
                    (member_oid,),
                )
                if cursor.fetchone() is None:
                    raise DeviceMemberNotFoundError

                cursor.execute(
                    """
                    SELECT child.cid
                    FROM public.co AS co
                    JOIN public.inheritance AS i
                        ON i.pcid = co.cid
                    JOIN public.class AS child
                        ON child.cid = i.ccid
                    WHERE co.oid = %s
                        AND co.cid = %s
                        AND lower(btrim(child.name)) = 'device'
                    """,
                    (member_oid, personal_cid),
                )
                device_parents = cursor.fetchall()
                if (
                    len(device_parents) != 1
                    or type(device_parents[0][0]) is not int
                    or device_parents[0][0] <= 0
                ):
                    raise DeviceParentClassError

                device_parent_cid = device_parents[0][0]
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s)::bigint);",
                    (f"vscan:device-parent:{device_parent_cid}",),
                )

                cursor.execute(
                    """
                    SELECT device_class.cid
                    FROM public.class AS device_class
                    JOIN public.inheritance AS device_edge
                        ON device_edge.ccid = device_class.cid
                    WHERE device_edge.pcid = %s
                        AND lower(btrim(device_class.name)) = lower(%s)
                    LIMIT 1
                    """,
                    (device_parent_cid, name),
                )
                if cursor.fetchone() is not None:
                    raise DeviceAlreadyExistsError

                cursor.execute(
                    """
                    INSERT INTO public.object (name, object_type)
                    VALUES (%s, 'device')
                    RETURNING oid
                    """,
                    (name,),
                )
                object_row = cursor.fetchone()
                if object_row is None or type(object_row[0]) is not int or object_row[0] <= 0:
                    raise DeviceCreationError
                device_oid = object_row[0]

                cursor.execute(
                    """
                    INSERT INTO public.device (oid, os_name)
                    VALUES (%s, NULL)
                    """,
                    (device_oid,),
                )
                cursor.execute(
                    """
                    SELECT 1
                    FROM public.device AS d
                    JOIN public.object AS o ON o.oid = d.oid
                    WHERE d.oid = %s AND o.object_type = 'device'
                    """,
                    (device_oid,),
                )
                if cursor.fetchone() is None:
                    raise DeviceCreationError

                device_cid = _insert_class(
                    cursor,
                    device_parent_cid,
                    "Device",
                    name,
                )

                cursor.execute(
                    """
                    SELECT 1
                    FROM public.co
                    WHERE cid = %s
                    LIMIT 1
                    """,
                    (device_cid,),
                )
                if cursor.fetchone() is not None:
                    raise DeviceClassAlreadyAssociatedError

                cursor.execute(
                    "INSERT INTO public.co (cid, oid) VALUES (%s, %s)",
                    (device_cid, device_oid),
                )

                for child_name in ("Upload", "Software", "Result"):
                    _insert_class(cursor, device_cid, name, child_name)

                cursor.execute(
                    """
                    INSERT INTO public.orel (source_oid, target_oid)
                    VALUES (%s, %s)
                    """,
                    (member_oid, device_oid),
                )
    except psycopg.Error as error:
        raise DeviceDatabaseError from error

    return {"oid": device_oid, "cid": device_cid, "name": name}


def _fetch_member_devices(
    cursor: Any,
    member_oid: int,
    device_oid: int | None = None,
) -> list[tuple[Any, ...]]:
    cursor.execute(
        "SELECT 1 FROM public.member WHERE oid = %s",
        (member_oid,),
    )
    if cursor.fetchone() is None:
        raise DeviceMemberNotFoundError

    if device_oid is None:
        cursor.execute(
            """
            SELECT
                device_oid AS oid,
                device_name AS name,
                os_name
            FROM public.vd_member_device
            WHERE member_oid = %s
            ORDER BY device_oid
            """,
            (member_oid,),
        )
    else:
        cursor.execute(
            """
            SELECT
                device_oid AS oid,
                device_name AS name,
                os_name
            FROM public.vd_member_device
            WHERE member_oid = %s AND device_oid = %s
            """,
            (member_oid, device_oid),
        )
    return cursor.fetchall()


def get_devices(member_oid: int) -> list[dict[str, Any]]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                rows = _fetch_member_devices(cursor, member_oid)
    except psycopg.Error as error:
        raise DeviceDatabaseError from error

    return [
        {"oid": row[0], "name": row[1], "os_name": row[2]}
        for row in rows
    ]


def verify_device_access(member_oid: int, device_oid: int) -> dict[str, Any]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                rows = _fetch_member_devices(cursor, member_oid, device_oid)
    except psycopg.Error as error:
        raise DeviceDatabaseError from error

    if not rows:
        raise DeviceAccessDeniedError

    row = rows[0]
    return {"oid": row[0], "name": row[1], "os_name": row[2]}

from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..auth import get_current_user
from ..upload_repo import connect_db


router = APIRouter()


class DeviceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)

    @field_validator("name", mode="before")
    @classmethod
    def normalize_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if not value:
                raise ValueError("Device name must not be blank")
        return value


class DeviceCreateResponse(BaseModel):
    oid: int
    cid: int
    name: str


def _insert_class(cursor: Any, parent_cid: int, parent_name: str, name: str) -> int:
    cursor.execute(
        "SELECT public.insertClass(%s, %s, %s);",
        (parent_cid, parent_name, name),
    )
    row = cursor.fetchone()
    if row is None or type(row[0]) is not int or row[0] <= 0:
        raise HTTPException(status_code=503, detail="Class creation failed")
    return row[0]


@router.post(
    "/api/devices",
    status_code=201,
    response_model=DeviceCreateResponse,
)
def create_device(
    request: DeviceCreateRequest,
    member: dict[str, Any] = Depends(get_current_user),
) -> DeviceCreateResponse:
    member_oid = member["id"]
    personal_cid = member["personal_cid"]

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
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
                    raise HTTPException(
                        status_code=503,
                        detail="Member Device class is missing or ambiguous",
                    )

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
                    (device_parent_cid, request.name),
                )
                if cursor.fetchone() is not None:
                    raise HTTPException(
                        status_code=409,
                        detail="A device with this name already exists",
                    )

                cursor.execute(
                    """
                    INSERT INTO public.object (name, object_type)
                    VALUES (%s, 'device')
                    RETURNING oid
                    """,
                    (request.name,),
                )
                object_row = cursor.fetchone()
                if object_row is None or type(object_row[0]) is not int or object_row[0] <= 0:
                    raise HTTPException(status_code=503, detail="Device creation failed")
                device_oid = object_row[0]

                cursor.execute(
                    """
                    INSERT INTO public.device (oid, os_name)
                    VALUES (%s, NULL)
                    """,
                    (device_oid,),
                )

                device_cid = _insert_class(
                    cursor,
                    device_parent_cid,
                    "Device",
                    request.name,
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
                    raise HTTPException(
                        status_code=409,
                        detail="Device class is already associated with an object",
                    )

                cursor.execute(
                    "INSERT INTO public.co (cid, oid) VALUES (%s, %s)",
                    (device_cid, device_oid),
                )

                for child_name in ("Upload", "Software", "Result"):
                    _insert_class(cursor, device_cid, request.name, child_name)
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Device database operation failed") from error

    return DeviceCreateResponse(oid=device_oid, cid=device_cid, name=request.name)

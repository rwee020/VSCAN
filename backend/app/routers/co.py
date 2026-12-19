from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from ..auth import get_current_user
from ..database import connect_db
from .subclass import _can_access_class


router = APIRouter()


@router.get("/api/co/{cid}")
def get_co(
    cid: int,
    member: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT cid, name
                    FROM public.class
                    WHERE cid = %s
                    """,
                    (cid,),
                )
                class_row = cursor.fetchone()
                if class_row is None:
                    raise HTTPException(status_code=404, detail="Class not found")
                if class_row[1].strip().casefold() != "software":
                    raise HTTPException(
                        status_code=400,
                        detail="Class type is not supported",
                    )

                if not _can_access_class(cursor, member["id"], cid):
                    raise HTTPException(
                        status_code=403,
                        detail="Class access denied",
                    )

                cursor.execute(
                    """
                    SELECT
                        parent.cid,
                        co.oid
                    FROM public.inheritance AS edge
                    JOIN public.class AS parent
                        ON parent.cid = edge.pcid
                    JOIN public.co AS co
                        ON co.cid = parent.cid
                    JOIN public.object AS device_object
                        ON device_object.oid = co.oid
                    JOIN public.device AS device_row
                        ON device_row.oid = co.oid
                    WHERE edge.ccid = %s
                        AND device_object.object_type = 'device'
                    """,
                    (cid,),
                )
                device_rows = cursor.fetchall()
                if len(device_rows) != 1:
                    raise HTTPException(
                        status_code=503,
                        detail="Device class or object relationship is missing or ambiguous",
                    )

                device_oid = device_rows[0][1]
                cursor.execute(
                    """
                    SELECT 1
                    FROM public.orel
                    WHERE source_oid = %s
                        AND target_oid = %s
                    """,
                    (member["id"], device_oid),
                )
                if cursor.fetchone() is None:
                    raise HTTPException(
                        status_code=403,
                        detail="Device access denied",
                    )

                cursor.execute(
                    """
                    SELECT
                        co.cid,
                        co.class_name,
                        co.oid,
                        co.name,
                        co.object_type,
                        co.entity_data
                    FROM public.vd_co AS co
                    JOIN public.vd_device_software AS ds
                        ON ds.software_oid = co.oid
                    WHERE co.cid = %s
                        AND ds.device_oid = %s
                    ORDER BY co.oid
                    """,
                    (cid, device_oid),
                )
                rows = cursor.fetchall()
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Database unavailable") from error

    return [
        {
            "cid": row[0],
            "class_name": row[1],
            "oid": row[2],
            "name": row[3],
            "object_type": row[4],
            "entity_data": row[5],
        }
        for row in rows
    ]

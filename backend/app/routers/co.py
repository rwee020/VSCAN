from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from ..auth import get_current_user
from ..database import connect_db
from ..services.class_service import (
    DeviceAccessDeniedError,
    DeviceClassRelationshipError,
    can_access_class,
    resolve_accessible_device,
)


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
                if class_row[1].strip().casefold() not in {"software", "result"}:
                    raise HTTPException(
                        status_code=400,
                        detail="Class type is not supported",
                    )

                if not can_access_class(cursor, member["id"], cid):
                    raise HTTPException(
                        status_code=403,
                        detail="Class access denied",
                    )

                try:
                    device_oid = resolve_accessible_device(
                        cursor,
                        member["id"],
                        cid,
                    )
                except DeviceClassRelationshipError as error:
                    raise HTTPException(
                        status_code=503,
                        detail="Device class or object relationship is missing or ambiguous",
                    ) from error
                except DeviceAccessDeniedError as error:
                    raise HTTPException(
                        status_code=403,
                        detail="Device access denied",
                    ) from error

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
                    ORDER BY
                        co.oid,
                        co.entity_data ->> 'cve_id',
                        co.entity_data ->> 'vulnerability_oid'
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

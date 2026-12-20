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
from ..services.softwarelog_service import fetch_softwarelogs


router = APIRouter()


@router.get("/api/uploads/{cid}")
def get_uploads(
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
                if class_row[1].strip().casefold() != "upload":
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

                rows = fetch_softwarelogs(cursor, device_oid)
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Database unavailable") from error

    return [
        {
            "log_id": row[0],
            "device_oid": row[1],
            "device_name": row[2],
            "uploadby": row[3],
            "uploader_name": row[4],
            "file_name": row[5],
            "file_size": row[6],
            "software_count": row[7],
            "status": row[8],
            "uploaded_at": row[9],
            "processed_at": row[10],
        }
        for row in rows
    ]

from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from ..auth import get_current_user
from ..database import connect_db
from ..services.class_service import can_access_class


router = APIRouter()


@router.get("/api/subclass/pcid/{id}")
def get_subclasses(
    id: int,
    member: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                if id != 0 and not can_access_class(cursor, member["id"], id):
                    raise HTTPException(status_code=403, detail="Class access denied")

                cursor.execute(
                    """
                    SELECT
                        pcid,
                        parent_name,
                        cid,
                        child_name
                    FROM public.vd_subclass
                    WHERE pcid = %s
                    ORDER BY cid;
                    """,
                    (id,),
                )
                rows = cursor.fetchall()
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Database unavailable") from error

    return [
        {
            "pcid": row[0],
            "parent_name": row[1],
            "cid": row[2],
            "child_name": row[3],
        }
        for row in rows
    ]

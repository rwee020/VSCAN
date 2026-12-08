from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from ..auth import get_current_user
from ..upload_repo import connect_db


router = APIRouter()


def _can_access_class(cursor: Any, member_oid: int, cid: int) -> bool:
    cursor.execute(
        """
        WITH RECURSIVE member_root AS (
            SELECT root.cid
            FROM public.vd_subclass AS root
            JOIN public.class AS root_class ON root_class.cid = root.cid
            WHERE root.pcid = 0 AND root.child_name = %s
        ),
        personal_class_candidate AS (
            SELECT ownership.cid
            FROM member_root
            JOIN public.inheritance AS parent_edge
                ON parent_edge.pcid = member_root.cid
            JOIN public.class AS personal
                ON personal.cid = parent_edge.ccid
            JOIN public.co AS ownership
                ON ownership.cid = personal.cid
            WHERE ownership.oid = %s
        ),
        personal_class AS (
            SELECT MIN(cid) AS cid
            FROM personal_class_candidate
            HAVING COUNT(DISTINCT cid) = 1
        ),
        member_tree(cid, visited) AS (
            SELECT cid, ARRAY[cid]
            FROM personal_class
            UNION ALL
            SELECT child_edge.ccid, member_tree.visited || child_edge.ccid
            FROM member_tree
            JOIN public.inheritance AS child_edge
                ON child_edge.pcid = member_tree.cid
            JOIN public.class AS child
                ON child.cid = child_edge.ccid
            WHERE NOT (child_edge.ccid = ANY(member_tree.visited))
        )
        SELECT EXISTS (
            SELECT 1 FROM member_tree WHERE cid = %s
        );
        """,
        ("Member", member_oid, cid),
    )
    row = cursor.fetchone()
    return row is not None and row[0] is True


@router.get("/api/subclass/pcid/{id}")
async def get_subclasses(
    id: int,
    member: dict[str, Any] = Depends(get_current_user),
) -> list[dict[str, Any]]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                if id != 0 and not _can_access_class(cursor, member["id"], id):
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

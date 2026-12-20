from typing import Any


class DeviceClassRelationshipError(Exception):
    pass


class DeviceAccessDeniedError(Exception):
    pass


def can_access_class(cursor: Any, member_oid: int, cid: int) -> bool:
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


def resolve_accessible_device(
    cursor: Any,
    member_oid: int,
    cid: int,
) -> int:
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
        raise DeviceClassRelationshipError

    device_oid = device_rows[0][1]
    cursor.execute(
        """
        SELECT 1
        FROM public.orel
        WHERE source_oid = %s
            AND target_oid = %s
        """,
        (member_oid, device_oid),
    )
    if cursor.fetchone() is None:
        raise DeviceAccessDeniedError

    return device_oid

from typing import Any

import psycopg

from ..database import connect_db


class MemberClassInitializationError(Exception):
    pass


class MemberClassMissingError(Exception):
    def __init__(self, member: dict[str, Any]):
        super().__init__("Member personal class is missing")
        self.member = member


class MemberClassAmbiguousError(Exception):
    pass


class MemberDisplayNameRequiredError(Exception):
    pass


class MemberDatabaseError(Exception):
    pass


def get_member_by_line_user_id(line_user_id: str) -> dict[str, Any] | None:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT
                        m.oid,
                        o.name,
                        m.picture_url,
                        ARRAY(
                            SELECT DISTINCT personal.cid
                            FROM public.co AS ownership
                            JOIN public.class AS personal
                                ON personal.cid = ownership.cid
                            JOIN public.inheritance AS parent_edge
                                ON parent_edge.ccid = personal.cid
                            JOIN public.class AS member_root
                                ON member_root.cid = parent_edge.pcid
                            JOIN public.vd_subclass AS root_view
                                ON root_view.cid = member_root.cid
                            WHERE ownership.oid = m.oid
                                AND root_view.pcid = 0
                                AND root_view.child_name = %s
                        ) AS personal_cids
                    FROM member AS m
                    JOIN object AS o ON o.oid = m.oid
                    WHERE m.line_user_id = %s
                    """,
                    ("Member", line_user_id),
                )
                row = cursor.fetchone()
    except psycopg.Error as error:
        raise MemberDatabaseError from error

    if row is None:
        return None

    member = {
        "id": row[0],
        "display_name": row[1],
        "picture_url": row[2],
    }
    personal_cids = row[3]
    if not isinstance(personal_cids, list):
        raise MemberClassInitializationError
    if not personal_cids:
        raise MemberClassMissingError(member)
    if len(personal_cids) != 1:
        raise MemberClassAmbiguousError
    if type(personal_cids[0]) is not int or personal_cids[0] <= 0:
        raise MemberClassInitializationError

    return {**member, "personal_cid": personal_cids[0]}


def _ensure_member_class(cursor: Any, member_oid: int) -> int:
    cursor.execute("SELECT public.ensureMemberClass(%s);", (member_oid,))
    row = cursor.fetchone()
    if row is None or not isinstance(row[0], int) or row[0] <= 0:
        raise MemberClassInitializationError
    return row[0]


def upsert_member(
    line_user_id: str,
    display_name: Any,
    picture_url: Any,
    update_last_login: bool,
) -> dict[str, Any]:
    if not isinstance(display_name, str):
        display_name = None
    if not isinstance(picture_url, str):
        picture_url = None

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s)::bigint)",
                    (line_user_id,),
                )
                cursor.execute(
                    """
                    SELECT m.oid, o.name, m.picture_url
                    FROM member AS m
                    JOIN object AS o ON o.oid = m.oid
                    WHERE m.line_user_id = %s
                    """,
                    (line_user_id,),
                )
                row = cursor.fetchone()

                if row is not None:
                    member_oid = row[0]
                    cursor.execute(
                        """
                        UPDATE object
                        SET name = COALESCE(%s, name),
                            updated_at = CURRENT_TIMESTAMP
                        WHERE oid = %s
                        """,
                        (display_name, member_oid),
                    )
                    cursor.execute(
                        """
                        UPDATE member
                        SET display_name = COALESCE(%s, display_name),
                            picture_url = COALESCE(%s, picture_url),
                            updated_at = CURRENT_TIMESTAMP,
                            last_login_at = CASE
                                WHEN %s THEN CURRENT_TIMESTAMP
                                ELSE last_login_at
                            END
                        WHERE oid = %s
                        """,
                        (display_name, picture_url, update_last_login, member_oid),
                    )
                    cursor.execute(
                        """
                        SELECT o.name, m.picture_url
                        FROM member AS m
                        JOIN object AS o ON o.oid = m.oid
                        WHERE m.oid = %s
                        """,
                        (member_oid,),
                    )
                    row = cursor.fetchone()
                    personal_cid = _ensure_member_class(cursor, member_oid)
                    return {
                        "id": member_oid,
                        "display_name": row[0],
                        "picture_url": row[1],
                        "personal_cid": personal_cid,
                    }

                if display_name is None:
                    raise MemberDisplayNameRequiredError

                cursor.execute(
                    """
                    INSERT INTO object (
                        name,
                        object_type,
                        created_at,
                        updated_at
                    )
                    VALUES (%s, 'member', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                    RETURNING oid
                    """,
                    (display_name,),
                )
                member_oid = cursor.fetchone()[0]
                cursor.execute(
                    """
                    INSERT INTO member (
                        oid,
                        line_user_id,
                        display_name,
                        picture_url,
                        created_at,
                        updated_at,
                        last_login_at
                    )
                    VALUES (
                        %s, %s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP,
                        CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE NULL END
                    )
                    RETURNING oid, display_name, picture_url
                    """,
                    (
                        member_oid,
                        line_user_id,
                        display_name,
                        picture_url,
                        update_last_login,
                    ),
                )
                row = cursor.fetchone()
                personal_cid = _ensure_member_class(cursor, member_oid)
    except psycopg.Error as error:
        raise MemberDatabaseError from error

    return {
        "id": row[0],
        "display_name": row[1],
        "picture_url": row[2],
        "personal_cid": personal_cid,
    }

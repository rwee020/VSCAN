import os
from typing import Any

import httpx
import psycopg
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..auth import create_app_token, get_current_user, get_jwt_secret
from ..upload_repo import connect_db


router = APIRouter()
LINE_VERIFY_URL = "https://api.line.me/oauth2/v2.1/verify"


class LineLoginRequest(BaseModel):
    id_token: str = Field(min_length=1, max_length=8192)


def _line_http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=10.0)


def _ensure_member_class(cursor: Any, member_oid: int) -> int:
    cursor.execute("SELECT public.ensureMemberClass(%s);", (member_oid,))
    row = cursor.fetchone()
    if row is None or not isinstance(row[0], int) or row[0] <= 0:
        raise HTTPException(
            status_code=503,
            detail="Member personal class initialization failed",
        )
    return row[0]


async def verify_line_id_token(id_token: str) -> dict[str, Any]:
    channel_id = os.getenv("LINE_LOGIN_CHANNEL_ID")
    if not channel_id:
        raise HTTPException(status_code=503, detail="LINE Login is not configured")

    try:
        async with _line_http_client() as client:
            response = await client.post(
                LINE_VERIFY_URL,
                data={"id_token": id_token, "client_id": channel_id},
            )
    except httpx.TimeoutException as error:
        raise HTTPException(status_code=503, detail="LINE verification unavailable") from error
    except httpx.RequestError as error:
        raise HTTPException(status_code=502, detail="LINE verification unavailable") from error

    if response.status_code in (400, 401):
        raise HTTPException(status_code=401, detail="Invalid or expired LINE ID token")
    if response.status_code != 200:
        raise HTTPException(status_code=502, detail="LINE verification failed")

    try:
        claims = response.json()
    except ValueError as error:
        raise HTTPException(status_code=502, detail="Invalid response from LINE") from error

    if (
        not isinstance(claims, dict)
        or not isinstance(claims.get("sub"), str)
        or not claims["sub"].strip()
    ):
        raise HTTPException(status_code=502, detail="LINE response is missing a user ID")
    return claims


def upsert_line_member(claims: dict[str, Any]) -> dict[str, Any]:
    display_name = claims.get("name")
    picture_url = claims.get("picture")
    if not isinstance(display_name, str):
        display_name = None
    if not isinstance(picture_url, str):
        picture_url = None

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s)::bigint)",
                    (claims["sub"],),
                )
                cursor.execute(
                    """
                    SELECT m.oid, o.name, m.picture_url
                    FROM member AS m
                    JOIN object AS o ON o.oid = m.oid
                    WHERE m.line_user_id = %s
                    """,
                    (claims["sub"],),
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
                            last_login_at = CURRENT_TIMESTAMP
                        WHERE oid = %s
                        """,
                        (display_name, picture_url, member_oid),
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
                    VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                    RETURNING oid, display_name, picture_url
                    """,
                    (member_oid, claims["sub"], display_name, picture_url),
                )
                row = cursor.fetchone()
                personal_cid = _ensure_member_class(cursor, member_oid)
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Member database operation failed") from error

    return {
        "id": row[0],
        "display_name": row[1],
        "picture_url": row[2],
        "personal_cid": personal_cid,
    }


@router.post("/api/auth/line")
async def line_login(request: LineLoginRequest):
    get_jwt_secret()
    claims = await verify_line_id_token(request.id_token)
    member = upsert_line_member(claims)
    return {
        "access_token": create_app_token(member["id"]),
        "token_type": "bearer",
        "expires_in": 3600,
        "user": member,
    }


@router.get("/api/auth/me")
async def current_user(member: dict[str, Any] = Depends(get_current_user)):
    return member
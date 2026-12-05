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
                    """
                    INSERT INTO member (
                        line_user_id,
                        display_name,
                        picture_url,
                        updated_at,
                        last_login_at
                    )
                    VALUES (%s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                    ON CONFLICT (line_user_id)
                    DO UPDATE SET
                        display_name = COALESCE(EXCLUDED.display_name, member.display_name),
                        picture_url = COALESCE(EXCLUDED.picture_url, member.picture_url),
                        updated_at = CURRENT_TIMESTAMP,
                        last_login_at = CURRENT_TIMESTAMP
                    RETURNING mid, display_name, picture_url
                    """,
                    (claims["sub"], display_name, picture_url),
                )
                row = cursor.fetchone()
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Member database operation failed") from error

    return {"id": row[0], "display_name": row[1], "picture_url": row[2]}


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
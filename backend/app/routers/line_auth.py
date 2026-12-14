import os
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from ..auth import create_app_token, get_current_user, get_jwt_secret
from ..services import member_service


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
    try:
        return member_service.upsert_member(
            line_user_id=claims["sub"],
            display_name=claims.get("name"),
            picture_url=claims.get("picture"),
            update_last_login=True,
        )
    except member_service.MemberClassInitializationError as error:
        raise HTTPException(
            status_code=503,
            detail="Member personal class initialization failed",
        ) from error
    except (
        member_service.MemberDatabaseError,
        member_service.MemberDisplayNameRequiredError,
    ) as error:
        raise HTTPException(status_code=503, detail="Member database operation failed") from error


@router.post("/api/auth/line")
async def line_login(request: LineLoginRequest):
    get_jwt_secret()
    claims = await verify_line_id_token(request.id_token)
    member = await run_in_threadpool(upsert_line_member, claims)
    return {
        "access_token": create_app_token(member["id"]),
        "token_type": "bearer",
        "expires_in": 3600,
        "user": member,
    }


@router.get("/api/auth/me")
async def current_user(member: dict[str, Any] = Depends(get_current_user)):
    return member
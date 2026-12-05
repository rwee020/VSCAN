import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import psycopg
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .upload_repo import connect_db


JWT_ISSUER = "vscan"
JWT_ALGORITHM = "HS256"
JWT_LIFETIME = timedelta(minutes=60)
bearer_scheme = HTTPBearer(auto_error=False)


def get_jwt_secret() -> str:
    secret = os.getenv("VSCAN_JWT_SECRET")
    if not secret or len(secret.encode("utf-8")) < 32:
        raise HTTPException(status_code=503, detail="App authentication is not configured")
    return secret


def create_app_token(member_id: int) -> str:
    issued_at = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(member_id),
            "iss": JWT_ISSUER,
            "iat": issued_at,
            "exp": issued_at + JWT_LIFETIME,
        },
        get_jwt_secret(),
        algorithm=JWT_ALGORITHM,
    )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = jwt.decode(
            credentials.credentials,
            get_jwt_secret(),
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            options={"require": ["sub", "iss", "iat", "exp"]},
        )
        member_id = int(claims["sub"])
        if member_id < 1:
            raise ValueError("Invalid subject")
    except HTTPException:
        raise
    except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError) as error:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT mid, display_name, picture_url
                    FROM member
                    WHERE mid = %s
                    """,
                    (member_id,),
                )
                row = cursor.fetchone()
    except psycopg.Error as error:
        raise HTTPException(status_code=503, detail="Database unavailable") from error

    if row is None:
        raise HTTPException(
            status_code=401,
            detail="Member no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {"id": row[0], "display_name": row[1], "picture_url": row[2]}
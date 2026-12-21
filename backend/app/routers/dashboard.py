from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException

from ..auth import get_current_user
from ..database import connect_db
from ..services.dashboard_service import fetch_dashboard


router = APIRouter()


@router.get("/api/dashboard")
def get_dashboard(
    member: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                dashboard = fetch_dashboard(cursor, member["id"])
    except psycopg.Error as error:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable",
        ) from error

    return dashboard

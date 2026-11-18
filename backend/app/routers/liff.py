import os
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse


router = APIRouter()
LIFF_DIR = Path(__file__).resolve().parents[3] / "frontend" / "liff"


@router.get("/liff/", include_in_schema=False)
async def liff_page():
    return FileResponse(LIFF_DIR / "index.html", media_type="text/html")


@router.get("/liff/config")
async def liff_config():
    liff_id = os.getenv("LIFF_ID")
    if not liff_id:
        raise HTTPException(status_code=503, detail="LIFF is not configured")
    return {"liffId": liff_id}

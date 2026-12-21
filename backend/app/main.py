from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from .line_bot import client as line_client
from .routers import (
    co,
    dashboard,
    devices,
    line_auth,
    liff,
    line,
    subclass,
    uploads,
)
from .routers.liff import LIFF_DIR


@asynccontextmanager
async def lifespan(app: FastAPI):
    await line_client.initialize_line_client()
    try:
        yield
    finally:
        await line_client.shutdown_line_client()


app = FastAPI(lifespan=lifespan)

app.include_router(line.router)
app.include_router(liff.router)
app.include_router(line_auth.router)
app.include_router(subclass.router)
app.include_router(devices.router)
app.include_router(co.router)
app.include_router(uploads.router)
app.include_router(dashboard.router)

app.mount("/liff/css", StaticFiles(directory=LIFF_DIR / "css"), name="liff-css")
app.mount("/liff/js", StaticFiles(directory=LIFF_DIR / "js"), name="liff-js")
app.mount("/liff/json", StaticFiles(directory=LIFF_DIR / "json"), name="liff-json")

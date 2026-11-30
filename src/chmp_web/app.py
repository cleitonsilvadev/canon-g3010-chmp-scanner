import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import chmp_scan

from .config import Settings
from .jobs import JobSnapshot, ScanAlreadyRunningError, ScanFunc, ScanManager
from .storage import ScanRecord, ScanStorage

STATIC_DIR = Path(__file__).parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"
KEEPALIVE_SECONDS = 15
KEEPALIVE_COMMENT = ": keepalive\n\n"
MESSAGE_ALREADY_RUNNING = "Já existe um scan em andamento"
MESSAGE_NOT_FOUND = "Scan não encontrado"


class ScanRequest(BaseModel):
    dpi: Literal[150, 300, 600]
    color: Literal["color", "gray"]


def format_event(snapshot: JobSnapshot) -> str:
    return f"data: {json.dumps(snapshot.to_dict())}\n\n"


def record_to_dict(record: ScanRecord) -> dict:
    image_url = f"/api/scans/{record.id}/image"
    return {
        "id": record.id,
        "number": record.number,
        "created_at": record.created_at.isoformat(),
        "dpi": record.dpi,
        "color": record.color,
        "size_bytes": record.size_bytes,
        "image_url": image_url,
        "download_url": f"{image_url}?download=1",
    }


async def stream_events(manager: ScanManager) -> AsyncIterator[str]:
    """Send the current snapshot, then every change; never ends on its own."""
    subscription = manager.subscribe()

    try:
        yield format_event(subscription.initial)

        while True:
            try:
                snapshot = await asyncio.wait_for(subscription.queue.get(), KEEPALIVE_SECONDS)
            except TimeoutError:
                yield KEEPALIVE_COMMENT
                continue

            yield format_event(snapshot)
    finally:
        manager.unsubscribe(subscription)


def create_app(settings: Settings, scan_func: ScanFunc = chmp_scan.scan) -> FastAPI:
    storage = ScanStorage(settings.scans_dir)
    manager = ScanManager(scan_func, storage, settings.printer_host)
    app = FastAPI(title="Scanner · Canon G3010")
    app.state.manager = manager
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    def existing_image_path(scan_id: str) -> Path:
        path = storage.path_for(scan_id)

        if path is None or not path.is_file():
            raise HTTPException(status_code=404, detail=MESSAGE_NOT_FOUND)

        return path

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(INDEX_HTML, media_type="text/html")

    @app.post("/api/scans", status_code=202)
    def start_scan(request: ScanRequest):
        try:
            scan_id = manager.start(request.dpi, request.color)
        except ScanAlreadyRunningError:
            return JSONResponse(status_code=409, content={"detail": MESSAGE_ALREADY_RUNNING})

        return {"id": scan_id}

    @app.get("/api/scans/current/events")
    def current_events() -> StreamingResponse:
        headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
        return StreamingResponse(stream_events(manager), media_type="text/event-stream", headers=headers)

    @app.get("/api/scans")
    def list_scans() -> dict:
        return {"scans": [record_to_dict(record) for record in storage.list()]}

    @app.get("/api/scans/{scan_id}/image")
    def scan_image(scan_id: str, download: bool = False) -> FileResponse:
        path = existing_image_path(scan_id)

        if download:
            return FileResponse(path, media_type="image/jpeg", filename=path.name)

        return FileResponse(path, media_type="image/jpeg")

    @app.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> Response:
        if not storage.delete(scan_id):
            raise HTTPException(status_code=404, detail=MESSAGE_NOT_FOUND)

        return Response(status_code=204)

    return app

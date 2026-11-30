import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import chmp_scan

from .config import Settings
from .discovery import PrinterDiscovery, ZeroconfDiscovery
from .jobs import STATE_RUNNING, JobSnapshot, ScanAlreadyRunningError, ScanFunc, ScanManager
from .printers import (
    InvalidHostError,
    NoPrinterError,
    PrinterDirectory,
    PrinterNotAnsweringError,
    PrinterStateStore,
    ReachabilityCheck,
    UnknownPrinterError,
    http_answers,
)
from .storage import ScanRecord, ScanStorage

STATIC_DIR = Path(__file__).parent / "static"
INDEX_HTML = STATIC_DIR / "index.html"
KEEPALIVE_SECONDS = 15
KEEPALIVE_COMMENT = ": keepalive\n\n"
MESSAGE_ALREADY_RUNNING = "Já existe um scan em andamento"
MESSAGE_NOT_FOUND = "Scan não encontrado"
MESSAGE_CHOOSE_PRINTER = "Escolha uma impressora"
CODE_NO_PRINTER = "no_printer"
MESSAGE_PRINTER_NOT_FOUND = "Impressora não encontrada"
MESSAGE_PRINTER_PINNED = "A impressora foi definida na configuração do servidor"
MESSAGE_PRINTER_CHANGE_WHILE_SCANNING = "Aguarde o scan em andamento terminar"


class ScanRequest(BaseModel):
    dpi: Literal[150, 300, 600]
    color: Literal["color", "gray"]


class SelectPrinterRequest(BaseModel):
    id: str


class AddPrinterRequest(BaseModel):
    host: str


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


def printer_router(directory: PrinterDirectory, manager: ScanManager) -> APIRouter:
    router = APIRouter(prefix="/api/printers")

    def reject_printer_change_when_locked() -> None:
        if directory.pinned_by_config:
            raise HTTPException(status_code=409, detail=MESSAGE_PRINTER_PINNED)

        if manager.snapshot.state == STATE_RUNNING:
            raise HTTPException(status_code=409, detail=MESSAGE_PRINTER_CHANGE_WHILE_SCANNING)

    @router.get("")
    def list_printers() -> dict:
        return directory.listing().to_dict()

    @router.put("/selected")
    def select_printer(request: SelectPrinterRequest) -> dict:
        reject_printer_change_when_locked()

        try:
            directory.select(request.id)
        except UnknownPrinterError as exc:
            raise HTTPException(status_code=404, detail=MESSAGE_PRINTER_NOT_FOUND) from exc

        return directory.listing().to_dict()

    @router.post("", status_code=201)
    def add_printer(request: AddPrinterRequest) -> dict:
        reject_printer_change_when_locked()
        host = request.host.strip()

        try:
            directory.add_by_host(host)
        except InvalidHostError as exc:
            raise HTTPException(status_code=422, detail=f"Endereço inválido: {host}") from exc
        except PrinterNotAnsweringError as exc:
            raise HTTPException(status_code=422, detail=f"Nenhuma impressora respondeu em {host}") from exc

        return directory.listing().to_dict()

    @router.post("/refresh", status_code=202)
    def refresh_printers() -> dict:
        directory.refresh()
        return {}

    return router


def scan_router(manager: ScanManager, storage: ScanStorage) -> APIRouter:
    router = APIRouter(prefix="/api/scans")

    def existing_image_path(scan_id: str) -> Path:
        path = storage.path_for(scan_id)

        if path is None or not path.is_file():
            raise HTTPException(status_code=404, detail=MESSAGE_NOT_FOUND)

        return path

    @router.post("", status_code=202)
    def start_scan(request: ScanRequest):
        try:
            scan_id = manager.start(request.dpi, request.color)
        except ScanAlreadyRunningError:
            return JSONResponse(status_code=409, content={"detail": MESSAGE_ALREADY_RUNNING})
        except NoPrinterError:
            return JSONResponse(status_code=409, content={"detail": MESSAGE_CHOOSE_PRINTER, "code": CODE_NO_PRINTER})

        return {"id": scan_id}

    @router.get("/current/events")
    def current_events() -> StreamingResponse:
        headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
        return StreamingResponse(stream_events(manager), media_type="text/event-stream", headers=headers)

    @router.get("")
    def list_scans() -> dict:
        return {"scans": [record_to_dict(record) for record in storage.list()]}

    @router.get("/{scan_id}/image")
    def scan_image(scan_id: str, download: bool = False) -> FileResponse:
        path = existing_image_path(scan_id)

        if download:
            return FileResponse(path, media_type="image/jpeg", filename=path.name)

        return FileResponse(path, media_type="image/jpeg")

    @router.delete("/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> Response:
        if not storage.delete(scan_id):
            raise HTTPException(status_code=404, detail=MESSAGE_NOT_FOUND)

        return Response(status_code=204)

    return router


def create_app(
    settings: Settings,
    scan_func: ScanFunc = chmp_scan.scan,
    discovery: PrinterDiscovery | None = None,
    reachability_check: ReachabilityCheck = http_answers,
) -> FastAPI:
    storage = ScanStorage(settings.scans_dir)
    directory = PrinterDirectory(
        discovery or ZeroconfDiscovery(),
        PrinterStateStore(settings.state_file),
        settings.printer_host,
        reachability_check,
    )
    manager = ScanManager(scan_func, storage, directory.resolve)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await asyncio.to_thread(directory.start)

        try:
            yield
        finally:
            await asyncio.to_thread(directory.stop)

    app = FastAPI(title="Scanner · Canon G3010", lifespan=lifespan)
    app.state.manager = manager
    app.state.printers = directory
    app.include_router(printer_router(directory, manager))
    app.include_router(scan_router(manager, storage))
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(INDEX_HTML, media_type="text/html")

    return app

import logging

import uvicorn

from .app import create_app
from .config import Settings

LISTEN_ON_ALL_INTERFACES = "0.0.0.0"
AUTO_DISCOVERY = "auto-discovery"


def run() -> None:
    """Entry point for `uv run chmp-web`."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()
    logging.getLogger(__name__).info(
        "printer=%s scans_dir=%s state_file=%s port=%s",
        settings.printer_host or AUTO_DISCOVERY,
        settings.scans_dir.resolve(),
        settings.state_file,
        settings.port,
    )
    uvicorn.run(create_app(settings), host=LISTEN_ON_ALL_INTERFACES, port=settings.port)

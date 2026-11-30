import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PRINTER_HOST = "192.168.0.16"
DEFAULT_SCANS_DIR = "./scans"
DEFAULT_PORT = 8000


@dataclass(frozen=True)
class Settings:
    printer_host: str
    scans_dir: Path
    port: int

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "Settings":
        return cls(
            printer_host=environ.get("CHMP_PRINTER_HOST", DEFAULT_PRINTER_HOST),
            scans_dir=Path(environ.get("CHMP_SCANS_DIR", DEFAULT_SCANS_DIR)),
            port=int(environ.get("CHMP_PORT", DEFAULT_PORT)),
        )

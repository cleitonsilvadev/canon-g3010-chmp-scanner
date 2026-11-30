"""Scan history kept as JPEG files in a directory (no database)."""

import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ALLOWED_DPI = (150, 300, 600)
COLOR_MODES = ("color", "gray")
JPEG_START_OF_IMAGE = b"\xff\xd8"
TIMESTAMP_FORMAT = "%Y%m%d-%H%M%S"
SCAN_ID_PATTERN = re.compile(r"^(?P<timestamp>\d{8}-\d{6})-(?P<dpi>150|300|600)dpi-(?P<color>color|gray)$")
IMAGE_SUFFIX = ".jpg"


@dataclass(frozen=True)
class ScanRecord:
    id: str
    created_at: datetime
    dpi: int
    color: str
    size_bytes: int


class ScanStorage:
    def __init__(self, directory: Path):
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def new_id(created_at: datetime, dpi: int, color: str) -> str:
        return f"{created_at.strftime(TIMESTAMP_FORMAT)}-{dpi}dpi-{color}"

    def path_for(self, scan_id: str) -> Path | None:
        """Return the file path for a well-formed id, or None for anything else."""
        if not SCAN_ID_PATTERN.match(scan_id):
            return None

        return self.directory / f"{scan_id}{IMAGE_SUFFIX}"

    def save(self, scan_id: str, image: bytes) -> None:
        """Write atomically so a half-written file never shows up in the history."""
        path = self.path_for(scan_id)

        if path is None:
            raise ValueError(f"invalid scan id: {scan_id!r}")

        if not image.startswith(JPEG_START_OF_IMAGE):
            raise ValueError(f"scan data is not a JPEG: starts with {image[:16].hex()}")

        temporary_path = path.with_name(f".{path.name}.tmp")
        temporary_path.write_bytes(image)
        os.replace(temporary_path, path)

    def list(self) -> list[ScanRecord]:
        records = [self._record_for(path) for path in self.directory.glob(f"*{IMAGE_SUFFIX}")]
        valid_records = [record for record in records if record is not None]
        return sorted(valid_records, key=lambda record: record.id, reverse=True)

    def delete(self, scan_id: str) -> bool:
        path = self.path_for(scan_id)

        if path is None or not path.is_file():
            return False

        path.unlink()
        return True

    @staticmethod
    def _record_for(path: Path) -> ScanRecord | None:
        match = SCAN_ID_PATTERN.match(path.stem)

        if match is None:
            return None

        return ScanRecord(
            id=path.stem,
            created_at=datetime.strptime(match["timestamp"], TIMESTAMP_FORMAT),
            dpi=int(match["dpi"]),
            color=match["color"],
            size_bytes=path.stat().st_size,
        )

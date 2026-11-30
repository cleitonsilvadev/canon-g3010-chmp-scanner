"""The single current scan job: runs it in a thread and fans snapshots out to SSE subscribers."""

import asyncio
import logging
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime

from chmp_scan import STAGE_CONNECTING, PrinterBusyError, ScanProgress

from .storage import ScanStorage

logger = logging.getLogger(__name__)

STATE_IDLE = "idle"
STATE_RUNNING = "running"
STATE_DONE = "done"
STATE_ERROR = "error"
GRAY = "gray"

MESSAGE_BUSY = "Impressora ocupada, tente de novo em instantes"
MESSAGE_STOPPED_RESPONDING = "A impressora parou de responder durante o scan"

ScanFunc = Callable[..., bytes]


@dataclass(frozen=True)
class JobSnapshot:
    state: str = STATE_IDLE
    id: str | None = None
    dpi: int | None = None
    color: str | None = None
    stage: str | None = None
    bytes_received: int = 0
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(eq=False)
class Subscription:
    initial: JobSnapshot
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue = field(default_factory=asyncio.Queue)


class ScanAlreadyRunningError(Exception):
    """A scan is in progress; the printer only handles one at a time."""


def user_message(exc: Exception, stage: str | None, printer_host: str) -> str:
    """Translate a scan failure into the Portuguese message shown on the page."""
    if isinstance(exc, PrinterBusyError):
        return MESSAGE_BUSY

    if isinstance(exc, OSError) and stage == STAGE_CONNECTING:
        return f"Impressora não respondeu em {printer_host}"

    if isinstance(exc, OSError):
        return MESSAGE_STOPPED_RESPONDING

    return f"Falha no scan: {exc}"


class ScanManager:
    def __init__(
        self,
        scan_func: ScanFunc,
        storage: ScanStorage,
        printer_host: str,
        clock: Callable[[], datetime] = datetime.now,
    ):
        self._scan_func = scan_func
        self._storage = storage
        self._printer_host = printer_host
        self._clock = clock
        self._lock = threading.Lock()
        self._snapshot = JobSnapshot()
        self._subscriptions: set[Subscription] = set()

    @property
    def snapshot(self) -> JobSnapshot:
        with self._lock:
            return self._snapshot

    def start(self, dpi: int, color: str) -> str:
        """Start a scan in a background thread and return its id."""
        with self._lock:
            if self._snapshot.state == STATE_RUNNING:
                raise ScanAlreadyRunningError

            scan_id = self._storage.new_id(self._clock(), dpi, color)
            running = JobSnapshot(state=STATE_RUNNING, id=scan_id, dpi=dpi, color=color, stage=STAGE_CONNECTING)
            self._set_snapshot_locked(running)

        threading.Thread(target=self._run, args=(scan_id, dpi, color), daemon=True).start()
        return scan_id

    def subscribe(self) -> Subscription:
        """Register an SSE listener; must be called from the event loop that will read the queue."""
        with self._lock:
            subscription = Subscription(initial=self._snapshot, loop=asyncio.get_running_loop())
            self._subscriptions.add(subscription)

        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        with self._lock:
            self._subscriptions.discard(subscription)

    def _run(self, scan_id: str, dpi: int, color: str) -> None:
        try:
            image = self._scan_func(
                self._printer_host,
                dpi=dpi,
                grayscale=color == GRAY,
                on_progress=self._on_progress,
            )
            self._storage.save(scan_id, image)
        except Exception as exc:  # every failure must reach the page
            logger.exception("scan %s failed", scan_id)
            message = user_message(exc, self.snapshot.stage, self._printer_host)
            self._update(state=STATE_ERROR, error=message)
            return

        logger.info("scan %s saved", scan_id)
        self._update(state=STATE_DONE)

    def _on_progress(self, progress: ScanProgress) -> None:
        self._update(stage=progress.stage, bytes_received=progress.bytes_received)

    def _update(self, **changes) -> None:
        with self._lock:
            self._set_snapshot_locked(replace(self._snapshot, **changes))

    def _set_snapshot_locked(self, snapshot: JobSnapshot) -> None:
        self._snapshot = snapshot

        for subscription in list(self._subscriptions):
            self._deliver(subscription, snapshot)

    def _deliver(self, subscription: Subscription, snapshot: JobSnapshot) -> None:
        try:
            subscription.loop.call_soon_threadsafe(subscription.queue.put_nowait, snapshot)
        except RuntimeError:
            # The subscriber's event loop is closed: the client is gone.
            self._subscriptions.discard(subscription)

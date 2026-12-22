from __future__ import annotations

import shutil
import sys
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Iterator, TextIO


@dataclass
class _Read:
    label: str
    started: float
    state: str = "running"
    pages: int = 0
    records: int = 0
    last_page: float | None = None
    reported_pages: int = 0
    reported_records: int = 0


class ProgressReporter:
    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        enabled: bool = True,
        heartbeat_interval: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._stream = stream or sys.stderr
        self._enabled = enabled
        self._step = 0
        self._lock = threading.RLock()
        self._reads: dict[int, _Read] = {}
        self._batch: dict[str, int | float | str | bool] | None = None
        self._heartbeat_interval = max(0.01, heartbeat_interval)
        self._clock = clock
        self._heartbeat_stop: threading.Event | None = None
        self._heartbeat_thread: threading.Thread | None = None
        self._suspended: list[
            dict[str, int | float | str | bool]
        ] = []

    def emit(self, message: str) -> None:
        if not self._enabled:
            return
        with self._lock:
            self._clear_interactive_line()
            self._emit_locked(message)
            if self._batch is not None and self._interactive():
                self._render_batch()

    def start_batch(
        self,
        label: str,
        total: int,
        *,
        workers: int = 1,
    ) -> None:
        if not self._enabled:
            return
        self._suspend_current()
        with self._lock:
            self._clear_interactive_line()
            self._batch = {
                "kind": "batch",
                "label": label,
                "total": max(0, total),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "last_logged": 0,
                "finished": False,
                "workers": max(1, workers),
                "started_at": self._clock(),
            }
            if self._interactive():
                self._render_batch()
            else:
                self._emit_locked(
                    f"{label}: starting {total} item(s) "
                    f"(workers={max(1, workers)})"
                )
        self._start_heartbeat()

    def start_phase(
        self,
        label: str,
        *,
        workers: int = 1,
    ) -> None:
        if not self._enabled:
            return
        self._suspend_current()
        with self._lock:
            self._clear_interactive_line()
            self._batch = {
                "kind": "phase",
                "label": label,
                "total": 0,
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "last_logged": 0,
                "finished": False,
                "workers": max(1, workers),
                "started_at": self._clock(),
            }
            if self._interactive():
                self._render_batch()
            else:
                self._emit_locked(
                    f"{label}: started (workers={max(1, workers)})"
                )
        self._start_heartbeat()

    @contextmanager
    def phase(
        self,
        label: str,
        *,
        workers: int = 1,
    ) -> Iterator[None]:
        self.start_phase(label, workers=workers)
        aborted = False
        try:
            yield
        except BaseException:
            aborted = True
            raise
        finally:
            self.finish_phase(aborted=aborted)

    def advance_batch(self, *, succeeded: bool) -> None:
        if not self._enabled:
            return
        with self._lock:
            if self._batch is None:
                return
            self._batch["completed"] = int(self._batch["completed"]) + 1
            key = "succeeded" if succeeded else "failed"
            self._batch[key] = int(self._batch[key]) + 1
            if self._interactive():
                self._render_batch()
                return
            total = int(self._batch["total"])
            completed = int(self._batch["completed"])
            interval = max(1, total // 10)
            last_logged = int(self._batch["last_logged"])
            if completed == total or completed - last_logged >= interval:
                self._batch["last_logged"] = completed
                self._clear_interactive_line()
                self._emit_locked(
                    f"{self._batch['label']}: {completed}/{total} completed "
                    f"({self._batch['succeeded']} succeeded, "
                    f"{self._batch['failed']} failed/partial, "
                    f"elapsed={self._elapsed_text()}, "
                    f"workers={self._batch['workers']})"
                )

    def finish_batch(self, *, aborted: bool = False) -> None:
        self._finish_operation(aborted=aborted, expected_kind="batch")

    def finish_phase(self, *, aborted: bool = False) -> None:
        self._finish_operation(aborted=aborted, expected_kind="phase")

    def _finish_operation(
        self,
        *,
        aborted: bool,
        expected_kind: str,
    ) -> None:
        if not self._enabled:
            return
        self._stop_heartbeat()
        with self._lock:
            if (
                self._batch is None
                or self._batch.get("kind") != expected_kind
            ):
                return
            completed = int(self._batch["completed"])
            total = int(self._batch["total"])
            label = str(self._batch["label"])
            elapsed = self._elapsed_text()
            workers = int(self._batch["workers"])
            if self._interactive():
                self._render_batch()
                print(file=self._stream, flush=True)
            state = "aborted" if aborted else "finished"
            if expected_kind == "batch":
                self._emit_locked(
                    f"{label}: {state} at {completed}/{total} "
                    f"({self._batch['succeeded']} succeeded, "
                    f"{self._batch['failed']} failed/partial, "
                    f"elapsed={elapsed}, workers={workers})"
                )
            else:
                self._emit_locked(
                    f"{label}: {state} "
                    f"(elapsed={elapsed}, workers={workers})"
                )
            self._batch = (
                self._suspended.pop()
                if self._suspended
                else None
            )
        if self._batch is not None:
            self._start_heartbeat()

    def activity(self, message: str) -> None:
        with self._lock:
            read = self._reads.get(threading.get_ident())
            self.emit(f"{read.label}: {message}" if read else message)

    @contextmanager
    def read(self, label: str) -> Iterator[None]:
        """A worker can issue several consecutive reads within one batch item."""
        if not self._enabled:
            yield
            return
        label = "".join(c if c.isprintable() else " " for c in label)
        with self.phase(label) if self._batch is None else nullcontext():
            worker = threading.get_ident()
            with self._lock:
                previous = self._reads.get(worker)
                self._reads[worker] = _Read(label, self._clock())
            try:
                yield
            finally:
                with self._lock:
                    if previous is None:
                        del self._reads[worker]
                    else:
                        self._reads[worker] = previous

    def read_state(self, state: str) -> None:
        with self._lock:
            read = self._reads.get(threading.get_ident())
            if read:
                read.state = state
                read.started = self._clock()

    def page_received(self, records: int) -> None:
        with self._lock:
            read = self._reads.get(threading.get_ident())
            if read:
                read.pages += 1
                read.records += records
                read.last_page = self._clock()
                read.state = "processing"
                read.started = read.last_page

    def _read_details(self) -> list[str]:
        now = self._clock()
        reads = sorted(self._reads.values(), key=lambda read: read.started)
        lines = []
        for read in reads if len(reads) <= 3 else reads[:1]:
            change = read.pages - read.reported_pages
            detail = f"{read.label}: pages={read.pages}, records={read.records}"
            if change:
                detail += f" (pages +{change}, records +{read.records - read.reported_records})"
            if read.last_page is not None:
                detail += f"; last page {self._duration(now - read.last_page)} ago"
            detail += f"; {read.state}, elapsed={self._duration(now - read.started)}"
            read.reported_pages = read.pages
            read.reported_records = read.records
            lines.append(detail)
        if len(reads) > len(lines):
            lines[-1] += f"; +{len(reads) - len(lines)} more active"
        return lines

    def close(self) -> None:
        self._stop_heartbeat()
        with self._lock:
            self._batch = None
            self._suspended.clear()

    def _interactive(self) -> bool:
        isatty = getattr(self._stream, "isatty", None)
        return bool(callable(isatty) and isatty())

    def _clear_interactive_line(self) -> None:
        if self._batch is not None and self._interactive():
            width = shutil.get_terminal_size(fallback=(100, 24)).columns
            print("\r" + (" " * max(1, width - 1)) + "\r", end="", file=self._stream)

    def _render_batch(self) -> None:
        if self._batch is None:
            return
        total = int(self._batch["total"])
        completed = int(self._batch["completed"])
        succeeded = int(self._batch["succeeded"])
        failed = int(self._batch["failed"])
        label = str(self._batch["label"])
        workers = int(self._batch["workers"])
        elapsed = self._elapsed_text()
        width = shutil.get_terminal_size(fallback=(100, 24)).columns
        printable_width = max(1, width - 1)
        if self._batch.get("kind") == "phase":
            suffix = f"{elapsed} w={workers}"
            label_width = max(
                0,
                printable_width - len(suffix) - 1,
            )
            display_label = self._shorten(label, label_width)
            content = (
                f"{display_label} {suffix}"
                if display_label
                else suffix
            )
            printable = content[:printable_width].ljust(printable_width)
            print(
                "\r" + printable,
                end="",
                file=self._stream,
                flush=True,
            )
            return
        counts = (
            f"{completed}/{total} ok={succeeded} fail={failed} "
            f"{elapsed} w={workers}"
        )
        if len(counts) >= printable_width:
            compact = f"{completed}/{total} f={failed} {elapsed}"
            content = (
                compact
                if len(compact) <= printable_width
                else f"{completed}/{total} {elapsed}"[
                    -printable_width:
                ]
            )
        else:
            remaining = printable_width - len(counts) - 4
            if remaining >= 5:
                bar_width = min(24, max(4, remaining // 2))
                max_label = remaining - bar_width
                display_label = self._shorten(label, max_label)
                filled = (
                    int(bar_width * completed / total)
                    if total
                    else bar_width
                )
                bar = "#" * filled + "-" * (bar_width - filled)
                content = f"{display_label} [{bar}] {counts}"
            else:
                content = counts
        printable = content[:printable_width].ljust(printable_width)
        print(
            "\r" + printable,
            end="",
            file=self._stream,
            flush=True,
        )

    @staticmethod
    def _shorten(value: str, width: int) -> str:
        if width <= 0:
            return ""
        if len(value) <= width:
            return value
        if width <= 3:
            return value[:width]
        return value[: width - 3] + "..."

    def _elapsed_text(self) -> str:
        if self._batch is None:
            return "0s"
        return self._duration(self._clock() - float(self._batch["started_at"]))

    @staticmethod
    def _duration(elapsed: float) -> str:
        minutes, seconds = divmod(max(0, int(elapsed)), 60)
        return (
            f"{minutes}m{seconds:02d}s"
            if minutes
            else f"{seconds}s"
        )

    def _emit_locked(self, message: str) -> None:
        self._step += 1
        timestamp = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
        print(
            f"[AIxSec {timestamp}] step {self._step}: {message}",
            file=self._stream,
            flush=True,
        )

    def _start_heartbeat(self) -> None:
        if not self._enabled:
            return
        stop = threading.Event()
        self._heartbeat_stop = stop

        def heartbeat() -> None:
            while not stop.wait(self._heartbeat_interval):
                with self._lock:
                    if self._batch is None:
                        return
                    details = self._read_details()
                    if not self._interactive():
                        kind = str(self._batch["kind"])
                        label = str(self._batch["label"])
                        if kind == "batch":
                            message = (
                                f"{label}: still working; "
                                f"{self._batch['completed']}/"
                                f"{self._batch['total']} completed "
                                f"({self._batch['succeeded']} succeeded, "
                                f"{self._batch['failed']} failed/partial, "
                                f"elapsed={self._elapsed_text()}, "
                                f"workers={self._batch['workers']})"
                            )
                        else:
                            message = (
                                f"{label}: still working "
                                f"(elapsed={self._elapsed_text()}, "
                                f"workers={self._batch['workers']})"
                            )
                        self._emit_locked(message)
                    elif details:
                        self._clear_interactive_line()
                    for detail in details:
                        self._emit_locked(detail)
                    if self._interactive():
                        self._render_batch()

        thread = threading.Thread(
            target=heartbeat,
            name="aixsec-progress-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread = thread
        thread.start()

    def _stop_heartbeat(self) -> None:
        stop = self._heartbeat_stop
        thread = self._heartbeat_thread
        self._heartbeat_stop = None
        self._heartbeat_thread = None
        if stop is not None:
            stop.set()
        if (
            thread is not None
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=max(0.1, self._heartbeat_interval * 2))

    def _suspend_current(self) -> None:
        self._stop_heartbeat()
        with self._lock:
            if self._batch is not None:
                self._suspended.append(self._batch)
                self._batch = None

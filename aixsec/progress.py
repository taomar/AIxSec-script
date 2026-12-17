from __future__ import annotations

import shutil
import sys
import threading
from datetime import datetime, timezone
from typing import TextIO


class ProgressReporter:
    def __init__(
        self,
        stream: TextIO | None = None,
        *,
        enabled: bool = True,
    ) -> None:
        self._stream = stream or sys.stderr
        self._enabled = enabled
        self._step = 0
        self._lock = threading.RLock()
        self._batch: dict[str, int | str | bool] | None = None

    def emit(self, message: str) -> None:
        if not self._enabled:
            return
        with self._lock:
            self._clear_interactive_line()
            self._step += 1
            timestamp = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
            print(
                f"[AIxSec {timestamp}] step {self._step}: {message}",
                file=self._stream,
                flush=True,
            )

    def start_batch(self, label: str, total: int) -> None:
        if not self._enabled:
            return
        with self._lock:
            self._clear_interactive_line()
            self._batch = {
                "label": label,
                "total": max(0, total),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "last_logged": 0,
                "finished": False,
            }
            if self._interactive():
                self._render_batch()
            else:
                self.emit(f"{label}: starting {total} item(s)")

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
                self.emit(
                    f"{self._batch['label']}: {completed}/{total} completed "
                    f"({self._batch['succeeded']} succeeded, {self._batch['failed']} failed/partial)"
                )

    def finish_batch(self, *, aborted: bool = False) -> None:
        if not self._enabled:
            return
        with self._lock:
            if self._batch is None:
                return
            completed = int(self._batch["completed"])
            total = int(self._batch["total"])
            if self._interactive():
                self._render_batch()
                print(file=self._stream, flush=True)
                if aborted:
                    print(
                        f"{self._batch['label']}: aborted at {completed}/{total}",
                        file=self._stream,
                        flush=True,
                    )
            state = "aborted" if aborted else "finished"
            if not self._interactive():
                self.emit(
                    f"{self._batch['label']}: {state} at {completed}/{total} "
                    f"({self._batch['succeeded']} succeeded, {self._batch['failed']} failed/partial)"
                )
            self._batch = None

    def activity(self, message: str) -> None:
        self.emit(message)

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
        width = shutil.get_terminal_size(fallback=(100, 24)).columns
        printable_width = max(1, width - 1)
        counts = f"{completed}/{total} ok={succeeded} fail={failed}"
        if len(counts) >= printable_width:
            compact = f"{completed}/{total} f={failed}"
            content = (
                compact
                if len(compact) <= printable_width
                else f"{completed}/{total}"[-printable_width:]
            )
        else:
            remaining = printable_width - len(counts) - 4
            if remaining >= 5:
                bar_width = max(4, remaining // 2)
                max_label = remaining - bar_width
                if len(label) <= max_label:
                    display_label = label
                elif max_label <= 3:
                    display_label = label[:max_label]
                else:
                    display_label = label[: max_label - 3] + "..."
                bar_width = printable_width - len(display_label) - len(counts) - 4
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

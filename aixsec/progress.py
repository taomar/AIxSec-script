from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import TextIO


class ProgressReporter:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream or sys.stderr
        self._step = 0

    def emit(self, message: str) -> None:
        self._step += 1
        timestamp = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
        print(
            f"[AIxSec {timestamp}] step {self._step}: {message}",
            file=self._stream,
            flush=True,
        )

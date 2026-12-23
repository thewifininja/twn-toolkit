"""Local distributed control-loop progress, independent of remote peer health."""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from pathlib import Path

DISTRIBUTED_PROGRESS_FILE = "distributed-progress.json"
DISTRIBUTED_PROGRESS_INTERVAL = 5
# Allow normal request timeouts, endpoint fallback, and retry pauses.
DISTRIBUTED_PROGRESS_MAX_AGE = 180


def write_distributed_progress(path: Path) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"pid": os.getpid(), "monotonic": time.monotonic()}, stream)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def distributed_progress_state(path: Path, pid: int) -> str:
    """Return progress for the current process, or unknown for a mixed-version start."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        stamp = payload["monotonic"]
        if type(payload["pid"]) is not int or payload["pid"] != pid or type(stamp) not in (int, float):
            return "unknown"
        age = time.monotonic() - stamp
        if not math.isfinite(age) or age < 0:
            return "unknown"
        return "stale" if age > DISTRIBUTED_PROGRESS_MAX_AGE else "fresh"
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return "unknown"

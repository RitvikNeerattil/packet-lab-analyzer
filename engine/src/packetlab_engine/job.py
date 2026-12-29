"""One parser job, in a program image of its own. Started by server.py, never by hand.

    python -I -m packetlab_engine.job CPU_SECONDS MEMORY_BYTES MAX_PACKETS

Descriptor 3 is the capture (read-only) and descriptor 4 the output pipe. The output is
one JSON object per line: any number of `progress`, then one `result` or `error`.
Exit status 0 means that a result was written and REPORTED that an error line was. Python
itself exits with 1 when something fails before that, for example the sandbox.
"""

import json
import os
import sys
from typing import BinaryIO

from .analyze import analyze
from .detectors import default_detectors
from .model import Limits
from .reader import CaptureError
from .sandbox import lock_down
from .server import CAPTURE_FD, OUTPUT_FD, REPORTED


def emit(message: dict[str, object]) -> None:
    line = json.dumps(message, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    view = memoryview(line)
    while view:
        view = view[os.write(OUTPUT_FD, view) :]


def _run(stream: BinaryIO, limits: Limits) -> str | None:
    """Return an error code. Kept apart so that its memory is free before reporting."""
    size = max(1, os.fstat(CAPTURE_FD).st_size)

    def progress(packets: int) -> None:
        percent = min(100, 100 * os.lseek(CAPTURE_FD, 0, os.SEEK_CUR) // size)
        emit({"event": "progress", "packets": packets, "percent": percent})

    try:
        result = analyze(stream, default_detectors(limits), limits, progress)
        emit({"event": "result", "result": result.to_dict()})
    except CaptureError as exc:
        return exc.code
    except MemoryError:
        return "PARSER_OOM"
    except Exception:
        return "INTERNAL_ERROR"
    return None


def main() -> None:
    cpu_seconds, memory_bytes, max_packets = map(int, sys.argv[1:])
    lock_down(cpu_seconds, memory_bytes)
    code = _run(os.fdopen(CAPTURE_FD, "rb", closefd=False), Limits(max_packets=max_packets))
    if code:
        emit({"event": "error", "code": code})
    os._exit(REPORTED if code else 0)


if __name__ == "__main__":
    main()

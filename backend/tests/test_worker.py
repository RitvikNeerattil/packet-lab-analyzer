import socket
import sys
import time

import pytest
from test_explain import WITH_FINDINGS

from packetlab_backend import worker
from packetlab_backend.result import Result

pytestmark = [
    pytest.mark.linux,
    pytest.mark.skipif(sys.platform != "linux", reason="Unix socketpair"),
]
RESULT = WITH_FINDINGS[0]
BODY = b'{"event":"result","result":' + RESULT.model_dump_json().encode() + b"}\n"
END = b'{"event":"end","code":null}\n'


def reply(data: bytes, progress: list[int] | None = None) -> Result | str:
    client, server = socket.socketpair()
    with client, server:
        server.sendall(data)
        server.shutdown(socket.SHUT_WR)
        return worker.receive(
            client, time.monotonic() + 1, ([] if progress is None else progress).append
        )


@pytest.mark.parametrize(
    "data",
    [
        BODY + END + b'{"event":"end","code":"PARSE_TIMEOUT"}\n',
        BODY + END + b"x",
        BODY + END + b"\n",
        BODY + BODY + END,
        BODY + b'{"event":"end","code":1,"code":null}\n',
        BODY + b'{"event":"end"}\n',
        b"\xff\n" + BODY + END,
        b'{"event":"result","result":{}}\n' + END,
        b'{"event":"error","code":"PARSER_OOM"}\n' + BODY + END,
    ],
    ids=[
        "forged-end",
        "trailing-byte",
        "trailing-line",
        "two-results",
        "duplicate-code",
        "missing-code",
        "invalid-utf8",
        "invalid-schema",
        "mixed-outcome",
    ],
)
def test_reject(data: bytes) -> None:
    with pytest.raises(ValueError):
        reply(data)


def test_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker, "MAX_LINE", 40)
    with pytest.raises(ValueError):
        reply(b" " * 41)
    monkeypatch.setattr(worker, "MAX_TOTAL", 64)
    with pytest.raises(ValueError):
        reply(b'{"event":"progress"}\n' * 4 + END)


def test_slow() -> None:
    client, server = socket.socketpair()
    with client, server, pytest.raises(TimeoutError):
        server.sendall(BODY + END)
        worker.receive(client, time.monotonic() + 0.05, lambda p: None)


def test_codes() -> None:
    assert reply(BODY) == "INTERNAL_ERROR"
    assert reply(b"") == "PARSER_UNAVAILABLE"
    assert reply(b'{"event":"error","code":"UNKNOWN"}\n' + END) == "INTERNAL_ERROR"
    assert reply(b'{"event":"error","code":"INVALID_PCAP_FORMAT"}\n' + END) == "CORRUPT_CAPTURE"
    assert reply(BODY + b'{"event":"end","code":"PARSER_OOM"}\n') == "PARSER_OOM"


def test_progress() -> None:
    seen: list[int] = []
    events = b"".join(
        b'{"event":"progress","percent":' + p + b"}\n"
        for p in (b"true", b"20", b"20", b"10", b"101", b"100")
    )
    assert reply(events + BODY + b"\n" + END, seen) == RESULT
    assert seen == [20, 100]

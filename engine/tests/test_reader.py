from io import BytesIO
from struct import pack

import pytest

from packetlab_engine.model import Limits
from packetlab_engine.reader import CaptureError, Frame, Reader, UnsupportedLinkType


def header(endian: str = "<", nano: bool = True, link: int = 1) -> bytes:
    return pack(endian + "IHHIIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)


def record(data: bytes, ts: int = 17, endian: str = "<") -> bytes:
    return pack(endian + "IIII", 1, ts, len(data), 64) + data


@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("nano", [True, False])
def test_classic(endian: str, nano: bool) -> None:
    rec = record(b"abc", 17, endian)
    file = BytesIO(header(endian, nano) + rec + rec[:-1])
    assert list(Reader(file)) == [Frame(b"abc", 1_000_000_000 + (17 if nano else 17000), 64)]
    assert not file.closed


def block(kind: int, body: bytes, e: str = "<") -> bytes:
    n = len(body) + 12
    return pack(e + "II", kind, n) + body + pack(e + "I", n)


def section(e: str = "<", link: int = 1) -> bytes:
    return block(0x0A0D0D0A, pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1), e) + block(
        1, pack(e + "HHIHHB3xHHq", link, 0, 0, 9, 1, 9, 14, 8, 2), e
    )


@pytest.mark.parametrize("e", ["<", ">"])
def test_ng(e: str) -> None:
    epb = block(6, pack(e + "5I", 0, 1, 7, 3, 44) + b"abc\0", e)
    simple = block(3, pack(e + "I", 4) + b"defg", e)
    old = block(2, pack(e + "HH4I", 0, 0, 0, 7, 4, 60) + b"test", e)
    whole = section(e) + block(10, b"skip", e) + epb + simple + old
    for tail, cut in ((b"", False), (epb[:-1], True), (epb[:6], True), (epb[:2], True)):
        reader = Reader(BytesIO(whole + tail))
        assert len(list(reader)) == 3
        assert reader.cut_short == cut
    stream = whole + epb[:-1]
    assert list(Reader(BytesIO(stream))) == [
        Frame(b"abc", 6294967303, 44),
        Frame(b"defg", 6294967303, 4),
        Frame(b"test", 2000000007, 60),
    ]


@pytest.mark.parametrize("raw", [header(link=101), section(link=101)])
def test_link(raw: bytes) -> None:
    with pytest.raises(UnsupportedLinkType):
        list(Reader(BytesIO(raw)))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"nope",
        header()[:10],
        section()[:14],
        section()[:-1] + b"x",
        section() + block(6, b""),
        section() + block(6, pack("<5I", 1, 0, 0, 0, 0)),
        section() + pack("<II", 6, 0xFFFFFFFC),
        header() + record(b"1234"),
        section() + block(6, pack("<5I", 0, 0, 0, 4, 4) + b"1234"),
    ],
)
def test_bad_input(raw: bytes) -> None:
    with pytest.raises(CaptureError):
        list(Reader(BytesIO(raw), Limits(max_frame_bytes=3)))


@pytest.mark.parametrize("extra", [b"", record(b"a")[:-1], record(b"a")])
def test_probe(extra: bytes) -> None:
    reader = Reader(BytesIO(header() + record(b"a") + extra), Limits(max_packets=1))
    assert len(list(reader)) == 1
    assert reader.packets_truncated == (len(extra) == 17)
    assert reader.cut_short == (len(extra) == 16)


def test_exact_frame_limit() -> None:
    data = bytes(Limits().max_frame_bytes)
    assert list(Reader(BytesIO(header() + record(data)))) == [Frame(data, 1000000017, 64)]


def test_only_the_first_section_header_must_be_whole() -> None:
    one = section() + block(6, pack("<5I", 0, 0, 0, 1, 1) + b"a\0\0\0")
    for cut in range(1, 28):
        reader = Reader(BytesIO(one + one[:cut]))
        assert len(list(reader)) == 1
        assert reader.cut_short
        with pytest.raises(CaptureError):
            list(Reader(BytesIO(one[:cut])))


def test_ng_resolution_and_section_reset() -> None:
    streams = []
    for endian, option in (("<", b""), (">", pack(">HHB3x", 9, 1, 0x8A))):
        shb = section(endian)[:28]
        idb = block(1, pack(endian + "HHI", 1, 0, 1024) + option, endian)
        packet = block(6, pack(endian + "5I", 0, 0, 512, 0, 0), endian)
        streams.append(shb + idb + packet)
    assert [f.ts_ns for f in Reader(BytesIO(b"".join(streams)))] == [512000, 500000000]

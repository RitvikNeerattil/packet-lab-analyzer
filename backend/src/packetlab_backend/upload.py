from collections.abc import AsyncIterator
from pathlib import Path
from typing import IO

from fastapi import HTTPException, Request
from multipart import MultipartError, MultipartSegment, PushMultipartParser, parse_options_header

MAGIC = {bytes.fromhex(x) for x in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")}


async def parts(request: Request, limit: int) -> AsyncIterator[bytes | bytearray]:
    header = request.headers.get("content-type", "")
    if len(header) > 1024:
        raise HTTPException(400)
    try:
        kind, options = parse_options_header(header)
        boundary = options.get("boundary", "")
        if kind != "multipart/form-data" or not 1 <= len(boundary) <= 70 or not boundary.isascii():
            raise HTTPException(400)
        parser = PushMultipartParser(boundary, max_segment_count=1, strict=True)
        seen = False
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > limit + 65536:
                raise HTTPException(413)
            for start in range(0, len(chunk), 65536):
                for event in parser.parse(chunk[start : start + 65536]):
                    if isinstance(event, MultipartSegment):
                        if event.name != "file":
                            raise HTTPException(400)
                        seen = True
                    elif event is not None:
                        yield event
        parser.close()
        if not seen:
            raise HTTPException(400)
    except (MultipartError, ValueError) as exc:
        raise HTTPException(400) from exc


async def demo_parts(path: Path) -> AsyncIterator[bytes]:
    with path.open("rb") as source:
        while chunk := source.read(65536):
            yield chunk


async def write_upload(out: IO[bytes], chunks: AsyncIterator[bytes | bytearray], limit: int) -> int:
    size = 0
    magic = bytearray()
    async for data in chunks:
        size += len(data)
        if size > limit:
            raise HTTPException(413)
        magic.extend(data[: 4 - len(magic)])
        # Local volume writes are synchronous and bounded to 64 KiB per chunk.
        out.write(data)
    if bytes(magic) not in MAGIC:
        raise HTTPException(415)
    return size

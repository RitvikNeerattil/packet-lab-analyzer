"""Run with uv run python tools/bench_engine.py. Measure core only, excluding generation."""

from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import perf_counter

from packetlab_engine.analyze import analyze


def main() -> None:
    frame = bytes.fromhex(
        "00005e00530200005e0053010800"
        "450000280001000040060000c0000201c6336402"
        "c00101bb00000001000000005010100000000000"
    )
    with TemporaryDirectory() as folder:
        path = Path(folder) / "synthetic.pcap"
        with path.open("wb") as stream:
            stream.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for i in range(100_000):
                stream.write(pack("<IIII", i // 1000, i % 1000 * 1000, len(frame), len(frame)))
                stream.write(frame)
        with path.open("rb") as stream:
            start = perf_counter()
            result = analyze(stream, detectors=[])
            elapsed = perf_counter() - start
        count = result.stats.all.packets
        print(f"{count:,} TCP in {elapsed:.3f}s, {count / elapsed:,.0f} packets/s (core)")


if __name__ == "__main__":
    main()

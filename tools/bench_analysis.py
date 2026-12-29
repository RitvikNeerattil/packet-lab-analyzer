"""Time a whole analysis, detectors included, on a mix of the synthetic scenarios.

uv run python tools/bench_analysis.py [PACKETS]
"""

import sys
from collections.abc import Iterator
from dataclasses import replace
from itertools import count, islice
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

import packetlab_testgen.scenarios  # noqa: F401  (registers them)
from packetlab_engine.analyze import analyze
from packetlab_testgen.capture import Frame
from packetlab_testgen.registry import SCENARIOS, generate

RUNS = 5


def frames() -> Iterator[Frame]:
    """Benign and mixed scenarios one after the other, with new random values each time."""
    chosen = [s for name, s in SCENARIOS.items() if name.startswith(("BEN", "MIX"))]
    now = 10**18
    for seed in count():
        part = generate(chosen[seed % len(chosen)], seed).frames
        first, last = min(f.ts_ns for f in part), max(f.ts_ns for f in part)
        yield from (replace(f, ts_ns=f.ts_ns - first + now) for f in part)
        now += last - first + 1000


def main() -> None:
    packets = int(sys.argv[1]) if len(sys.argv) > 1 else 100_000
    capture = generate(next(iter(SCENARIOS.values())), 0)
    capture.frames = list(islice(frames(), packets))
    times = []
    with TemporaryDirectory() as folder:
        path = Path(folder) / "synthetic.pcap"
        capture.write_pcap(path, nano=False)
        size = path.stat().st_size
        for _ in range(RUNS):
            with path.open("rb") as stream:
                start = perf_counter()
                result = analyze(stream)
                times.append(perf_counter() - start)
    print(
        f"{packets:,} packets, {size / 1e6:.1f} MB, {len(result.findings)} findings: "
        f"median {median(times):.2f} s of {RUNS} runs ({min(times):.2f} to {max(times):.2f})"
    )


if __name__ == "__main__":
    main()

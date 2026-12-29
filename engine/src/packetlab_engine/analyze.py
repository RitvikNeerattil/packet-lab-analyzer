"""Public single-pass entry point for the CLI and parser."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import import_module
from typing import BinaryIO

from .decode import DEFAULTS, MirrorGuard, decode
from .model import CaptureWindow, Detector, Finding, Limits, Severity
from .reader import NS, Reader
from .stats import Stats


@dataclass(slots=True)
class Result:
    stats: Stats
    packets_truncated: bool
    warnings: list[str]
    findings: list[Finding]

    def to_dict(self) -> dict[str, object]:
        out = self.stats.serialize(self.findings, self.packets_truncated)
        out["warnings"] = self.warnings
        out["findings"] = [
            {
                "type": f.type.value,
                "key": f.key,
                "severity": f.severity.value,
                "title": f.title,
                "first_ts": f.first_ts_ns / NS,
                "last_ts": f.last_ts_ns / NS,
                "count": f.count,
                "evidence_truncated": f.evidence_truncated,
                "evidence": dict(f.evidence),
            }
            for f in self.findings[:200]
        ]
        return out


def _defaults(limits: Limits) -> list[Detector]:
    try:
        module = import_module("packetlab_engine.detectors")
    except ModuleNotFoundError as exc:
        if exc.name != "packetlab_engine.detectors":
            raise
        return []
    return list(module.default_detectors(limits))


def analyze(
    file: BinaryIO,
    detectors: Sequence[Detector] | None = None,
    limits: Limits = DEFAULTS,
    progress: Callable[[int], None] | None = None,
) -> Result:
    """Report processed packet counts every 10,000 records and on completion."""
    active = _defaults(limits) if detectors is None else detectors
    reader = Reader(file, limits)
    stats = Stats(limits)
    guard = MirrorGuard(limits)
    for i, frame in enumerate(reader, 1):
        pkt = decode(frame.data, i, stats.timestamp(frame.ts_ns), frame.wire_len, limits)
        stats.add(pkt)
        guard.observe(pkt)
        for detector in active:
            detector.on_packet(pkt)
        if progress and i % 10000 == 0:
            progress(i)
    if progress and (not stats.all.packets or stats.all.packets % 10000):
        progress(stats.all.packets)
    window = CaptureWindow(stats.all.start, stats.all.end)
    findings = []
    warnings = stats.warnings | guard.warnings
    if reader.cut_short:
        warnings.add("CAPTURE_CUT_SHORT")
    for detector in active:
        findings.extend(detector.finish(window))
        warnings.update(detector.warnings)
    rank = {s: i for i, s in enumerate(Severity)}
    findings.sort(key=lambda f: (rank[f.severity], f.type, f.key))
    return Result(stats, reader.packets_truncated, sorted(warnings), findings)

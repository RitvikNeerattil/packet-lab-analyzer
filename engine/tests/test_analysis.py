import json
import sys
from io import BytesIO
from pathlib import Path
from struct import pack

import pytest

from packetlab_engine.__main__ import main
from packetlab_engine.analyze import analyze
from packetlab_engine.model import CaptureWindow, Finding, FindingType, Limits, Packet, Severity

HEADER = pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)


def record(ts: int, host: int = 1, reverse: bool = False) -> bytes:
    a = bytes((192, 0, 2, host))
    b = bytes((198, 51, 100, 2))
    endpoints = b + a if reverse else a + b
    ports = (443, 50000) if reverse else (50000, 443)
    frame = (
        bytes.fromhex("00005e00530200005e0053010800450000280001000040060000")
        + endpoints
        + pack("!HH", *ports)
        + bytes.fromhex("00000001000000005010100000000000")
    )
    return pack("<IIII", *divmod(ts, 10**9), len(frame), 100 + host) + frame


class Probe:
    def __init__(self) -> None:
        self.warnings: set[str] = set()
        self.seen: list[tuple[int, bool]] = []

    def on_packet(self, pkt: Packet) -> None:
        self.seen.append((pkt.ts_ns, pkt.is_mirror_duplicate))

    def finish(self, window: CaptureWindow) -> list[Finding]:
        self.warnings.add("DETECTOR_INCOMPLETE:tcp_rst_storm")
        return [
            Finding(
                FindingType.TCP_RST_STORM,
                str(i),
                Severity.LOW if i == 0 else Severity.HIGH,
                "Test",
                window.start_ns if i else window.end_ns,
                window.end_ns,
                1,
            )
            for i in range(201)
        ]


def test_reconciliation() -> None:
    probe = Probe()
    progress: list[int] = []
    data = (
        HEADER
        + record(10)
        + record(9)
        + record(100000010, reverse=True)
        + record(12000000010)
        + record(0)
    )
    result = analyze(BytesIO(data), [probe], Limits(max_packets=4), progress.append)
    out = json.loads(json.dumps(result.to_dict()))
    assert probe.seen == [(10, False), (10, True), (100000010, False), (12000000010, False)]
    assert progress == [4] and result.packets_truncated
    assert out["warnings"] == ["DETECTOR_INCOMPLETE:tcp_rst_storm"]
    assert len(result.findings) == 201 and len(out["findings"]) == 200
    assert [row["key"] for row in out["findings"][:3]] == ["1", "10", "100"]
    assert out["truncation"]["total_findings"] == 201 and out["truncation"]["findings_truncated"]
    assert out["summary"] == {
        "packets_parsed": 4,
        "packets_truncated": True,
        "total_wire_bytes": 404,
        "duration_s": 12,
        "first_ts": 1e-8,
        "last_ts": 12.00000001,
        "link_types": ["Ethernet"],
        "out_of_order_timestamps": 1,
        "finding_counts_by_severity": {"high": 200, "medium": 0, "low": 1},
    }
    buckets = out["timeline_buckets"]
    assert len(buckets) == 61 and buckets[0]["packets"] == 3 and buckets[-1]["packets"] == 1
    assert buckets[0]["anomaly_events"] == 200 and buckets[-1]["anomaly_events"] == 0
    assert sum(b["bytes"] for b in buckets) == 404
    for protocol in out["protocols"]:
        assert protocol["bytes"] == 404 and protocol["percent_packets"] == 100
    assert sum(t["tx_bytes"] for t in out["talkers"]) == 404
    assert sum(t["rx_bytes"] for t in out["talkers"]) == 404
    (flow,) = out["conversations"]
    assert (
        flow["total_bytes"] == 404 and flow["bytes_a_to_b"] == 303 and flow["packets_b_to_a"] == 1
    )


def test_a_capture_that_ends_mid_record_says_so() -> None:
    data = HEADER + record(1) + record(2)
    assert analyze(BytesIO(data), []).warnings == []
    for missing in (1, 53, 60, 69):
        result = analyze(BytesIO(data[:-missing]), [])
        assert result.stats.all.packets == 1
        assert result.warnings == ["CAPTURE_CUT_SHORT"]


def test_caps_and_overflow() -> None:
    data = HEADER + b"".join(record(i, i) for i in range(1, 103)) + record(103, 1)
    out = json.loads(json.dumps(analyze(BytesIO(data), []).to_dict()))
    assert len(out["talkers"]) == 50 and len(out["conversations"]) == 100
    assert out["truncation"]["total_talkers"] == 103 and out["truncation"]["talkers_truncated"]
    assert out["truncation"]["total_conversations"] == 102
    assert out["conversations"][0]["src_ip"] == "192.0.2.1"
    result = analyze(BytesIO(data), [], Limits(max_hosts=2, max_conversations=1))
    assert result.warnings == ["STATS_INCOMPLETE:conversations", "STATS_INCOMPLETE:talkers"]
    assert len(result.stats.hosts) == 2 and len(result.stats.flows) == 1
    assert result.stats.hosts["192.0.2.1"].sent == 2
    assert result.stats.hosts["198.51.100.2"].received == 103
    assert next(iter(result.stats.flows.values())).total == 202


def test_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "synthetic.pcap"
    monkeypatch.setattr(sys, "argv", ["packetlab-engine", "analyze", str(path), "--pretty"])
    assert main() == 1
    path.write_bytes(b"bad")
    assert main() == 2
    path.write_bytes(HEADER[:8])
    assert main() == 2
    path.write_bytes(HEADER[:-4] + pack("<I", 101))
    assert main() == 3
    path.write_bytes(HEADER)
    assert main() == 0
    response = capsys.readouterr()
    assert json.loads(response.out)["summary"]["packets_parsed"] == 0
    assert "INVALID_PCAP_FORMAT" in response.err
    assert "UNSUPPORTED_LINK_TYPE" in response.err and "CORRUPT_CAPTURE" in response.err

"""The strict schema must accept everything the engine produces, and nothing around it."""

import io
import json
import tempfile
from pathlib import Path
from struct import pack
from typing import Any

import pytest
from pydantic import ValidationError

import packetlab_testgen.scenarios  # noqa: F401  (registers the catalogue)
from packetlab_backend.result import Result
from packetlab_engine.analyze import analyze
from packetlab_testgen.registry import SCENARIOS, generate, instance_seed


def engine_result(name: str) -> dict[str, Any]:
    capture = generate(SCENARIOS[name], instance_seed("dev", name, 0))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "capture"
        capture.write_pcap(path, nano=SCENARIOS[name].nano)
        with path.open("rb") as stream:
            data: dict[str, Any] = json.loads(json.dumps(analyze(stream).to_dict()))
            return data


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_scenario_is_accepted_unchanged(name: str) -> None:
    data = engine_result(name)
    accepted = Result.model_validate_json(json.dumps(data))
    assert accepted.model_dump(mode="json") == data
    assert Result.model_validate(data) == accepted


def block(kind: int, body: bytes) -> bytes:
    size = len(body) + 12
    return pack("<II", kind, size) + body + pack("<I", size)


def pcapng(offset: int, resolution: int, ticks: list[int]) -> bytes:
    """One Ethernet interface with a shifted clock, and an empty frame at each tick."""
    options = pack("<HHB3x", 9, 1, resolution) + pack("<HHq", 14, 8, offset) + pack("<HH", 0, 0)
    frame = bytes.fromhex("00005e00530100005e00530288b5") + bytes(46)
    out = block(0x0A0D0D0A, pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, pack("<HHI", 1, 0, 65535) + options)
    for tick in ticks:
        head = pack("<IIIII", 0, tick >> 32, tick & 0xFFFFFFFF, len(frame), len(frame))
        out += block(6, head + frame)
    return out


@pytest.mark.parametrize("offset", [-1, 2**54, -(2**63), 2**63 - 1])
@pytest.mark.parametrize("resolution", [0, 9])
def test_every_clock_a_capture_can_have_is_accepted(offset: int, resolution: int) -> None:
    capture = pcapng(offset, resolution, [0, 2**64 - 1])
    data = json.loads(json.dumps(analyze(io.BytesIO(capture)).to_dict()))
    assert data["summary"]["packets_parsed"] == 2
    assert data["summary"]["first_ts"] == float(offset)
    assert Result.model_validate_json(json.dumps(data)).model_dump(mode="json") == data


def refuse(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Result.model_validate(data)


@pytest.mark.parametrize(
    "path", ["9999.0000", "0", "010", "4096", "10.0", "10.20.30", "10.", "", "Untagged", "\u0661"]
)
def test_malformed_vlan_paths_are_refused(path: str) -> None:
    name = next(n for n in sorted(SCENARIOS) if n.startswith("ARPDUP-POS"))
    data = engine_result(name)
    evidence = data["findings"][0]["evidence"]
    for good in ("untagged", "1", "4095", "4095.10"):
        evidence["vlan_contexts"] = [good]
        Result.model_validate(data)
    evidence["vlan_contexts"] = [path]
    refuse(data)


def test_unknown_fields_wrong_keys_and_long_lists_are_refused() -> None:
    data = engine_result(next(n for n in sorted(SCENARIOS) if n.startswith("ARPDUP-POS")))
    finding = data["findings"][0]
    refuse(data | {"extra": 1})
    refuse(data | {"findings": [finding | {"key": "192.0.2.250"}]})
    refuse(data | {"findings": [finding | {"title": "two\nlines"}]})
    refuse(data | {"findings": [finding] * 201})
    refuse(data | {"findings": [finding | {"type": "unknown"}]})
    refuse(data | {"summary": data["summary"] | {"packets_parsed": -1}})
    refuse(data | {"summary": data["summary"] | {"duration_s": -1.0}})
    refuse(data | {"summary": data["summary"] | {"first_ts": float("nan")}})

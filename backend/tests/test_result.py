"""The strict schema must accept everything the engine produces, and nothing around it."""

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest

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

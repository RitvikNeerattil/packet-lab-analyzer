"""The catalogue must match the plan, use only reserved identifiers, and be exact."""

import re
from pathlib import Path

import pytest

import packetlab_testgen.scenarios  # noqa: F401  (registers everything)
from packetlab_testgen.audit import violations
from packetlab_testgen.registry import SCENARIOS, Kind, generate, instance_seed

PLAN = Path(__file__).parents[2] / "docs" / "TEST_PLAN.md"
ALL_TYPES = 11


def test_every_planned_scenario_exists_and_nothing_else() -> None:
    planned = re.findall(r"^#### `([A-Z0-9-]+)`$", PLAN.read_text(encoding="utf-8"), re.M)
    assert len(planned) == len(set(planned))
    assert set(SCENARIOS) == set(planned)


def test_every_type_has_three_positive_and_three_negative_scenarios() -> None:
    for kind in (Kind.POSITIVE, Kind.NEGATIVE):
        guards = [item.guards[0] for item in SCENARIOS.values() if item.kind is kind]
        assert len(set(guards)) == ALL_TYPES
        assert all(guards.count(name) >= 3 for name in guards)


@pytest.mark.parametrize("scenario_id", sorted(SCENARIOS))
def test_scenario_is_clean_deterministic_and_representable(scenario_id: str) -> None:
    item = SCENARIOS[scenario_id]
    seed = instance_seed("dev", scenario_id, 0)
    capture = generate(item, seed)
    again = generate(item, seed)
    assert (capture.frames, capture.expected) == (again.frames, again.expected)
    assert violations(frame.data for frame in capture.frames) == []
    if not item.nano:
        assert all(frame.ts_ns % 1000 == 0 for frame in capture.frames)
    assert len(capture.frames) <= 2000

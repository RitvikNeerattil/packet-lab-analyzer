"""Scenario registry. A scenario plus a seed always yields the same bytes."""

import hashlib
import random
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from packetlab_testgen.capture import Capture


class Kind(StrEnum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    MIXED = "mixed"
    BENIGN = "benign"


type Builder = Callable[[Capture], None]


@dataclass(frozen=True, slots=True)
class Scenario:
    id: str
    kind: Kind
    guards: tuple[str, ...]
    """Finding types this scenario exists to test, for or against."""
    build: Builder
    nano: bool = False
    """Has a boundary that microsecond timestamps cannot express."""


SCENARIOS: dict[str, Scenario] = {}


def scenario(id: str, kind: Kind, *guards: str, nano: bool = False) -> Callable[[Builder], Builder]:
    def register(build: Builder) -> Builder:
        if id in SCENARIOS:
            raise ValueError(f"duplicate scenario id: {id}")
        SCENARIOS[id] = Scenario(id, kind, guards, build, nano)
        return build

    return register


MASTER_SEEDS = {"dev": 20261229, "held-out": 71830264}
INSTANCES = {"dev": 3, "held-out": 5}


def instance_seed(split: str, scenario_id: str, index: int) -> str:
    """Seed derivation from TEST_PLAN 1.1."""
    text = f"{MASTER_SEEDS[split]}:{split}:{scenario_id}:{index}"
    return hashlib.sha256(text.encode()).hexdigest()


def generate(item: Scenario, seed: str) -> Capture:
    """Build one instance and check that its labels agree with its declared kind."""
    capture = Capture(random.Random(seed))
    item.build(capture)
    labelled = {finding_type for finding_type, _key in capture.expected}
    if item.kind in (Kind.POSITIVE, Kind.MIXED) and not set(item.guards) <= labelled:
        raise ValueError(f"{item.id}: missing label for {set(item.guards) - labelled}")
    if item.kind is Kind.NEGATIVE and set(item.guards) & labelled:
        raise ValueError(f"{item.id}: negative scenario labels its own guarded type")
    if item.kind is Kind.BENIGN and labelled:
        raise ValueError(f"{item.id}: benign scenario has labels")
    return capture

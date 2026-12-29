"""Scenario registry. A scenario plus a seed always yields the same bytes."""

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


SCENARIOS: dict[str, Scenario] = {}


def scenario(id: str, kind: Kind, *guards: str) -> Callable[[Builder], Builder]:
    def register(build: Builder) -> Builder:
        if id in SCENARIOS:
            raise ValueError(f"duplicate scenario id: {id}")
        SCENARIOS[id] = Scenario(id, kind, guards, build)
        return build

    return register


def generate(item: Scenario, seed: str) -> Capture:
    """Build one instance and check that its labels agree with its declared kind."""
    capture = Capture(random.Random(f"{item.id}/{seed}"))
    item.build(capture)
    labelled = {finding_type for finding_type, _key in capture.expected}
    if item.kind in (Kind.POSITIVE, Kind.MIXED) and not set(item.guards) <= labelled:
        raise ValueError(f"{item.id}: missing label for {set(item.guards) - labelled}")
    if item.kind is Kind.NEGATIVE and set(item.guards) & labelled:
        raise ValueError(f"{item.id}: negative scenario labels its own guarded type")
    if item.kind is Kind.BENIGN and labelled:
        raise ValueError(f"{item.id}: benign scenario has labels")
    return capture

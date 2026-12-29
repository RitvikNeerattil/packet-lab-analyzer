"""Exact-match scoring on (type, key) pairs, as defined in SPEC section 10."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from packetlab_testgen.capture import Label


@dataclass(frozen=True, slots=True)
class Counts:
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float | None:
        """None when nothing was predicted: there is no precision to report."""
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        """None when nothing was expected."""
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> float | None:
        """None when nothing was expected and nothing predicted."""
        total = 2 * self.tp + self.fp + self.fn
        return 2 * self.tp / total if total else None


@dataclass(slots=True)
class Scoreboard:
    tp: Counter[str] = field(default_factory=Counter)
    fp: Counter[str] = field(default_factory=Counter)
    fn: Counter[str] = field(default_factory=Counter)
    captures: int = 0

    def add(self, expected: Iterable[Label], predicted: Iterable[Label]) -> None:
        want = set(expected)
        got = list(predicted)
        if len(got) != len(set(got)):
            raise ValueError("a (type, key) pair was reported more than once")
        have = set(got)
        self.captures += 1
        self.tp.update(kind for kind, _ in want & have)
        self.fp.update(kind for kind, _ in have - want)
        self.fn.update(kind for kind, _ in want - have)

    def of(self, finding_type: str) -> Counts:
        return Counts(self.tp[finding_type], self.fp[finding_type], self.fn[finding_type])

    def micro(self) -> Counts:
        return Counts(self.tp.total(), self.fp.total(), self.fn.total())

    def types(self) -> list[str]:
        return sorted(self.tp.keys() | self.fp.keys() | self.fn.keys())

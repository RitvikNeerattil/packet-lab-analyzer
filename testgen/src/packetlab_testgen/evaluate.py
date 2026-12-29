"""Run the engine over a split and score it. See docs/TEST_PLAN.md section 1.

python -m packetlab_testgen.evaluate --split held-out --out reports/accuracy
"""

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

import packetlab_testgen.scenarios  # noqa: F401  (registers the catalogue)
from packetlab_engine.model import FindingType
from packetlab_testgen.capture import Label
from packetlab_testgen.registry import INSTANCES, SCENARIOS, generate, instance_seed
from packetlab_testgen.score import Counts, Scoreboard

type Predictor = Callable[[BinaryIO], tuple[list[Label], list[str]]]


@dataclass(frozen=True, slots=True)
class Outcome:
    scenario: str
    index: int
    container: str
    packets: int
    expected: frozenset[Label]
    predicted: tuple[Label, ...]
    warnings: tuple[str, ...]


def engine(stream: BinaryIO) -> tuple[list[Label], list[str]]:
    from packetlab_engine.analyze import analyze

    result = analyze(stream)
    return [(f.type.value, f.key) for f in result.findings], result.warnings


def run_one(scenario_id: str, split: str, index: int) -> Outcome:
    item = SCENARIOS[scenario_id]
    capture = generate(item, instance_seed(split, scenario_id, index))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "capture"
        if index % 2:
            container = "pcapng"
            capture.write_pcapng(path)
        else:
            container = "pcap-ns" if item.nano else "pcap-us"
            capture.write_pcap(path, nano=item.nano)
        with path.open("rb") as stream:
            predicted, warnings = engine(stream)
    return Outcome(
        scenario_id,
        index,
        container,
        len(capture.frames),
        frozenset(capture.expected),
        tuple(predicted),
        tuple(warnings),
    )


def run_split(split: str, workers: int | None = None) -> list[Outcome]:
    jobs = [(name, split, i) for name in SCENARIOS for i in range(INSTANCES[split])]
    count = workers or max(1, min(8, (os.cpu_count() or 2) - 1))
    with ProcessPoolExecutor(count) as pool:
        return list(pool.map(run_one, *zip(*jobs, strict=True), chunksize=8))


def score(outcomes: list[Outcome]) -> Scoreboard:
    board = Scoreboard()
    for outcome in outcomes:
        if outcome.warnings:
            raise ValueError(f"{outcome.scenario} hit a state limit: {outcome.warnings}")
        board.add(outcome.expected, outcome.predicted)
    return board


def mistakes(outcomes: list[Outcome]) -> list[dict[str, object]]:
    return [
        {
            "scenario": o.scenario,
            "instance": o.index,
            "false_positives": sorted(set(o.predicted) - o.expected),
            "false_negatives": sorted(o.expected - set(o.predicted)),
        }
        for o in outcomes
        if set(o.predicted) != o.expected
    ]


def _row(name: str, counts: Counts) -> dict[str, object]:
    return {
        "type": name,
        "tp": counts.tp,
        "fp": counts.fp,
        "fn": counts.fn,
        "precision": counts.precision,
        "recall": counts.recall,
        "f1": counts.f1,
    }


def report(split: str, outcomes: list[Outcome]) -> dict[str, Any]:
    board = score(outcomes)
    return {
        "split": split,
        "scenarios": len(SCENARIOS),
        "captures": board.captures,
        "captures_without_expected_findings": sum(not o.expected for o in outcomes),
        "packets": sum(o.packets for o in outcomes),
        "micro": _row("all", board.micro()),
        "per_type": [_row(name, board.of(name)) for name in sorted(FindingType)],
        "mistakes": mistakes(outcomes),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=sorted(INSTANCES), default="dev")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    data = report(args.split, run_split(args.split))
    text = json.dumps(data, indent=2)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / f"{args.split}.json").write_text(text + "\n", encoding="utf-8")
    print(text)
    unmeasured = any(row["precision"] is None for row in data["per_type"])
    return int(bool(data["mistakes"]) or unmeasured)


if __name__ == "__main__":
    sys.exit(main())

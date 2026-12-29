import json
from pathlib import Path

import pytest

from packetlab_engine.model import FindingType
from packetlab_testgen import evaluate
from packetlab_testgen.evaluate import Outcome, mistakes, report, run_one, run_split, score

ROOT = Path(__file__).parents[2]

REAL = frozenset({("tcp_zero_window", "a"), ("dns_failure", "b")})


def outcome(predicted: tuple[tuple[str, str], ...], warnings: tuple[str, ...] = ()) -> Outcome:
    return Outcome("X", 0, "pcap-us", 1, REAL, predicted, warnings)


def test_every_kind_of_mistake_lowers_a_score() -> None:
    right = tuple(sorted(REAL))
    assert mistakes([outcome(right)]) == []
    missed = score([outcome(right[:1])])
    assert (missed.micro().precision, missed.micro().recall) == (1.0, 0.5)
    assert missed.micro().f1 == pytest.approx(2 / 3)
    assert missed.of("tcp_zero_window").f1 == 0.0
    assert missed.of("arp_spoofing").f1 is None
    invented = score([outcome((*right, ("arp_spoofing", "c")))])
    assert invented.of("arp_spoofing").precision == 0.0
    assert invented.micro().recall == 1.0
    wrong_key = outcome((right[0], ("tcp_zero_window", "z")))
    counts = score([wrong_key]).of("tcp_zero_window")
    assert (counts.tp, counts.fp, counts.fn) == (0, 1, 1)
    assert mistakes([wrong_key])[0]["false_negatives"] == [("tcp_zero_window", "a")]


def test_a_repeated_finding_is_an_error() -> None:
    right = tuple(sorted(REAL))
    with pytest.raises(ValueError, match="more than once"):
        score([outcome((*right, right[0]))])


def test_state_limits_invalidate_a_measurement() -> None:
    with pytest.raises(ValueError, match="state limit"):
        score([outcome((), ("DETECTOR_INCOMPLETE:dns_failure",))])


@pytest.mark.parametrize("index", [0, 1])
def test_runs_the_real_engine_from_a_file(index: int) -> None:
    result = run_one("MIX-01", "dev", index)
    assert result.container == ("pcapng" if index else "pcap-us")
    assert set(result.predicted) == result.expected
    assert result.expected


def test_blind_engine_is_reported_as_blind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evaluate, "engine", lambda _stream: ([], []))
    data = report("dev", [run_one("MIX-01", "dev", 0)])
    assert data["micro"]["recall"] == 0.0  # type: ignore[index]
    assert data["micro"]["precision"] is None  # type: ignore[index]


def test_published_accuracy_is_what_the_engine_scores_now() -> None:
    """Recompute the held-out report. A changed score must change the published file."""
    data = json.loads(json.dumps(report("held-out", run_split("held-out"))))
    published = json.loads((ROOT / "docs/accuracy/held-out.json").read_text("utf-8"))
    assert data == published
    assert {row["type"] for row in data["per_type"]} == {t.value for t in FindingType}
    assert all(row["precision"] is not None for row in data["per_type"])

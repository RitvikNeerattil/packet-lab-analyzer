"""The committed demo captures are what the generator makes, and show what they promise."""

from pathlib import Path

import pytest

from packetlab_engine.analyze import analyze
from packetlab_testgen.audit import violations
from packetlab_testgen.demos import DEMOS, build, write

COMMITTED = Path(__file__).resolve().parents[2] / "demo" / "pcaps"
FINDINGS = {
    "slow-file-transfer": {"tcp_retransmission", "tcp_zero_window"},
    "arp-spoofing": {"arp_spoofing", "arp_duplicate_ip", "arp_gratuitous"},
    "vlan-mixup": {"vlan_mismatch", "vlan_double_tag", "vlan_reserved_id"},
    "switch-outage": {"snmp_trap", "tcp_rst_storm", "dns_failure"},
    "healthy-office": set[str](),
}
FINDINGS["bad-day"] = set().union(*FINDINGS.values())


def test_committed_files_are_up_to_date(tmp_path: Path) -> None:
    write(tmp_path)
    made = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    assert {path.name: path.read_bytes() for path in COMMITTED.iterdir()} == made


@pytest.mark.parametrize("name", DEMOS)
def test_each_demo_shows_what_it_promises(name: str) -> None:
    with (COMMITTED / f"{name}.pcap").open("rb") as stream:
        result = analyze(stream).to_dict()
    findings = result["findings"]
    assert isinstance(findings, list)
    assert {finding["type"] for finding in findings} == FINDINGS[name]
    assert len({finding["title"] for finding in findings}) == len(findings)
    assert result["warnings"] == []


@pytest.mark.parametrize("name", DEMOS)
def test_demos_hold_only_documentation_addresses(name: str) -> None:
    assert list(violations(frame.data for frame in build(name).frames)) == []


def test_the_busy_demo_has_every_finding_type() -> None:
    assert len(FINDINGS["bad-day"]) == 11

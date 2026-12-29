import pytest

from packetlab_engine.detectors.common import TITLES, title
from packetlab_engine.model import EvidenceValue, FindingType


def test_every_type_has_a_title() -> None:
    assert set(TITLES) == set(FindingType)


@pytest.mark.parametrize(
    "kind,key,evidence,expected",
    [
        (
            FindingType.TCP_RETRANSMISSION,
            "198.51.100.20:443>192.0.2.10:54321",
            {},
            "TCP retransmissions on 198.51.100.20:443 -> 192.0.2.10:54321",
        ),
        (
            FindingType.TCP_ZERO_WINDOW,
            "[2001:db8::1]:443>[2001:db8::2]:50000",
            {},
            "TCP zero window on [2001:db8::1]:443 -> [2001:db8::2]:50000",
        ),
        (
            FindingType.VLAN_DOUBLE_TAG,
            "100>200",
            {"outer_vid": 100, "inner_vid": 200},
            "Double VLAN tag, 100 outside 200",
        ),
        (
            FindingType.SNMP_TRAP,
            "192.0.2.1|linkDown",
            {"trap_id": "linkDown", "agent_ip": "192.0.2.1"},
            "SNMP trap linkDown from 192.0.2.1",
        ),
        (
            FindingType.DNS_FAILURE,
            "192.0.2.1|a|{key}.example.test|SERVFAIL",
            {"rcode": "SERVFAIL", "qname": "a|{key}.example.test", "client_ip": "192.0.2.1"},
            "DNS SERVFAIL for a|{key}.example.test from 192.0.2.1",
        ),
    ],
)
def test_titles_name_their_subject(
    kind: FindingType, key: str, evidence: dict[str, EvidenceValue], expected: str
) -> None:
    assert title(kind, key, evidence) == expected

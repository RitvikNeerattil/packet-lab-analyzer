import pytest

from packetlab_engine.model import EvidenceValue, Packet, Tcp, VlanTag, flow_key


def packet(**fields: object) -> Packet:
    return Packet(index=0, ts_ns=0, wire_len=60, **fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        ((), "untagged"),
        ((VlanTag(0x8100, 0),), "untagged"),
        ((VlanTag(0x8100, 10),), "10"),
        ((VlanTag(0x88A8, 100), VlanTag(0x8100, 10)), "100.10"),
        ((VlanTag(0x8100, 0), VlanTag(0x8100, 20)), "20"),
    ],
)
def test_vlan_context_is_path_of_nonzero_ids(tags: tuple[VlanTag, ...], expected: str) -> None:
    assert packet(vlan_tags=tags).vlan_context == expected


def test_flow_key_brackets_ipv6() -> None:
    v4 = packet(src_ip="192.0.2.10", src_port=54321, dst_ip="198.51.100.20", dst_port=443)
    v6 = packet(src_ip="2001:db8::1", src_port=54321, dst_ip="2001:db8::2", dst_port=443)
    assert flow_key(v4) == "192.0.2.10:54321>198.51.100.20:443"
    assert flow_key(v6) == "[2001:db8::1]:54321>[2001:db8::2]:443"


def test_flow_key_is_none_without_ports() -> None:
    assert flow_key(packet(src_ip="192.0.2.10", dst_ip="198.51.100.20")) is None


def test_tcp_flag_properties() -> None:
    rst_ack = Tcp(seq=1, ack=1, flags=0x14, window=0, checksum=0, payload_len=0)
    assert (rst_ack.rst, rst_ack.ack_set, rst_ack.syn, rst_ack.fin) == (True, True, False, False)


def test_evidence_type_rejects_byte_buffers() -> None:
    """Checked by mypy: strict mode fails on an ignore that is no longer needed."""
    raw: EvidenceValue = bytes(8)  # type: ignore[assignment]
    buffer: EvidenceValue = bytearray(8)  # type: ignore[assignment]
    view: EvidenceValue = memoryview(b"")  # type: ignore[assignment]
    allowed: list[EvidenceValue] = [["a"], [1], ("a",), (1,), {"a": 1}, None]
    assert all(not isinstance(value, str) for value in (raw, buffer, view, *allowed))

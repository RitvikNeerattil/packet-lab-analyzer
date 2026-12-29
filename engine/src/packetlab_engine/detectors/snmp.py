from dataclasses import dataclass, field

from packetlab_engine.model import CaptureWindow, Finding, FindingType, Limits, Packet

from .common import Family, Span, severity

TRAP = FindingType.SNMP_TRAP


@dataclass(slots=True)
class Trap(Span):
    versions: list[str] = field(default_factory=list)
    pdus: list[str] = field(default_factory=list)
    default: bool = False


class SNMP(Family):
    def __init__(self, limits: Limits):
        super().__init__(limits)
        self.traps: dict[tuple[str, str], Trap] = {}

    def on_packet(self, pkt: Packet) -> None:
        trap = pkt.snmp_trap
        if not trap or pkt.is_fragment or not pkt.is_udp or pkt.dst_port != 162 or not pkt.src_ip:
            return
        if (trap.version, trap.pdu_type) not in (
            ("v1", "Trap-PDU"),
            ("v2c", "SNMPv2-Trap"),
            ("v2c", "InformRequest"),
        ):
            return
        row = self.entry(self.traps, (pkt.src_ip, trap.trap_id), Trap, TRAP)
        if row:
            row.add(pkt.ts_ns)
            row.default |= trap.uses_default_community
            self.sample(row, row.versions, trap.version, TRAP)
            self.sample(row, row.pdus, trap.pdu_type, TRAP)

    def finish(self, window: CaptureWindow) -> list[Finding]:
        return self.collect(
            row.finding(
                TRAP,
                f"{ip}|{name}",
                severity(
                    name in ("linkDown", "authenticationFailure"),
                    name not in ("coldStart", "linkUp"),
                ),
                agent_ip=ip,
                trap_id=name,
                snmp_versions=row.versions,
                pdu_types=row.pdus,
                trap_count=row.count,
                uses_default_community=row.default,
            )
            for (ip, name), row in self.traps.items()
        )

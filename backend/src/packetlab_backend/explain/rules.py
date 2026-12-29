"""Explanations without an LLM. They only state what the evidence shows."""

from collections.abc import Sequence

from ..result import (
    DnsFailureFinding,
    DoubleTagFinding,
    DuplicateIpFinding,
    Finding,
    GratuitousArpFinding,
    ReservedVlanFinding,
    Result,
    RetransmissionFinding,
    RstStormFinding,
    SnmpTrapFinding,
    SpoofingFinding,
    VlanMismatchFinding,
    ZeroWindowFinding,
    endpoint,
)

LABELS = {
    "tcp_retransmission": "TCP retransmissions",
    "tcp_zero_window": "a stalled TCP receiver",
    "tcp_rst_storm": "a burst of TCP resets",
    "arp_duplicate_ip": "a duplicate IP address",
    "arp_gratuitous": "excessive ARP announcements",
    "arp_spoofing": "possible ARP spoofing",
    "vlan_double_tag": "double-tagged VLAN frames",
    "vlan_mismatch": "a device in more than one VLAN",
    "vlan_reserved_id": "a reserved VLAN id",
    "snmp_trap": "SNMP traps",
    "dns_failure": "failed DNS lookups",
}

DNS = {
    "NXDOMAIN": (
        "The server answered that the name does not exist.",
        [
            "Check the name for a typing error and for an unexpected search suffix.",
            "Look the name up at the zone's own name server. If it exists there, the server "
            "asked here holds old or different data.",
        ],
    ),
    "SERVFAIL": (
        "The server could not complete the lookup. That usually points at the server or at the "
        "name servers behind it, not at the client.",
        [
            "Repeat the lookup against another resolver to see whether only this one fails.",
            "Repeat it with checking disabled (dig +cd). If that works, DNSSEC validation is "
            "failing.",
            "Check that the server can reach its forwarders or the zone's name servers.",
        ],
    ),
    "REFUSED": (
        "The server declined to answer this client.",
        [
            "Check the server's access list: is this client's network allowed to use it?",
            "Check that the client is configured to use this server at all.",
        ],
    ),
    "TIMEOUT": (
        "No answer to the lookup was seen within the time limit.",
        [
            "Test that the server is reachable and answers other lookups.",
            "Check for a firewall that blocks port 53 in either direction.",
            "Check where the capture was taken. If replies take another path, they would be "
            "missing here although the client received them.",
        ],
    ),
}

TRAPS = {
    "coldStart": "The SNMP agent reports that it restarted and its configuration may have changed.",
    "warmStart": "The SNMP agent reports that it restarted with its configuration unchanged.",
    "linkDown": "The device reports that one of its interfaces went down.",
    "linkUp": "The device reports that one of its interfaces came up.",
    "authenticationFailure": "The device reports an SNMP request with wrong credentials.",
    "egpNeighborLoss": "The device reports that it lost an EGP routing neighbour.",
    "unknown": "The trap could not be identified.",
}
RESTART_STEP = (
    "Check the device's uptime and log to see whether the whole device or only its SNMP agent "
    "restarted, and why."
)
TRAP_STEPS = {
    "coldStart": RESTART_STEP,
    "warmStart": RESTART_STEP,
    "linkDown": "Check the interface status and log on the device, then the cable and the far end.",
    "linkUp": "Check the device's log for a matching link failure and how often it repeats.",
    "authenticationFailure": "Find out which system polls this device with an old or wrong "
    "community string.",
}


def _many(count: int, noun: str, plural: str = "") -> str:
    return f"{count:,} {noun if count == 1 else plural or noun + 's'}"


def _list(values: Sequence[str], shown: int = 3) -> str:
    head = list(values[:shown])
    if len(values) > shown:
        return f"{', '.join(head)} and {len(values) - shown} more"
    return " and ".join([", ".join(head[:-1]), head[-1]] if len(head) > 1 else head) or "none"


def _vlan(value: str) -> str:
    return "untagged traffic" if value == "untagged" else f"VLAN {value}"


def explain(finding: Finding) -> tuple[str, list[str]]:
    """Plain English and troubleshooting steps for one finding."""
    match finding:
        case RetransmissionFinding(evidence=e):
            source, target = (endpoint(*end) for end in finding.ends())
            return (
                f"{source} sent data to {target} that it had already sent before: "
                f"{_many(e.retransmitted_segments, 'segment')} out of {e.total_data_segments:,} "
                f"({100 * e.retransmission_rate:.1f}%). The usual reason is that packets or "
                "their acknowledgements were lost or arrived late, which can slow a connection "
                "down.",
                [
                    "Check the interfaces along the path for errors, discards and a duplex "
                    "mismatch.",
                    "Look for a saturated link or a full queue at the times shown.",
                    "Capture at both ends at the same time to see on which side packets go "
                    "missing.",
                ],
            )
        case ZeroWindowFinding(evidence=e):
            source, target = (endpoint(*end) for end in finding.ends())
            end = " It had not recovered when the capture ended." if e.unrecovered_at_end else ""
            return (
                f"{source} told {target} to stop sending because it had no room for more data. "
                f"This happened in {_many(e.episodes, 'episode')} with a total of "
                f"{e.total_duration_s:.2f} seconds, the longest {e.max_duration_s:.2f}.{end} "
                "The most common cause is an application on the receiving host that reads its "
                "data too slowly. A fault in the network is less likely.",
                [
                    f"Check CPU, memory and disk load on the host of {source}.",
                    "Find out what the receiving application was doing, for example waiting for "
                    "a disk or a database.",
                    "If this repeats under normal load, review the application's read loop and "
                    "socket buffer size.",
                ],
            )
        case RstStormFinding(evidence=e):
            return (
                f"{finding.key} sent {_many(e.total_rst_count, 'TCP reset')}, up to "
                f"{e.peak_10s_count:,} within 10 seconds, to "
                f"{_many(e.distinct_dst_ips, 'host')} and {_many(e.distinct_dst_ports, 'port')}. "
                "Resets end or refuse connections at once. A burst can mean a stopped service, a "
                "firewall that rejects connections, or a port scan being answered.",
                [
                    f"Check that the services on {finding.key} are running and listening on the "
                    "expected ports.",
                    "Check firewalls and load balancers on the path for rules or idle timeouts "
                    "that send resets.",
                    "See who opened these connections. One client trying many ports suggests a "
                    "scan.",
                ],
            )
        case DuplicateIpFinding(evidence=e):
            return (
                f"More than one device claims the address {e.ip}: {_list(e.macs)}. The claims "
                f"changed hands {_many(e.alternation_count, 'time')}. Traffic for this address "
                "can reach the wrong device, so connections drop now and then.",
                [
                    "Find the switch port of each MAC address in the switches' address tables.",
                    "Check whether one device has this address set by hand inside the DHCP range.",
                    "If the devices are a failover pair, confirm that only one was active at a "
                    "time.",
                ],
            )
        case GratuitousArpFinding(evidence=e):
            return (
                f"{e.mac} announced its addresses without being asked "
                f"{_many(e.total_garp_count, 'time')}, up to {e.peak_10s_count:,} within 10 "
                f"seconds, for {_list(e.ips_announced)}. A few announcements are normal after a "
                "restart or failover. Repeated ones suggest an unstable device or an attempt to "
                "redirect traffic.",
                [
                    f"Identify the device behind {e.mac} and check its log for restarts or link "
                    "changes.",
                    "Check failover software such as VRRP or a cluster for repeated role changes.",
                    "Confirm that the announced addresses really belong to this device.",
                ],
            )
        case SpoofingFinding(evidence=e):
            return (
                f"{e.attacker_mac} claimed addresses that other devices also claim "
                f"({_list(e.contested_ips)}) and sent "
                f"{_many(e.unsolicited_reply_count, 'ARP reply', 'ARP replies')} "
                "without a matching request in the capture. This is the pattern of ARP "
                "spoofing, where a device puts itself between others to read or change their "
                "traffic. Some failover and proxy setups look similar, and so does a capture "
                "that missed the requests.",
                [
                    f"Find the switch port of {e.attacker_mac} and identify the device. Isolate "
                    "it if it is unknown.",
                    "Compare the ARP tables of affected hosts with the real MAC addresses of "
                    f"{_list(e.contested_ips)}.",
                    "Turn on dynamic ARP inspection and DHCP snooping on the access switches.",
                ],
            )
        case DoubleTagFinding(evidence=e):
            return (
                f"{_many(e.frame_count, 'frame')} carried two VLAN tags, VLAN {e.outer_vid} "
                f"outside and VLAN {e.inner_vid} inside, sent by {_list(e.src_macs)}. That is "
                "normal on provider links that use QinQ. Elsewhere it points at a "
                "misconfiguration or at VLAN hopping.",
                [
                    "Check whether QinQ is meant to be in use on this link.",
                    "If not, find the sending device and the port on which it is connected.",
                    "Make sure access ports drop tagged frames and that the native VLAN of "
                    "trunks is not used by hosts.",
                ],
            )
        case VlanMismatchFinding(evidence=e):
            places = _list([_vlan(v) for v in e.vlan_contexts])
            return (
                f"{e.mac} appeared in {places}, and used {_list(e.overlapping_ips)} in more "
                "than one of them. A device normally uses an address in only one VLAN, so a port "
                "or trunk may carry the wrong VLAN.",
                [
                    "Check the VLAN and native VLAN settings at both ends of the trunks involved.",
                    f"Check the configuration of the switch port where {e.mac} is connected.",
                    "If the capture combines several mirror sources, rule out that the same "
                    "frames were recorded before and after a tag was added.",
                ],
            )
        case ReservedVlanFinding(evidence=e):
            return (
                f"{_many(e.frame_count, 'frame')} used VLAN {e.vlan_id}, which the standard "
                f"reserves, sent by {_list(e.src_macs)}. Switches should not forward such "
                "frames, so this usually comes from a faulty or wrongly configured sender.",
                [
                    "Find the sending device and check its VLAN setting.",
                    "On a virtualisation host, check whether a port group uses 4095 to mean "
                    '"all VLANs".',
                    "Update the network driver or firmware if the setting is correct.",
                ],
            )
        case SnmpTrapFinding(evidence=e):
            text = TRAPS.get(e.trap_id, "This is a vendor-specific message.")
            steps = [
                TRAP_STEPS.get(
                    e.trap_id, "Look the trap up in the vendor's documentation or MIB files."
                )
            ]
            community = ""
            if e.uses_default_community:
                community = (
                    " It uses a default community string, which anyone can guess, and SNMP "
                    "v1 and v2c send it unencrypted."
                )
                steps.append("Replace the default community string, or move to SNMPv3.")
            steps.append(
                "Confirm that the monitoring system received the message and raised an alert."
            )
            return (
                f"{e.agent_ip} sent {_many(e.trap_count, 'SNMP trap')} of type {e.trap_id}. "
                f"{text}{community}",
                steps,
            )
        case DnsFailureFinding(evidence=e):
            text, steps = DNS[e.rcode]
            asked = f" at {_list(e.server_ips)}" if e.server_ips else ""
            return (
                f"{e.client_ip} looked up {e.qname or 'the root zone'}{asked} and failed "
                f"{_many(e.failure_count, 'time')} ({e.rcode}). {text}",
                list(steps),
            )


def summarise(result: Result) -> str:
    counts = result.summary.finding_counts_by_severity
    total = result.truncation.total_findings
    packets = _many(result.summary.packets_parsed, "packet")
    scope = f"{packets} over {result.summary.duration_s:.1f} seconds"
    if result.summary.packets_truncated:
        scope += " (the capture is longer; only its first part was analysed)"
    if not total:
        return f"No problems were detected in {scope}. This covers only the checks listed."
    levels = [
        f"{number:,} {name}"
        for name, number in (("high", counts.high), ("medium", counts.medium), ("low", counts.low))
        if number
    ]
    worst = list(dict.fromkeys(LABELS[f.type] for f in result.findings))
    return (
        f"{_many(total, 'finding')} in {scope}, by severity: {', '.join(levels)}. "
        f"In order of severity, the capture shows {_list(worst)}."
    )

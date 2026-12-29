"""SPEC 7.2: all state tables at their limits together must fit the parser's limits."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from packetlab_engine.model import Limits

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(sys.platform != "linux", reason="needs RLIMIT_AS"),
]

ROOT = Path(__file__).parents[2]
ADDRESS_SPACE = 1 << 30
# For the tables keyed by MAC alone, which documentation MACs cannot fill.
RESERVE = 100_000_000
WALL_SECONDS = 120
RUN = """
import json, resource, sys
from packetlab_engine.analyze import analyze
from packetlab_engine.detectors import default_detectors
from packetlab_engine.model import Limits
limit = int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
detectors = default_detectors(Limits())
with open(sys.argv[1], "rb") as stream:
    result = analyze(stream, detectors)
size = len(json.dumps(result.to_dict()))
peak = next(l for l in open("/proc/self/status") if l.startswith("VmPeak")).split()[1]
by = {type(d).__name__: d for d in detectors}
tcp, arp, vlan, snmp, dns = (by[n] for n in ("TCP", "ARP", "VLAN", "SNMP", "DNS"))
fill = {
    "hosts": len(result.stats.hosts),
    "conversations": len(result.stats.flows),
    "tcp connections": len(tcp.connections),
    "tcp intervals": tcp.intervals,
    "reset sources": len(tcp.storms),
    "reset events": len(tcp.windows.events),
    "arp domains": len(arp.domains),
    "arp claims": arp.members["claims"],
    "arp requests": len(arp.requests),
    "arp events": len(arp.windows.events),
    "vlan pairs": len(vlan.doubles),
    "vlan pair members": vlan.members["vlan_double_tag"],
    "vlan paths": vlan.members["paths"],
    "traps": len(snmp.traps),
    "dns pending": len(dns.pending),
    "dns failures": len(dns.failures),
}
found = {}
for finding in result.findings:
    found[finding.type.value] = found.get(finding.type.value, 0) + 1
print(json.dumps([fill, found, size, int(peak) * 1024]))
"""


def test_full_tables_fit_the_address_space_limit(tmp_path: Path) -> None:
    capture = tmp_path / "worst.pcap"
    build = [sys.executable, str(ROOT / "tools/worst_case_capture.py"), str(capture)]
    subprocess.run(build, check=True, timeout=60)  # noqa: S603
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", RUN, str(capture), str(ADDRESS_SPACE)],
        capture_output=True,
        text=True,
        timeout=WALL_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    fill, found, size, peak = json.loads(done.stdout)
    print(f"peak address space {peak / 1e6:.0f} MB, result {size / 1e6:.1f} MB")
    print(fill, found)
    limits = Limits()
    keys, members = limits.max_tracked_keys, limits.max_set_members
    # A table that is not full would make the peak meaningless.
    full = {
        "hosts": limits.max_hosts,
        "conversations": limits.max_conversations,
        "tcp connections": limits.max_tcp_connections,
        "tcp intervals": limits.max_seq_intervals_total,
        "reset sources": keys,
        "reset events": limits.max_window_events,
        "arp domains": keys,
        "arp claims": members,
        "arp requests": limits.max_arp_requests,
        "arp events": limits.max_window_events,
        "vlan pairs": keys,
        "vlan pair members": members,
        "vlan paths": members,
        "traps": keys,
        "dns pending": keys,
        "dns failures": keys,
    }
    short = {name: (fill[name], limit) for name, limit in full.items() if fill[name] < 0.99 * limit}
    assert not short
    many = {"tcp_retransmission", "tcp_zero_window", "vlan_double_tag", "snmp_trap", "dns_failure"}
    assert {name for name in many if found.get(name) != limits.max_findings_per_detector} == set()
    assert size <= 2_000_000
    assert peak <= ADDRESS_SPACE - RESERVE

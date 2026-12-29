"""SPEC 7.2: all state tables at their limits together must fit the parser's limits."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(sys.platform != "linux", reason="needs RLIMIT_AS"),
]

ROOT = Path(__file__).parents[2]
ADDRESS_SPACE = 1 << 30
WALL_SECONDS = 120
RUN = """
import json, resource, sys
from packetlab_engine.analyze import analyze
limit = int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
with open(sys.argv[1], "rb") as stream:
    result = analyze(stream)
size = len(json.dumps(result.to_dict()))
peak = next(l for l in open("/proc/self/status") if l.startswith("VmPeak")).split()[1]
print(json.dumps([result.warnings, size, int(peak) * 1024]))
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
    warnings, size, peak = json.loads(done.stdout)
    print(f"peak address space {peak / 1e6:.0f} MB, result {size / 1e6:.1f} MB")
    # Without these the capture did not reach the limits and the test shows nothing.
    assert set(warnings) == {
        "DETECTOR_INCOMPLETE:arp_duplicate_ip",
        "DETECTOR_INCOMPLETE:arp_spoofing",
        "DETECTOR_INCOMPLETE:dns_failure",
        "DETECTOR_INCOMPLETE:snmp_trap",
        "DETECTOR_INCOMPLETE:tcp_retransmission",
        "DETECTOR_INCOMPLETE:tcp_rst_storm",
        "DETECTOR_INCOMPLETE:tcp_zero_window",
        "DETECTOR_INCOMPLETE:vlan_mismatch",
        "STATS_INCOMPLETE:conversations",
        "STATS_INCOMPLETE:talkers",
    }

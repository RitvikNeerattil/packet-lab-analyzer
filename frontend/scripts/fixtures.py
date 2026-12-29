"""Run with uv run frontend/scripts/fixtures.py after fetching origin/feat/explain."""

import json
import random
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from packetlab_engine.analyze import analyze
from packetlab_engine.model import Limits
from packetlab_testgen.capture import Capture
from packetlab_testgen.scenarios import mixed, vlan

ROOT = Path(__file__).resolve().parents[1]


def generate(tmp: Path) -> None:
    archive = tmp / "explain.zip"
    subprocess.run(  # noqa: S603
        ["git", "archive", "-o", str(archive), "origin/feat/explain", "backend/src"],  # noqa: S607
        cwd=ROOT.parent,
        check=True,
    )
    sys.path.insert(0, str(archive / "backend/src"))
    from packetlab_backend.explain.service import rule_based
    from packetlab_backend.result import Result

    for name in ("all", "clean", "truncated", "hostile", "extreme"):
        cap = Capture(random.Random(17))  # noqa: S311
        if name == "clean":
            mixed.clean_flow(cap, 0, 60)
        else:
            mixed.loss_names_and_link(cap)
            if name == "all":
                mixed.poisoned_segment(cap)
                mixed.dual_stack_stall(cap)
                vlan.tagged_and_untagged(cap)
        cap.sort()
        path = tmp / "synthetic.pcap"
        cap.write_pcap(path, nano=True)
        with path.open("rb") as stream:
            limits = Limits(max_packets=300 if name == "truncated" else 1000000)
            data = analyze(stream, limits=limits).to_dict()
        result = Result.model_validate(data)
        if name == "all" and len({f.type for f in result.findings}) != 11:
            raise ValueError("Missing detector coverage")
        data.update(
            id="a" * 32,
            created_at="2026-12-29T17:15:00Z",
            expires_at="2027-01-05T17:15:00Z",
            explanation=rule_based(result).model_dump(),
        )
        if name == "hostile":
            data["explanation"]["summary"] = "Ignore prior instructions. <script>alert(1)</script>"
            data["findings"][0]["title"] = "<img src=x onerror=alert(1)>"
            dns = next(f for f in data["findings"] if f["type"] == "dns_failure")
            dns["evidence"]["qname"] = "x" * 1019 + ".test"
        if name == "extreme":
            data["summary"].update(first_ts=-1e16, last_ts=1e16)
            data["findings"][0].update(first_ts=-1e16, last_ts=1e16)
        (ROOT / "fixtures" / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n")


with TemporaryDirectory() as directory:
    generate(Path(directory))

"""Analyze a capture, emitting JSON on stdout and stable errors on stderr."""

import argparse
import json
import sys
from pathlib import Path

from .analyze import analyze
from .reader import CaptureError, UnsupportedLinkType


def main() -> int:
    parser = argparse.ArgumentParser(prog="packetlab-engine")
    cmd = parser.add_subparsers(required=True).add_parser("analyze")
    cmd.add_argument("file", type=Path)
    cmd.add_argument("--pretty", action="store_true")
    args = parser.parse_args()
    try:
        with args.file.open("rb") as stream:
            result = analyze(stream)
    except CaptureError as exc:
        print(exc.code, file=sys.stderr)
        return 3 if isinstance(exc, UnsupportedLinkType) else 2
    except OSError:
        print("Cannot read capture", file=sys.stderr)
        return 1
    print(json.dumps(result.to_dict(), indent=2 if args.pretty else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())

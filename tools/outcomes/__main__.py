"""Read-only synthetic rehearsal. No credentials, network or persistent state."""
import argparse
import json
from pathlib import Path

from . import evaluate_outcomes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--finance", action="store_true", help="Show the restricted synthetic report")
    parser.add_argument("batches", type=Path, nargs="+", help="Full synthetic revision history")
    args = parser.parse_args()
    try:
        report = evaluate_outcomes((p.read_bytes() for p in args.batches),
                                   scope="finance" if args.finance else "suppressed")
    except OSError:
        parser.exit(2, "Unable to read complete history.\n")
    print(json.dumps(report, sort_keys=True))
    return int(args.finance and (report["disposition"] != "selected" or bool(report["rejected"])))


if __name__ == "__main__":
    raise SystemExit(main())

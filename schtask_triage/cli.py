"""Command line interface for the scheduled task triage tool."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from . import indicators
from .parser import load_tasks
from .report import write_outputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="schtask-triage",
        description=(
            "Parse exported Windows Task Scheduler XML files and rank tasks with "
            "explainable heuristic indicators."
        ),
        epilog=(
            "Exit codes: 0 = no task reached --alert-score, 1 = alert score reached, "
            "2 = input error."
        ),
    )
    parser.add_argument("inputs", nargs="+", help="XML files or directories to scan.")
    parser.add_argument("-o", "--output", default="out", help="Output directory (default: out).")
    parser.add_argument(
        "--min-score",
        type=int,
        default=1,
        help="Only export flagged tasks scoring at least this much (default: 1).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="Tasks to list in the Markdown review list (default: 20).",
    )
    parser.add_argument(
        "--alert-score",
        type=int,
        default=40,
        help="Exit 1 when any task scores at least this much (default: 40).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    records, errors = load_tasks(args.inputs)
    if not records and not errors:
        print("error: no task XML files found in the given inputs", file=sys.stderr)
        return 2
    if not records:
        print("error: no task XML file could be parsed", file=sys.stderr)
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        return 2

    hits_by_source = {record.source: indicators.evaluate(record) for record in records}
    summary = write_outputs(
        records,
        hits_by_source,
        errors,
        Path(args.output),
        min_score=args.min_score,
        top=args.top,
        alert_score=args.alert_score,
    )

    counts = Counter(h.code for hits in hits_by_source.values() for h in hits)
    print(f"tasks scanned   : {summary['tasks_scanned']}")
    print(f"parse errors    : {len(errors)}")
    print(f"flagged (>={args.min_score}) : {summary['flagged']} (max score {summary['max_score']})")
    for code, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print(f"  {code:<22} {count}")
    out = Path(args.output)
    print(f"all_tasks_csv  : {out / 'all_tasks.csv'}")
    print(f"flagged_csv    : {out / 'flagged.csv'}")
    print(f"summary_json   : {out / 'summary.json'}")
    print(f"report_md      : {out / 'report.md'}")

    if summary["max_score"] >= args.alert_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Write CSV, JSON and Markdown outputs for a triage run."""

from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .indicators import Hit
from .parser import TaskRecord

ALL_FIELDS = [
    "task",
    "source",
    "enabled",
    "hidden",
    "user_id",
    "run_level",
    "triggers",
    "command",
    "arguments",
    "score",
    "indicators",
]
FLAGGED_FIELDS = [
    "score",
    "task",
    "indicators",
    "reasons",
    "command",
    "arguments",
    "source",
]


def _command(record: TaskRecord) -> str:
    return " | ".join(a.command for a in record.actions if a.command)


def _arguments(record: TaskRecord) -> str:
    return " | ".join(a.arguments for a in record.actions if a.arguments)


def write_outputs(
    records: list[TaskRecord],
    hits_by_source: dict[str, list[Hit]],
    errors: list[str],
    outdir: Path,
    min_score: int = 1,
    top: int = 20,
    alert_score: int = 40,
) -> dict:
    """Write all output files and return the summary dictionary."""
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for record in records:
        hits = hits_by_source.get(record.source, [])
        rows.append((record, hits))
    rows.sort(key=lambda item: (-sum(h.weight for h in item[1]), item[0].name))

    with (outdir / "all_tasks.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=ALL_FIELDS)
        writer.writeheader()
        for record, hits in rows:
            writer.writerow(
                {
                    "task": record.name,
                    "source": record.source,
                    "enabled": record.enabled,
                    "hidden": record.hidden,
                    "user_id": record.user_id,
                    "run_level": record.run_level,
                    "triggers": "|".join(record.triggers),
                    "command": _command(record),
                    "arguments": _arguments(record),
                    "score": sum(h.weight for h in hits),
                    "indicators": "|".join(h.code for h in hits),
                }
            )

    flagged = [(record, hits) for record, hits in rows if sum(h.weight for h in hits) >= min_score]
    with (outdir / "flagged.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FLAGGED_FIELDS)
        writer.writeheader()
        for record, hits in flagged:
            writer.writerow(
                {
                    "score": sum(h.weight for h in hits),
                    "task": record.name,
                    "indicators": "|".join(h.code for h in hits),
                    "reasons": " | ".join(h.reason for h in hits),
                    "command": _command(record),
                    "arguments": _arguments(record),
                    "source": record.source,
                }
            )

    indicator_counts = Counter(h.code for _, hits in rows for h in hits)
    max_score = max((sum(h.weight for h in hits) for _, hits in rows), default=0)
    summary = {
        "tool": "schtask-triage",
        "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tasks_scanned": len(records),
        "parse_errors": errors,
        "flagged": len(flagged),
        "min_score": min_score,
        "alert_score": alert_score,
        "max_score": max_score,
        "indicator_counts": dict(sorted(indicator_counts.items())),
        "top": [
            {
                "task": record.name,
                "score": sum(h.weight for h in hits),
                "indicators": [h.code for h in hits],
            }
            for record, hits in flagged[:top]
        ],
    }
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = [
        "# Scheduled task triage report",
        "",
        f"- Tasks scanned: **{len(records)}**",
        f"- Parse errors: **{len(errors)}**",
        f"- Flagged (score >= {min_score}): **{len(flagged)}**",
        f"- Highest score: **{max_score}** (alert threshold {alert_score})",
        "",
        "Scores are weighted heuristic indicators, not a compromise verdict.",
        "Review each flagged task's command and arguments before drawing conclusions.",
        "",
        "## Review list",
        "",
    ]
    if flagged:
        lines.append("| Score | Task | Indicators | Command |")
        lines.append("| ---: | --- | --- | --- |")
        for record, hits in flagged[:top]:
            command = _command(record).replace("|", "\\|")[:80]
            codes = ", ".join(h.code for h in hits)
            total = sum(h.weight for h in hits)
            lines.append(f"| {total} | {record.name} | {codes} | `{command}` |")
    else:
        lines.append("No tasks reached the minimum score.")
    lines.append("")
    (outdir / "report.md").write_text("\n".join(lines), encoding="utf-8")

    return summary

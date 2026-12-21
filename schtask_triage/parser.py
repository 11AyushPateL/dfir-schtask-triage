"""Parse Windows Task Scheduler XML exports into normalized records."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

TRIGGER_TAGS = {
    "LogonTrigger": "logon",
    "BootTrigger": "boot",
    "TimeTrigger": "time",
    "DailyTrigger": "daily",
    "WeeklyTrigger": "weekly",
    "MonthlyTrigger": "monthly",
    "IdleTrigger": "idle",
    "EventTrigger": "event",
    "RegistrationTrigger": "registration",
    "SessionStateChangeTrigger": "session-state",
    "CalendarTrigger": "calendar",
}


@dataclass
class Action:
    """One action entry from the task's Actions block."""

    kind: str
    command: str = ""
    arguments: str = ""
    working_directory: str = ""


@dataclass
class TaskRecord:
    """Normalized view of a single scheduled task definition."""

    source: str
    name: str
    author: str = ""
    description: str = ""
    uri: str = ""
    triggers: list[str] = field(default_factory=list)
    user_id: str = ""
    run_level: str = ""
    logon_type: str = ""
    hidden: bool = False
    enabled: bool = True
    actions: list[Action] = field(default_factory=list)


def _local(tag: str) -> str:
    """Return the local element name without any XML namespace."""
    return tag.rsplit("}", 1)[-1]


def _find(node: ET.Element | None, name: str) -> ET.Element | None:
    if node is None:
        return None
    for child in node:
        if _local(child.tag) == name:
            return child
    return None


def _children(node: ET.Element | None, name: str) -> list[ET.Element]:
    if node is None:
        return []
    return [child for child in node if _local(child.tag) == name]


def _text(node: ET.Element | None, name: str, default: str = "") -> str:
    child = _find(node, name)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def _bool(value: str, default: bool) -> bool:
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return default


def parse_task(path: Path, base: Path) -> TaskRecord:
    """Parse one task XML file. Raises ET.ParseError or OSError on bad input."""
    root = ET.parse(path).getroot()
    try:
        source = str(path.relative_to(base))
    except ValueError:
        source = path.name

    registration = _find(root, "RegistrationInfo")
    uri = _text(registration, "URI")
    name = uri.lstrip("\\") or path.stem

    triggers: list[str] = []
    triggers_node = _find(root, "Triggers")
    if triggers_node is not None:
        for child in triggers_node:
            local = _local(child.tag)
            if local in TRIGGER_TAGS:
                triggers.append(TRIGGER_TAGS[local])

    principal = _find(_find(root, "Principals"), "Principal")
    user_id = _text(principal, "UserId")
    run_level = _text(principal, "RunLevel")
    logon_type = _text(principal, "LogonType")

    settings = _find(root, "Settings")
    hidden = _bool(_text(settings, "Hidden", "false"), False)
    enabled = _bool(_text(settings, "Enabled", "true"), True)

    actions: list[Action] = []
    actions_node = _find(root, "Actions")
    if actions_node is not None:
        for child in actions_node:
            local = _local(child.tag)
            if local == "Exec":
                actions.append(
                    Action(
                        kind="exec",
                        command=_text(child, "Command"),
                        arguments=_text(child, "Arguments"),
                        working_directory=_text(child, "WorkingDirectory"),
                    )
                )
            elif local == "ComHandler":
                actions.append(
                    Action(
                        kind="com-handler",
                        command=_text(child, "ClassId"),
                    )
                )

    return TaskRecord(
        source=source,
        name=name,
        author=_text(registration, "Author"),
        description=_text(registration, "Description"),
        uri=uri,
        triggers=triggers,
        user_id=user_id,
        run_level=run_level,
        logon_type=logon_type,
        hidden=hidden,
        enabled=enabled,
        actions=actions,
    )


def collect_files(inputs: list[str | Path]) -> list[Path]:
    """Expand files and directories into a sorted list of candidate XML paths."""
    files: list[Path] = []
    for raw in inputs:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.xml") if p.is_file()))
        elif path.is_file():
            files.append(path)
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def load_tasks(inputs: list[str | Path]) -> tuple[list[TaskRecord], list[str]]:
    """Parse every candidate file; return records and human-readable error strings."""
    records: list[TaskRecord] = []
    errors: list[str] = []
    files = collect_files(inputs)
    for path in files:
        try:
            records.append(parse_task(path, path.parent))
        except (ET.ParseError, OSError) as exc:
            errors.append(f"{path.name}: {exc}")
    return records, errors

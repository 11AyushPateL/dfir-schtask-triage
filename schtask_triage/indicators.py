"""Explainable, weighted indicators for scheduled task review.

Every hit is a one-sentence claim an analyst can defend in a report. Nothing
here declares a host compromised; it only narrows the review surface.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PureWindowsPath

from .parser import TaskRecord

LOLBINS = {
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "cmd.exe",
    "cmd",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "wmic.exe",
    "schtasks.exe",
    "msbuild.exe",
    "installutil.exe",
    "forfiles.exe",
}

USER_WRITABLE_MARKERS = (
    "\\appdata\\",
    "\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\recycle",
)

ENCODED_RE = re.compile(r"(?i)(?:^|\s)[-/](?:enc|encodedcommand|ec)\b|frombase64string")
DOWNLOAD_RE = re.compile(
    r"(?i)https?://|downloadstring|downloadfile|invoke-webrequest|\biwr\b"
    r"|certutil(?:\.exe)?\s+-urlcache|bitsadmin(?:\.exe)?\s+/transfer|start-bitstransfer"
)
SCRIPT_FILE_RE = re.compile(r"(?i)\.(?:vbs|vbe|js|jse|hta|wsf|ps1|bat|cmd|scr)\b")
BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
SYSTEM_USERS = {"system", "s-1-5-18", "nt authority\\system", "localsystem"}


@dataclass(frozen=True)
class Hit:
    """One indicator hit with weight and analyst-facing reason."""

    code: str
    weight: int
    reason: str
    evidence: str = ""


def _action_commands(record: TaskRecord) -> list[str]:
    return [a.command for a in record.actions if a.command]


def _action_arguments(record: TaskRecord) -> list[str]:
    return [a.arguments for a in record.actions if a.arguments]


def _executable_name(command: str) -> str:
    name = PureWindowsPath(command).name.lower()
    return name


def _indicator_hidden(record: TaskRecord) -> list[Hit]:
    if record.hidden:
        return [Hit("hidden_task", 25, "Task is marked Hidden in Task Scheduler.")]
    return []


def _indicator_runlevel(record: TaskRecord) -> list[Hit]:
    if record.run_level.strip().lower() == "highestavailable":
        return [
            Hit(
                "highest_runlevel",
                10,
                "Task requests the highest available privileges.",
                record.run_level,
            )
        ]
    return []


def _indicator_system(record: TaskRecord) -> list[Hit]:
    if record.user_id.strip().lower() in SYSTEM_USERS:
        return [
            Hit(
                "runs_as_system",
                15,
                "Task principal is SYSTEM (S-1-5-18).",
                record.user_id,
            )
        ]
    return []


def _indicator_user_writable(record: TaskRecord) -> list[Hit]:
    for action in record.actions:
        for candidate in (action.command, action.working_directory):
            lowered = candidate.lower()
            for marker in USER_WRITABLE_MARKERS:
                if marker in lowered:
                    return [
                        Hit(
                            "user_writable_path",
                            20,
                            "Command or working directory sits in a user-writable location.",
                            candidate,
                        )
                    ]
    return []


def _indicator_lolbin(record: TaskRecord) -> list[Hit]:
    for command in _action_commands(record):
        name = _executable_name(command)
        if name in LOLBINS:
            return [
                Hit(
                    "living_off_the_land",
                    15,
                    "Action launches a built-in binary commonly abused for execution.",
                    name,
                )
            ]
    return []


def _indicator_encoded(record: TaskRecord) -> list[Hit]:
    for arguments in _action_arguments(record):
        if ENCODED_RE.search(arguments):
            return [
                Hit(
                    "encoded_command",
                    20,
                    "Arguments use an encoded command or base64 decode routine.",
                    arguments[:120],
                )
            ]
    return []


def _indicator_download(record: TaskRecord) -> list[Hit]:
    for arguments in _action_arguments(record):
        if DOWNLOAD_RE.search(arguments):
            return [
                Hit(
                    "download_string",
                    15,
                    "Arguments reference a URL or a download utility.",
                    arguments[:120],
                )
            ]
    return []


def _indicator_base64(record: TaskRecord) -> list[Hit]:
    for arguments in _action_arguments(record):
        for token in arguments.split():
            stripped = token.strip("\"'")
            if BASE64_TOKEN_RE.match(stripped):
                return [
                    Hit(
                        "base64_argument",
                        10,
                        "Argument contains a long base64-like blob.",
                        stripped[:40] + "...",
                    )
                ]
    return []


def _indicator_script_file(record: TaskRecord) -> list[Hit]:
    for arguments in _action_arguments(record):
        match = SCRIPT_FILE_RE.search(arguments)
        if match:
            return [
                Hit(
                    "script_file_action",
                    8,
                    "Arguments point at a script file type.",
                    match.group(0),
                )
            ]
    return []


def _indicator_logon_boot(record: TaskRecord) -> list[Hit]:
    hits = []
    for trigger in ("logon", "boot"):
        if trigger in record.triggers:
            hits.append(
                Hit(
                    "logon_or_boot_trigger",
                    5,
                    f"Task runs at {trigger} time.",
                    trigger,
                )
            )
            break
    return hits


def _indicator_missing_author(record: TaskRecord) -> list[Hit]:
    if not record.author.strip():
        return [Hit("missing_author", 3, "Task has no author in RegistrationInfo.")]
    return []


INDICATORS = (
    _indicator_hidden,
    _indicator_runlevel,
    _indicator_system,
    _indicator_user_writable,
    _indicator_lolbin,
    _indicator_encoded,
    _indicator_download,
    _indicator_base64,
    _indicator_script_file,
    _indicator_logon_boot,
    _indicator_missing_author,
)


def evaluate(record: TaskRecord) -> list[Hit]:
    """Run every indicator against a task and return the hits."""
    hits: list[Hit] = []
    for indicator in INDICATORS:
        hits.extend(indicator(record))
    return hits


def score(hits: list[Hit]) -> int:
    """Sum indicator weights for a task."""
    return sum(hit.weight for hit in hits)

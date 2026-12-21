"""Tests for schtask_triage: parser, indicators, report and CLI."""

from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

from schtask_triage import cli, indicators, parser, report

SAMPLE = Path(__file__).resolve().parent.parent / "sample_data"


def _by_name() -> dict[str, parser.TaskRecord]:
    records, errors = parser.load_tasks([SAMPLE])
    assert not errors
    return {record.name: record for record in records}


def _codes(record: parser.TaskRecord) -> list[str]:
    return [hit.code for hit in indicators.evaluate(record)]


def _score(record: parser.TaskRecord) -> int:
    return indicators.score(indicators.evaluate(record))


def test_loads_all_sample_tasks():
    records, errors = parser.load_tasks([SAMPLE])
    assert errors == []
    assert len(records) == 4


def test_benign_task_has_no_hits():
    record = _by_name()["OneDrive Standalone Updater"]
    assert indicators.evaluate(record) == []
    assert _score(record) == 0


def test_hidden_flag_parsed():
    tasks = _by_name()
    assert tasks["WinHelperTask"].hidden is True
    assert tasks["SysDiag"].hidden is True
    assert tasks["ChromeUpdateCheck"].hidden is False
    assert tasks["OneDrive Standalone Updater"].hidden is False


def test_enabled_flag_parsed():
    tasks = _by_name()
    assert all(task.enabled for task in tasks.values())


def test_triggers_parsed():
    tasks = _by_name()
    assert "logon" in tasks["WinHelperTask"].triggers
    assert "boot" in tasks["SysDiag"].triggers
    assert tasks["OneDrive Standalone Updater"].triggers == ["time"]


def test_principal_parsed():
    tasks = _by_name()
    win = tasks["WinHelperTask"]
    assert win.user_id == "S-1-5-18"
    assert win.run_level == "HighestAvailable"
    assert win.logon_type == "ServiceAccount"


def test_action_parsed():
    task = _by_name()["WinHelperTask"]
    assert len(task.actions) == 1
    action = task.actions[0]
    assert action.kind == "exec"
    assert action.command.endswith("powershell.exe")
    assert "-EncodedCommand" in action.arguments


def test_encoded_command_and_base64_detected():
    codes = _codes(_by_name()["WinHelperTask"])
    assert "encoded_command" in codes
    assert "base64_argument" in codes


def test_hidden_and_privilege_indicators():
    codes = _codes(_by_name()["WinHelperTask"])
    assert "hidden_task" in codes
    assert "highest_runlevel" in codes
    assert "runs_as_system" in codes
    assert "missing_author" in codes


def test_user_writable_path_detected():
    codes = _codes(_by_name()["ChromeUpdateCheck"])
    assert "user_writable_path" in codes
    assert "living_off_the_land" in codes
    assert "script_file_action" in codes
    assert "logon_or_boot_trigger" in codes


def test_download_detected():
    codes = _codes(_by_name()["SysDiag"])
    assert "download_string" in codes
    assert "living_off_the_land" in codes
    assert "logon_or_boot_trigger" in codes


def test_scores_ordered_as_expected():
    tasks = _by_name()
    assert _score(tasks["WinHelperTask"]) >= 100
    assert _score(tasks["SysDiag"]) >= 90
    assert 40 <= _score(tasks["ChromeUpdateCheck"]) < 90
    assert _score(tasks["OneDrive Standalone Updater"]) == 0


def test_malformed_xml_reported(tmp_path: Path):
    (tmp_path / "broken.xml").write_text("<Task><broken>", encoding="utf-8")
    records, errors = parser.load_tasks([tmp_path])
    assert records == []
    assert len(errors) == 1
    assert errors[0].startswith("broken.xml:")


def test_empty_directory_returns_nothing(tmp_path: Path):
    records, errors = parser.load_tasks([tmp_path])
    assert records == []
    assert errors == []


def test_non_xml_files_ignored_in_directory(tmp_path: Path):
    (tmp_path / "notes.txt").write_text("ignore me", encoding="utf-8")
    records, errors = parser.load_tasks([tmp_path])
    assert records == []
    assert errors == []


def test_report_writes_all_outputs(tmp_path: Path):
    records, errors = parser.load_tasks([SAMPLE])
    hits = {record.source: indicators.evaluate(record) for record in records}
    summary = report.write_outputs(records, hits, errors, tmp_path)
    for name in ("all_tasks.csv", "flagged.csv", "summary.json", "report.md"):
        assert (tmp_path / name).is_file()
    assert summary["tasks_scanned"] == 4
    assert summary["flagged"] == 3


def test_summary_json_contents(tmp_path: Path):
    records, errors = parser.load_tasks([SAMPLE])
    hits = {record.source: indicators.evaluate(record) for record in records}
    report.write_outputs(records, hits, errors, tmp_path)
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["max_score"] >= 100
    assert summary["indicator_counts"]["hidden_task"] == 2
    assert summary["top"][0]["task"] == "WinHelperTask"


def test_flagged_csv_respects_min_score(tmp_path: Path):
    records, errors = parser.load_tasks([SAMPLE])
    hits = {record.source: indicators.evaluate(record) for record in records}
    report.write_outputs(records, hits, errors, tmp_path, min_score=60)
    with (tmp_path / "flagged.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert {row["task"] for row in rows} == {"WinHelperTask", "SysDiag"}


def test_all_tasks_csv_has_every_task(tmp_path: Path):
    records, errors = parser.load_tasks([SAMPLE])
    hits = {record.source: indicators.evaluate(record) for record in records}
    report.write_outputs(records, hits, errors, tmp_path)
    with (tmp_path / "all_tasks.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 4
    assert rows[0]["task"] == "WinHelperTask"


def test_report_md_mentions_indicators(tmp_path: Path):
    records, errors = parser.load_tasks([SAMPLE])
    hits = {record.source: indicators.evaluate(record) for record in records}
    report.write_outputs(records, hits, errors, tmp_path)
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "hidden_task" in text
    assert "WinHelperTask" in text


def test_cli_returns_1_on_sample(tmp_path: Path):
    code = cli.main([str(SAMPLE), "-o", str(tmp_path)])
    assert code == 1
    assert (tmp_path / "summary.json").is_file()


def test_cli_returns_0_on_benign_only(tmp_path: Path):
    benign = tmp_path / "benign"
    benign.mkdir()
    shutil.copy(SAMPLE / "OneDriveStandaloneUpdater.xml", benign)
    out = tmp_path / "out"
    code = cli.main([str(benign), "-o", str(out)])
    assert code == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["max_score"] == 0


def test_cli_returns_2_on_missing_path(tmp_path: Path):
    code = cli.main([str(tmp_path / "does-not-exist"), "-o", str(tmp_path / "out")])
    assert code == 2


def test_cli_returns_2_on_empty_dir(tmp_path: Path):
    code = cli.main([str(tmp_path), "-o", str(tmp_path / "out")])
    assert code == 2


def test_cli_alert_score_threshold(tmp_path: Path):
    code = cli.main([str(SAMPLE), "-o", str(tmp_path), "--alert-score", "500"])
    assert code == 0

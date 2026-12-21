# schtask-triage

Rank exported Windows Scheduled Task XML files with explainable DFIR indicators,
so an analyst can see the suspicious persistence entries first instead of reading
every task on the host.

Pure Python standard library. Runs offline against exported XML evidence.

```
$ python -m schtask_triage sample_data -o out
tasks scanned   : 4
parse errors    : 0
flagged (>=1) : 3 (max score 103)
  living_off_the_land    3
  logon_or_boot_trigger  3
  hidden_task            2
  highest_runlevel       2
  runs_as_system         2
  script_file_action     2
  base64_argument        1
  download_string        1
  encoded_command        1
  missing_author         1
  user_writable_path     1
all_tasks_csv  : out\all_tasks.csv
flagged_csv    : out\flagged.csv
summary_json   : out\summary.json
report_md      : out\report.md
```

## Why this exists

Scheduled tasks are a favourite persistence spot on Windows: they survive reboots,
often run elevated or as SYSTEM, and a hidden task with an encoded PowerShell
command is easy to miss in a long list. The hard part is not reading the XML, it
is deciding which tasks deserve a close look first.

This tool parses exported task XML (`%SystemRoot%\System32\Tasks` copies, or
`schtasks /query /xml` output), applies a small set of weighted, explainable
indicators, and produces a ranked review list.

Nothing here declares a host compromised. It narrows the review surface and keeps
the reasoning next to every score.

## Inputs

- A file or directory of Task Scheduler XML files (Task version 1.2 schema).
- Non-XML files in a directory are ignored.
- Malformed XML is reported in `summary.json` and the console, never guessed at.

Export from a live host with:

```powershell
schtasks /query /xml ONE > task.xml
```

or copy the task files from `C:\Windows\System32\Tasks\` on an imaged disk.

## Usage

```bash
python -m schtask_triage <files-or-dirs> [options]
```

| Option | Default | Effect |
| --- | --- | --- |
| `-o, --output DIR` | `out` | Output directory |
| `--min-score N` | `1` | Only export flagged tasks at or above this score |
| `--top N` | `20` | Tasks listed in the Markdown review list |
| `--alert-score N` | `40` | Exit 1 when any task reaches this score |

Exit codes: `0` nothing at or above `--alert-score`, `1` alert reached, `2` input error.

## Indicators

| Code | Weight | What it looks for |
| --- | ---: | --- |
| `hidden_task` | 25 | Task is marked Hidden in Task Scheduler |
| `user_writable_path` | 20 | Command or working directory is under `\AppData\`, `\Temp\`, `\Users\Public\`, `\ProgramData\` or `\Recycle` |
| `encoded_command` | 20 | Arguments use `-EncodedCommand` / `-enc` / `-ec` or `FromBase64String` |
| `runs_as_system` | 15 | Principal is SYSTEM (`S-1-5-18`) |
| `living_off_the_land` | 15 | Action launches a built-in binary (PowerShell, cmd, wscript, mshta, rundll32, regsvr32, certutil, bitsadmin, msiexec, wmic, ...) |
| `download_string` | 15 | Arguments reference a URL, `DownloadString`, `Invoke-WebRequest`, `certutil -urlcache`, `bitsadmin /transfer`, `Start-BitsTransfer` |
| `highest_runlevel` | 10 | Task requests `HighestAvailable` privileges |
| `base64_argument` | 10 | Argument contains a long base64-like blob (40+ chars) |
| `script_file_action` | 8 | Arguments point at a script file type (`.vbs`, `.js`, `.hta`, `.ps1`, `.bat`, ...) |
| `logon_or_boot_trigger` | 5 | Task runs at logon or boot |
| `missing_author` | 3 | Task has no author in `RegistrationInfo` |

The score is the sum of the matched weights. It is a triage priority, not a
probability of compromise.

## Outputs

- `all_tasks.csv` — every parsed task: name, path, author, hidden, enabled,
  triggers, user, run level, command, arguments, indicators, score.
- `flagged.csv` — tasks at or above `--min-score`, highest score first.
- `summary.json` — counters, indicator totals, and the top tasks.
- `report.md` — human-readable review list with score, task name, indicators and
  command for each flagged task.

## Development

```bash
pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest
```

The test suite uses the fixtures in `sample_data/` (one benign task and three
suspicious ones) and covers parsing, every indicator, output files, and CLI exit
codes.

## Limitations

- Heuristics only. A legitimate updater can score high, and a quiet attacker task
  can score low. Always review the command and arguments.
- Only the Task version 1.2 schema is parsed. Unusual or malformed XML is reported
  as a parse error, not repaired.
- No signature or publisher verification, no live host access, no registry
  inspection, and no event log correlation.
- Indicators match on text, so heavily obfuscated or fileless tasks can be missed.
- This tool does not replace full triage of `Microsoft-Windows-TaskScheduler/Operational`
  and `Security` 4698 events.

## License

MIT

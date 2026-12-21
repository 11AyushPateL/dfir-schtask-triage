# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-22

### Added

- Initial public release.
- Parses exported Windows Task Scheduler XML files (Task version 1.2 schema).
- Eleven explainable, weighted indicators: hidden task, highest run level, SYSTEM principal,
  user-writable path, living-off-the-land binary, encoded command, download string, base64
  argument, script file action, logon/boot trigger, missing author.
- Outputs: `all_tasks.csv`, `flagged.csv`, `summary.json`, `report.md`.
- CLI with `--min-score`, `--top`, and `--alert-score` exit code behaviour.
- Sample evidence, automated tests, ruff clean, GitHub Actions CI on Python 3.10-3.12.
- README with usage, indicator table, and an explicit limitations section.
- SECURITY.md, CONTRIBUTING.md, and Dependabot configuration.

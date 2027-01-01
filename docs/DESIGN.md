# drvscan Architecture & Design

## Overview

`drvscan` is structured into separated layers:

1. **Domain Layer (`src/core.rs`)**:
   - Data models (`DriverRecord`, `SystemSummary`, `AuditReport`, `BackupManifest`, `VerifyReport`, `DriverUpdateInstallResult`, `UpdateInstallReport`).
   - Date parsing and 3-year age evaluation; filtering; vendor classification; health audit; SHA-256 + CRC32 hashing; backup export; manifest verification.
   - `format_driver_export` (json/csv/md), `is_valid_update_id`, `update_result_text`, `format_update_install_report`.

2. **Platform Layer (`src/platform.rs`)**:
   - RAII `RegKey` wrapper and registry enumeration of `HKLM\SYSTEM\CurrentControlSet\Control\Class`.
   - Hardware/OS telemetry via `GlobalMemoryStatusEx`, `GetSystemInfo`, registry version keys.
   - `install_driver_updates` enumerates/installs offered Windows Update drivers through the Windows Update COM API via a PowerShell helper (`--dry-run`, specific validated update ID, or all), using hidden process execution. `run_hidden` is shared with other helper commands.

3. **State Layer (`src/state.rs`)**:
   - Persists `AppState` to `%APPDATA%\drvscan\state.json` via atomic `.json.tmp` + rename, with `.json.bad` recovery.
   - Skips writes when `DRVSCAN_TEST_MODE=1`, `GUI_TEST_MODE=1`, or `--selftest` is active.

4. **Presentation Layer (`src/main.rs`, `src/gui.rs`)**:
   - `src/main.rs`: CLI with `--version`, `--check`, `--selftest`, `--json`, and subcommands `scan`, `audit`, `sysinfo`, `backup` (with optional `--verify` that runs verification and returns its pass/fail), `verify-backup`, `update`, `export`.
   - `src/gui.rs`: pure Win32 FFI GUI with class filter, third-party toggle, folder picker, output pane, status bar, tooltips, and new `Install Updates` (ID 119) and `Export CSV` (ID 120) buttons backed by worker payloads.

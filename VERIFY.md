# drvscan Verification Report

## Build & Static Analysis

- `cargo test`: PASS (7 unit tests, 0 failed)
- `cargo clippy --all-targets --release -- -D warnings`: PASS (0 warnings)
- `cargo build --release`: PASS (0 warnings)
  - `target\release\drvscan.exe`: 505,856 bytes
  - `target\release\drvscan-gui.exe`: 479,232 bytes

## Runtime Checks

- `drvscan.exe --version`: `drvscan 1.0.0` (exit code 0)
- `drvscan.exe --check`: check OK (215 drivers, Windows 10 Pro, exit code 0)
- `drvscan.exe --selftest`:
  - `[PASS] date_and_age_check`
  - `[PASS] audit_logic`
  - `[PASS] win32_inventory_and_sysinfo`
  - `[PASS] backup_and_verify_roundtrip`
  - `[PASS] export_and_update_helpers`
- `export`: real run exported 215 drivers to CSV, Markdown and JSON (exit 0); `--third-party --format csv` produced 21 lines.
- `backup <temp> --third-party --verify`: exit 0; `Backup complete: 20 driver(s), 58 file(s), 9292043 bytes`; verification `Expected files: 58, Verified files: 58, Missing files: 0, Mismatched: 0, Status: PASS`. `verify-backup <temp>` also reported PASS.
- `update`: no-argument usage error verified (exit non-zero).
- `DRVSCAN_TEST_MODE=1 GUI_TEST_MODE=1 drvscan-gui.exe`: exit code `0`; APPDATA folder absent.

## Clean-Room Verification

- Regex scan across `src/`, `docs/`, `*.md`, `Cargo.toml`: 0 hits.

## Not Executed

- `update --all` / `update <id>` against Windows Update (install path) was not executed.
- GUI visual test (isolated temp APPDATA): SysInfo showed Windows 10 Pro 22H2, CPU/RAM/GPU and fixed disks; Scan Drivers listed 215 drivers; Health Audit reported `Total drivers: 215`, `Problem devices (!= 0): 0`, `Findings: 212`. Check Updates, Install Updates, Backup Drivers, Verify Backup, Restore, Export CSV and rescue tools were not run.

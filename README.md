# drvscan

<!-- visual:start -->
<p align="center">
  <img src="assets/readme/card.svg" alt="drvscan: Windows driver inventory, health audit, backup verification and update utility" width="100%">
</p>
<!-- visual:end -->

`drvscan` is a standalone, native 64-bit Windows driver inventory, health audit, update, export, and backup verification utility written in Rust. It provides both a CLI (`drvscan.exe`) and a pure Win32 FFI graphical interface (`drvscan-gui.exe`).

## Features

- **Native Registry Driver Inventory:** Enumerates installed device classes and driver instances from `HKLM\SYSTEM\CurrentControlSet\Control\Class`.
- **Driver Health Audit:** Flags missing/invalid metadata, drivers older than 3 years, and classifies Microsoft vs. third-party drivers, with Authenticode signer summary.
- **System Hardware Summary:** Reports OS version/build, CPU architecture/cores and memory utilization.
- **Driver Backup & Verification:** Exports INF/PNF and `DriverStore\FileRepository` packages with SHA-256 + CRC32 `backup-manifest.json`; verifies via `verify-backup`, or automatically after a backup with `backup ... --verify`.
- **Offered Driver Updates:** `update [--all|<id>] [--dry-run]` lists Windows Update driver updates and can install them through the Windows Update COM API via PowerShell (never runs when `--dry-run` is given).
- **Driver Export:** `export <file> [--format json|csv|md] [--third-party] [--class <name>]`.
- **Persistent State:** Stores preferences and last-run metrics in `%APPDATA%\drvscan\state.json` using atomic temp-file writes and `.json.bad` recovery; disabled in test mode.

## CLI Usage

```text
drvscan [FLAGS] <COMMAND> [OPTIONS]

FLAGS:
  --version          Print version information
  --check            Verify Windows Registry and system API access
  --selftest         Run internal self-tests without writing state
  --json             Emit machine-readable JSON output

COMMANDS:
  scan [--class <name>] [--third-party]
  audit
  sysinfo
  backup <out_dir> [--third-party] [--verify]
  verify-backup <dir>
  update [--all|<id>] [--dry-run]
  export <file> [--format json|csv|md] [--third-party] [--class <name>]
```

## GUI Usage

Launch `drvscan-gui.exe` for a native Win32 interface with class filtering, third-party toggle, backup folder selection, Check Updates, Install Updates, Export CSV, Consolas results view, tooltips and status bar.

Automated test mode (`DRVSCAN_TEST_MODE=1` or `GUI_TEST_MODE=1`) initializes the window, processes messages, posts `WM_CLOSE`, and exits `0` without writing `state.json`.

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).
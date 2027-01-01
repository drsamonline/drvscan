# drvscan Implementation Plan

1. **Project Scaffolding & Build Profile**: release profile, `LICENSE`, `.gitignore`, `windows-sys` features.
2. **Core Domain & Platform Services**: driver inventory, audit rules, hashing, backup/verify, registry/platform helpers, state persistence.
3. **CLI & Pure Win32 GUI**: all core flags/subcommands, GUI with test-mode exit.
4. **Gap Implementation (1.0.0)**:
   - `update [--all|<id>] [--dry-run]` using the Windows Update COM API through PowerShell; strict update-ID validation.
   - `export <file> [--format json|csv|md] [--third-party] [--class <name>]`.
   - GUI `Install Updates` and `Export CSV` buttons; layout adjusted for six top buttons and five backup-row buttons.
   - Selftest includes `export_and_update_helpers`; version already `1.0.0`.
5. **Review & Enhancement Pass (2026-12-25)**:
   - `backup <out_dir> [--third-party] [--verify]` runs `verify_backup_dir` after the backup and prints/returns the verification result (JSON combines `manifest` and `verify`).
6. **Verification & Documentation**: tests, clippy, release build, CLI checks, export run, backup+verify run, GUI test-mode guard, clean-room scan, docs update.

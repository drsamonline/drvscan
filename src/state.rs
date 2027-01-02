use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Persistent application preferences and last-run telemetry stored in `%APPDATA%\drvscan\state.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AppState {
    pub last_class_filter: String,
    pub third_party_only: bool,
    pub last_backup_dir: String,
    pub last_scan_count: usize,
    pub last_third_party_count: usize,
    pub last_old_count: usize,
    pub last_run_utc: String,
}

impl AppState {
    /// Normalizes and bounds all fields after deserialization or before persistence.
    pub fn sanitize(&mut self) {
        self.last_class_filter = trim_and_bound(&self.last_class_filter, 64);
        if self.last_class_filter.eq_ignore_ascii_case("all")
            || self.last_class_filter.eq_ignore_ascii_case("all classes")
        {
            self.last_class_filter.clear();
        }
        self.last_backup_dir = trim_and_bound(&self.last_backup_dir, 512);
        self.last_run_utc = trim_and_bound(&self.last_run_utc, 64);
    }
}

fn trim_and_bound(s: &str, max_chars: usize) -> String {
    s.trim().chars().take(max_chars).collect()
}

/// Returns true when running in automated test mode (`DRVSCAN_TEST_MODE=1` or `GUI_TEST_MODE=1`).
pub fn is_test_mode() -> bool {
    winstate::is_test_mode("DRVSCAN")
}

/// Resolves `%APPDATA%\drvscan\state.json`.
pub fn state_file_path() -> Option<PathBuf> {
    winstate::state_path("drvscan")
}

/// Loads state from a specific path, renaming corrupt JSON to `*.json.bad` and returning defaults.
pub fn load_state_from(path: &Path) -> AppState {
    let mut state: AppState = winstate::load(path);
    state.sanitize();
    state
}

/// Atomically saves state to `path` via `.tmp` + rename. Skipped when `skip_write` is true.
pub fn save_state_to(path: &Path, state: &AppState, skip_write: bool) -> Result<(), String> {
    if skip_write || is_test_mode() {
        return Ok(());
    }
    let mut clean = state.clone();
    clean.sanitize();
    winstate::save(path, &clean)
}

/// Loads `%APPDATA%\drvscan\state.json`.
pub fn load_state() -> AppState {
    match state_file_path() {
        Some(path) => load_state_from(&path),
        None => AppState::default(),
    }
}

/// Saves `%APPDATA%\drvscan\state.json` unless `selftest` or test mode is active.
pub fn save_state(state: &AppState, selftest: bool) -> Result<(), String> {
    if selftest || is_test_mode() {
        return Ok(());
    }
    let Some(path) = state_file_path() else {
        return Ok(());
    };
    save_state_to(&path, state, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_state_atomic_and_bad_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "drvscan_state_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("state.json");

        let mut st = AppState {
            last_class_filter: "  Display  ".to_string(),
            third_party_only: true,
            last_backup_dir: r"  C:\Backups\Drivers  ".to_string(),
            last_scan_count: 42,
            last_third_party_count: 10,
            last_old_count: 3,
            last_run_utc: "2026-12-25T00:00:00Z".to_string(),
        };
        save_state_to(&path, &st, false).unwrap();
        let loaded = load_state_from(&path);
        st.sanitize();
        assert_eq!(loaded, st);

        // Write invalid JSON and confirm .json.bad fallback.
        fs::write(&path, b"{corrupt json").unwrap();
        let fallback = load_state_from(&path);
        assert_eq!(fallback, AppState::default());
        assert!(path.with_extension("json.bad").is_file());

        // Confirm skip_write prevents file creation.
        let skipped_path = dir.join("skipped.json");
        save_state_to(&skipped_path, &st, true).unwrap();
        assert!(!skipped_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}

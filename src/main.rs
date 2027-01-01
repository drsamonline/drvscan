use drvscan::{core, platform, state};

use serde_json::json;
use std::path::PathBuf;
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "drvscan {VERSION} - Windows Driver Inventory, Health Audit, Rescue & Backup Utility\n\
         \n\
         USAGE:\n\
         \tdrvscan [FLAGS] <COMMAND> [OPTIONS]\n\
         \n\
         FLAGS:\n\
         \t--version          Print version information\n\
         \t--check            Verify Windows Registry, PnP, and system API access\n\
         \t--selftest         Run internal self-tests without writing state\n\
         \t--json             Emit machine-readable JSON output\n\
         \t-h, --help         Show this help message\n\
         \n\
         COMMANDS:\n\
         \tscan [--class <name>] [--third-party]   List installed drivers & PnP status\n\
         \taudit                                   Audit problem codes, signing & age (>3y)\n\
         \tcheck-updates                           Query Windows Update Driver catalog\n\
         \tupdate [--all|<id>] [--dry-run]         Install offered Windows Update drivers\n\
         \texport <file> [--format json|csv|md] [--third-party] [--class <name>]\n\
         \t                                        Export the driver list to a file\n\
         \tsysinfo                                 Show OS, CPU, RAM, GPU, Disks & power plan\n\
         \tbackup <out_dir> [--third-party] [--verify]\n\
         \t                                        Export drivers + backup-manifest.json (optionally verify)\n\
         \tverify-backup <dir>                     Verify backup-manifest.json integrity\n\
         \trestore <dir>                           Install offline/backed-up .inf packages\n\
         \trestore-point [description]             Create a Windows System Restore Point\n\
         \tfix <audio|network|display|devices|ghost>\n\
         \t                                        Run targeted rescue/hot-fix diagnostics\n\
         \tboost [high-perf|balanced]              Switch Windows power plan"
    );
}

fn run_check(json_mode: bool) -> i32 {
    let reg_result = platform::enumerate_drivers();
    let sys = platform::collect_system_summary();

    match reg_result {
        Ok(drivers) => {
            if json_mode {
                let payload = json!({
                    "ok": true,
                    "version": VERSION,
                    "driver_count": drivers.len(),
                    "os": sys.os_name,
                    "total_memory_mb": sys.total_memory_mb,
                    "cpu_count": sys.cpu_count,
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "CHECK OK: {} driver(s) enumerated, {} ({} MB RAM, {} CPUs)",
                    drivers.len(),
                    sys.os_name,
                    sys.total_memory_mb,
                    sys.cpu_count
                );
            }
            0
        }
        Err(err) => {
            if json_mode {
                let payload = json!({ "ok": false, "error": err });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                eprintln!("CHECK FAILED: {err}");
            }
            1
        }
    }
}

fn run_selftest(json_mode: bool) -> i32 {
    let mut checks = Vec::new();

    // 1. Date parsing & 3-year age check
    let date_ok = core::parse_driver_date("06-21-2006") == Some((2006, 6, 21))
        && core::is_driver_older_than_years("06-21-2006", (2026, 12, 25), 3)
        && !core::is_driver_older_than_years("01-01-2026", (2026, 12, 25), 3);
    checks.push(("date_and_age_check", date_ok));

    // 2. Provider classification & audit
    let sample = vec![
        core::DriverRecord {
            class_guid: "{0000}".to_string(),
            class_name: "Display".to_string(),
            instance_id: "0000".to_string(),
            driver_desc: "Test Display".to_string(),
            provider_name: "Contoso".to_string(),
            driver_version: "1.0.0.0".to_string(),
            driver_date: "01-01-2020".to_string(),
            inf_path: "oem0.inf".to_string(),
            matching_device_id: "PCI\\TEST".to_string(),
            is_third_party: true,
            pnp_status: "Started".to_string(),
            problem_code: None,
            is_signed: true,
            signer_name: "Test Signer".to_string(),
        },
        core::DriverRecord {
            class_guid: "{0001}".to_string(),
            class_name: "System".to_string(),
            instance_id: "0000".to_string(),
            driver_desc: "Inbox Driver".to_string(),
            provider_name: "Microsoft".to_string(),
            driver_version: "10.0.0.1".to_string(),
            driver_date: "01-01-2026".to_string(),
            inf_path: "machine.inf".to_string(),
            matching_device_id: "ACPI\\TEST".to_string(),
            is_third_party: false,
            pnp_status: "Started".to_string(),
            problem_code: None,
            is_signed: true,
            signer_name: "Microsoft Windows".to_string(),
        },
    ];
    let report = core::audit_drivers(&sample, (2026, 12, 25));
    let audit_ok = report.total_drivers == 2
        && report.third_party_drivers == 1
        && report.microsoft_drivers == 1
        && report.old_drivers == 1;
    checks.push(("audit_logic", audit_ok));

    // 3. Registry & sysinfo live probe
    let live_ok =
        platform::enumerate_drivers().is_ok() && platform::collect_system_summary().cpu_count > 0;
    checks.push(("win32_inventory_and_sysinfo", live_ok));

    // 4. Temp backup + verify-backup roundtrip (never touches %APPDATA%\drvscan)
    let temp_dir = std::env::temp_dir().join(format!("drvscan_selftest_{}", process::id()));
    let fake_win = temp_dir.join("win");
    let backup_dir = temp_dir.join("out");
    let roundtrip_ok = (|| -> Result<bool, String> {
        std::fs::create_dir_all(fake_win.join("INF")).map_err(|e| e.to_string())?;
        std::fs::write(fake_win.join("INF").join("oem0.inf"), b"[Version]\r\n")
            .map_err(|e| e.to_string())?;
        let sys = platform::collect_system_summary();
        core::backup_drivers(&sample, &sys, &backup_dir, true, &fake_win)?;
        let verify = core::verify_backup_dir(&backup_dir)?;
        Ok(verify.ok && verify.verified_files >= 2)
    })()
    .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&temp_dir);
    checks.push(("backup_and_verify_roundtrip", roundtrip_ok));

    // 5. Export formats & update-id validation
    let export_ok = core::format_driver_export(&sample, "json")
        .map(|s| serde_json::from_str::<Vec<core::DriverRecord>>(&s).map(|v| v.len() == 2).unwrap_or(false))
        .unwrap_or(false)
        && core::format_driver_export(&sample, "csv")
            .map(|s| s.starts_with("class_name,driver_desc,") && s.contains("Contoso"))
            .unwrap_or(false)
        && core::format_driver_export(&sample, "md")
            .map(|s| s.contains("| Class | Device |") && s.contains("Test Display"))
            .unwrap_or(false)
        && core::is_valid_update_id("{11111111-2222-3333-4444-555555555555}")
        && !core::is_valid_update_id("bad'id")
        && core::update_result_text(2) == "succeeded"
        && core::update_result_text(4) == "failed";
    checks.push(("export_and_update_helpers", export_ok));

    let all_ok = checks.iter().all(|(_, ok)| *ok);
    if json_mode {
        let payload = json!({
            "ok": all_ok,
            "checks": checks.iter().map(|(n, ok)| json!({ "name": n, "ok": ok })).collect::<Vec<_>>()
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        for (name, ok) in &checks {
            println!("[{}] {name}", if *ok { "PASS" } else { "FAIL" });
        }
    }

    if all_ok {
        0
    } else {
        1
    }
}

fn run() -> i32 {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return 0;
    }

    let mut json_mode = false;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--json" => json_mode = true,
            "--version" | "-V" => {
                if json_mode || raw_args.iter().any(|a| a == "--json") {
                    println!("{}", json!({ "name": "drvscan", "version": VERSION }));
                } else {
                    println!("drvscan {VERSION}");
                }
                return 0;
            }
            "--help" | "-h" | "help" => {
                print_help();
                return 0;
            }
            "--check" => {
                let jm = raw_args.iter().any(|a| a == "--json");
                return run_check(jm);
            }
            "--selftest" => {
                let jm = raw_args.iter().any(|a| a == "--json");
                return run_selftest(jm);
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.is_empty() {
        print_help();
        return 0;
    }

    let cmd = positional[0].as_str();
    let rest = &positional[1..];

    match cmd {
        "scan" => {
            let mut class_filter: Option<String> = None;
            let mut third_party_only = false;
            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--third-party" => third_party_only = true,
                    "--class" => {
                        if idx + 1 >= rest.len() {
                            eprintln!("Error: --class requires a value");
                            return 2;
                        }
                        class_filter = Some(rest[idx + 1].clone());
                        idx += 1;
                    }
                    unknown => {
                        eprintln!("Error: unknown option '{unknown}' for scan");
                        return 2;
                    }
                }
                idx += 1;
            }

            let all = match platform::enumerate_drivers() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return 1;
                }
            };
            let filtered = core::filter_drivers(&all, class_filter.as_deref(), third_party_only);

            let mut st = state::load_state();
            st.last_class_filter = class_filter.unwrap_or_default();
            st.third_party_only = third_party_only;
            st.last_scan_count = filtered.len();
            st.last_third_party_count = filtered.iter().filter(|d| d.is_third_party).count();
            st.last_run_utc = core::current_utc_iso();
            let _ = state::save_state(&st, false);

            if json_mode {
                println!("{}", serde_json::to_string_pretty(&filtered).unwrap());
            } else {
                print!("{}", core::format_drivers_table(&filtered));
            }
            0
        }
        "audit" => {
            let all = match platform::enumerate_drivers() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return 1;
                }
            };
            let report = core::audit_drivers(&all, core::current_utc_date());

            let mut st = state::load_state();
            st.last_scan_count = report.total_drivers;
            st.last_third_party_count = report.third_party_drivers;
            st.last_old_count = report.old_drivers;
            st.last_run_utc = core::current_utc_iso();
            let _ = state::save_state(&st, false);

            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_audit_report(&report));
            }
            0
        }
        "sysinfo" => {
            let sys = platform::collect_system_summary();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&sys).unwrap());
            } else {
                print!("{}", core::format_sysinfo(&sys));
            }
            0
        }
        "backup" => {
            if rest.is_empty() {
                eprintln!("Error: backup requires <out_dir>");
                return 2;
            }
            let mut out_dir: Option<PathBuf> = None;
            let mut third_party_only = false;
            let mut verify_after = false;
            for arg in rest {
                if arg == "--third-party" {
                    third_party_only = true;
                } else if arg == "--verify" {
                    verify_after = true;
                } else if out_dir.is_none() {
                    out_dir = Some(PathBuf::from(arg));
                } else {
                    eprintln!("Error: unexpected argument '{arg}'");
                    return 2;
                }
            }
            let Some(out_dir) = out_dir else {
                eprintln!("Error: backup requires <out_dir>");
                return 2;
            };

            let all = match platform::enumerate_drivers() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return 1;
                }
            };
            let sys = platform::collect_system_summary();
            let win_dir = platform::windows_directory();
            match core::backup_drivers(&all, &sys, &out_dir, third_party_only, &win_dir) {
                Ok(manifest) => {
                    let mut st = state::load_state();
                    st.last_backup_dir = out_dir.to_string_lossy().to_string();
                    st.third_party_only = third_party_only;
                    st.last_run_utc = core::current_utc_iso();
                    let _ = state::save_state(&st, false);

                    if verify_after {
                        match core::verify_backup_dir(&out_dir) {
                            Ok(vr) => {
                                if json_mode {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "manifest": manifest,
                                            "verify": vr
                                        }))
                                        .unwrap()
                                    );
                                } else {
                                    println!(
                                        "Backup complete: {} driver(s), {} file(s), {} bytes -> {}",
                                        manifest.driver_count,
                                        manifest.total_files,
                                        manifest.total_bytes,
                                        out_dir.join("backup-manifest.json").display()
                                    );
                                    print!("{}", core::format_verify_report(&vr));
                                }
                                return if vr.ok { 0 } else { 1 };
                            }
                            Err(e) => {
                                if json_mode {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "ok": false,
                                            "error": format!("Backup verification failed: {e}"),
                                            "manifest": manifest
                                        }))
                                        .unwrap()
                                    );
                                } else {
                                    eprintln!("Backup verification failed: {e}");
                                }
                                return 1;
                            }
                        }
                    }
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
                    } else {
                        println!(
                            "Backup complete: {} driver(s), {} file(s), {} bytes -> {}",
                            manifest.driver_count,
                            manifest.total_files,
                            manifest.total_bytes,
                            out_dir.join("backup-manifest.json").display()
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Backup failed: {e}");
                    1
                }
            }
        }
        "verify-backup" => {
            if rest.len() != 1 {
                eprintln!("Error: verify-backup requires <dir>");
                return 2;
            }
            let dir = PathBuf::from(&rest[0]);
            match core::verify_backup_dir(&dir) {
                Ok(report) => {
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    } else {
                        print!("{}", core::format_verify_report(&report));
                    }
                    if report.ok {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("Verification failed: {e}");
                    1
                }
            }
        }
        "check-updates" => {
            let report = platform::check_driver_updates();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_update_check(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        "update" => {
            let mut all = false;
            let mut dry_run = false;
            let mut selector: Option<String> = None;
            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--all" => all = true,
                    "--dry-run" => dry_run = true,
                    flag if flag.starts_with('-') => {
                        eprintln!("Error: unknown option '{flag}' for update");
                        return 2;
                    }
                    val => {
                        if selector.is_some() {
                            eprintln!("Error: update accepts only one update ID (or --all)");
                            return 2;
                        }
                        selector = Some(val.to_string());
                    }
                }
                idx += 1;
            }
            if all && selector.is_some() {
                eprintln!("Error: use either --all or a single update ID, not both");
                return 2;
            }
            if !all && selector.is_none() {
                eprintln!("Usage: drvscan update [--all|<id>] [--dry-run]");
                return 2;
            }
            let report = platform::install_driver_updates(selector.as_deref(), all, dry_run);
            let mut st = state::load_state();
            st.last_run_utc = core::current_utc_iso();
            let _ = state::save_state(&st, false);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_update_install_report(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        "export" => {
            let mut out_file: Option<PathBuf> = None;
            let mut format: Option<String> = None;
            let mut third_party_only = false;
            let mut class_filter: Option<String> = None;
            let mut idx = 0;
            while idx < rest.len() {
                match rest[idx].as_str() {
                    "--third-party" => third_party_only = true,
                    "--format" => {
                        if idx + 1 >= rest.len() {
                            eprintln!("Error: --format requires json|csv|md");
                            return 2;
                        }
                        format = Some(rest[idx + 1].clone());
                        idx += 1;
                    }
                    "--class" => {
                        if idx + 1 >= rest.len() {
                            eprintln!("Error: --class requires a value");
                            return 2;
                        }
                        class_filter = Some(rest[idx + 1].clone());
                        idx += 1;
                    }
                    flag if flag.starts_with('-') => {
                        eprintln!("Error: unknown option '{flag}' for export");
                        return 2;
                    }
                    val => {
                        if out_file.is_some() {
                            eprintln!("Error: export accepts one output file");
                            return 2;
                        }
                        out_file = Some(PathBuf::from(val));
                    }
                }
                idx += 1;
            }
            let Some(out_file) = out_file else {
                eprintln!("Usage: drvscan export <file> [--format json|csv|md] [--third-party] [--class <name>]");
                return 2;
            };
            let fmt = format
                .unwrap_or_else(|| {
                    out_file
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.to_ascii_lowercase())
                        .filter(|e| matches!(e.as_str(), "json" | "csv" | "md"))
                        .unwrap_or_else(|| "json".to_string())
                })
                .to_ascii_lowercase();
            if !matches!(fmt.as_str(), "json" | "csv" | "md") {
                eprintln!("Error: unsupported format '{fmt}'. Use json, csv or md.");
                return 2;
            }
            let all = match platform::enumerate_drivers() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return 1;
                }
            };
            let filtered = core::filter_drivers(&all, class_filter.as_deref(), third_party_only);
            let body = match core::format_driver_export(&filtered, &fmt) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return 1;
                }
            };
            if let Some(parent) = out_file.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!("Error: failed to create export folder: {e}");
                        return 1;
                    }
                }
            }
            if let Err(e) = std::fs::write(&out_file, body.as_bytes()) {
                eprintln!("Error: failed to write '{}': {e}", out_file.display());
                return 1;
            }
            let mut st = state::load_state();
            st.last_class_filter = class_filter.unwrap_or_default();
            st.third_party_only = third_party_only;
            st.last_run_utc = core::current_utc_iso();
            let _ = state::save_state(&st, false);
            if json_mode {
                let payload = json!({
                    "ok": true,
                    "path": out_file.display().to_string(),
                    "format": fmt,
                    "count": filtered.len(),
                    "bytes": body.len(),
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "Exported {} driver(s) -> {} ({fmt}, {} bytes)",
                    filtered.len(),
                    out_file.display(),
                    body.len()
                );
            }
            0
        }
        "restore" => {
            if rest.len() != 1 {
                eprintln!("Error: restore requires <dir>");
                return 2;
            }
            let dir = PathBuf::from(&rest[0]);
            let report = platform::restore_drivers(&dir);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_restore_report(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        "restore-point" => {
            let desc = if rest.is_empty() {
                "drvscan restore point".to_string()
            } else {
                rest.join(" ")
            };
            let report = platform::create_restore_point(&desc);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_restore_point_report(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        "fix" => {
            if rest.len() != 1 {
                eprintln!("Error: fix requires <audio|network|display|devices|ghost>");
                return 2;
            }
            let report = platform::run_fix(&rest[0]);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_fix_report(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        "boost" => {
            let mode = rest.first().map(|s| s.as_str()).unwrap_or("high-perf");
            let report = platform::set_power_plan(mode);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                print!("{}", core::format_power_plan_report(&report));
            }
            if report.ok {
                0
            } else {
                1
            }
        }
        unknown => {
            eprintln!("Error: unknown command '{unknown}'");
            print_help();
            2
        }
    }
}

fn main() {
    process::exit(run());
}

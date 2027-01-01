use crate::core::{
    is_microsoft_provider, is_valid_update_id, merge_pnp_and_signers, parse_pnputil_devices,
    parse_pnputil_drivers, update_result_text, DiskSummary, DriverRecord, DriverUpdateInstallResult,
    DriverUpdateItem, FixReport, PnPDeviceInfo, PowerPlanReport, RestorePointReport, RestoreReport,
    SystemSummary, UpdateCheckReport, UpdateInstallReport,
};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayDevicesW, EnumDisplaySettingsW, DEVMODEW, DISPLAY_DEVICEW, ENUM_CURRENT_SETTINGS,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, PROCESSOR_ARCHITECTURE_AMD64,
    PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DRIVE_FIXED: u32 = 3;

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

/// Encodes a Rust string slice as a null-terminated UTF-16 buffer for Win32 APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a null-terminated UTF-16 slice into a trimmed Rust `String`.
pub fn from_wide(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn run_hidden(program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to launch {program}: {e}"))?;
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((code, stdout, stderr))
}

fn open_hklm_read(subkey: &str) -> Result<RegKey, u32> {
    let wide = to_wide(subkey);
    let mut handle: HKEY = null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut handle) };
    if status == ERROR_SUCCESS {
        Ok(RegKey(handle))
    } else {
        Err(status)
    }
}

fn open_subkey_read(parent: HKEY, subkey: &str) -> Result<RegKey, u32> {
    let wide = to_wide(subkey);
    let mut handle: HKEY = null_mut();
    let status = unsafe { RegOpenKeyExW(parent, wide.as_ptr(), 0, KEY_READ, &mut handle) };
    if status == ERROR_SUCCESS {
        Ok(RegKey(handle))
    } else {
        Err(status)
    }
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                key,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_SUCCESS {
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        index += 1;
    }
    names
}

fn query_reg_string(key: HKEY, value_name: Option<&str>) -> Option<String> {
    let wide_name = value_name.map(to_wide);
    let name_ptr = wide_name.as_ref().map_or(null(), |v| v.as_ptr());

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_ptr,
            null(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }

    let word_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; word_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_ptr,
            null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    Some(from_wide(&buf).trim().to_string())
}

fn query_reg_dword(key: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = to_wide(value_name);
    let mut reg_type = 0u32;
    let mut val = 0u32;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            wide_name.as_ptr(),
            null(),
            &mut reg_type,
            (&mut val as *mut u32) as *mut u8,
            &mut byte_len,
        )
    };
    if status == ERROR_SUCCESS && byte_len == 4 {
        Some(val)
    } else {
        None
    }
}

/// Enumerates installed Windows drivers from `HKLM\SYSTEM\CurrentControlSet\Control\Class`
/// and correlates them with `pnputil /enum-devices /connected` and `pnputil /enum-drivers`.
pub fn enumerate_drivers() -> Result<Vec<DriverRecord>, String> {
    const CLASS_ROOT: &str = "SYSTEM\\CurrentControlSet\\Control\\Class";
    let root_key = open_hklm_read(CLASS_ROOT)
        .map_err(|code| format!("Failed to open HKLM\\{CLASS_ROOT} (Win32 error {code})"))?;

    let class_guids = enum_subkeys(root_key.0);
    let mut records = Vec::new();

    for guid in class_guids {
        let Ok(class_key) = open_subkey_read(root_key.0, &guid) else {
            continue;
        };

        let class_name = query_reg_string(class_key.0, Some("Class"))
            .filter(|s| !s.is_empty())
            .or_else(|| query_reg_string(class_key.0, None))
            .unwrap_or_else(|| guid.clone());

        let subkeys = enum_subkeys(class_key.0);
        for sub in subkeys {
            if !sub.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(inst_key) = open_subkey_read(class_key.0, &sub) else {
                continue;
            };

            let driver_desc = query_reg_string(inst_key.0, Some("DriverDesc")).unwrap_or_default();
            let provider_name =
                query_reg_string(inst_key.0, Some("ProviderName")).unwrap_or_default();
            let driver_version =
                query_reg_string(inst_key.0, Some("DriverVersion")).unwrap_or_default();
            let driver_date = query_reg_string(inst_key.0, Some("DriverDate")).unwrap_or_default();
            let inf_path = query_reg_string(inst_key.0, Some("InfPath")).unwrap_or_default();
            let matching_device_id =
                query_reg_string(inst_key.0, Some("MatchingDeviceId")).unwrap_or_default();

            let is_third_party =
                !provider_name.trim().is_empty() && !is_microsoft_provider(&provider_name);

            records.push(DriverRecord {
                class_guid: guid.clone(),
                class_name: class_name.clone(),
                instance_id: sub,
                driver_desc,
                provider_name,
                driver_version,
                driver_date,
                inf_path,
                matching_device_id,
                is_third_party,
                pnp_status: String::new(),
                problem_code: None,
                is_signed: false,
                signer_name: String::new(),
            });
        }
    }

    let pnp_devices = run_hidden("pnputil", &["/enum-devices", "/connected"])
        .map(|(_, out, _)| parse_pnputil_devices(&out))
        .unwrap_or_default();
    let signers = run_hidden("pnputil", &["/enum-drivers"])
        .map(|(_, out, _)| parse_pnputil_drivers(&out))
        .unwrap_or_default();

    merge_pnp_and_signers(&mut records, &pnp_devices, &signers);

    records.sort_by(|a, b| {
        a.class_name
            .to_ascii_lowercase()
            .cmp(&b.class_name.to_ascii_lowercase())
            .then_with(|| {
                a.driver_desc
                    .to_ascii_lowercase()
                    .cmp(&b.driver_desc.to_ascii_lowercase())
            })
    });

    Ok(records)
}

fn collect_gpus_from_registry() -> Vec<String> {
    let mut gpus = Vec::new();
    let Ok(disp_key) = open_hklm_read(
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}",
    ) else {
        return gpus;
    };
    for sub in enum_subkeys(disp_key.0) {
        if !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(inst) = open_subkey_read(disp_key.0, &sub) {
            if let Some(desc) = query_reg_string(inst.0, Some("DriverDesc")) {
                if !desc.is_empty() && !gpus.contains(&desc) {
                    gpus.push(desc);
                }
            }
        }
    }
    gpus
}

fn collect_fixed_disks() -> Vec<DiskSummary> {
    let mut disks = Vec::new();
    let mut buf = [0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return disks;
    }

    let mut pos = 0;
    while pos < len {
        let end = buf[pos..len]
            .iter()
            .position(|&c| c == 0)
            .map(|p| pos + p)
            .unwrap_or(len);
        if end == pos {
            break;
        }
        let drive_slice = &buf[pos..=end];
        let drive_type = unsafe { GetDriveTypeW(drive_slice.as_ptr()) };
        if drive_type == DRIVE_FIXED {
            let mut free_avail: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    drive_slice.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            if ok != 0 {
                let drive_str = from_wide(&buf[pos..end]);
                disks.push(DiskSummary {
                    drive: drive_str,
                    total_gb: total_bytes / (1024 * 1024 * 1024),
                    free_gb: total_free / (1024 * 1024 * 1024),
                });
            }
        }
        pos = end + 1;
    }
    disks
}

fn parse_active_power_scheme(output: &str) -> (String, String) {
    for line in output.lines() {
        if let Some(idx) = line.find("GUID:") {
            let rest = line[idx + 5..].trim();
            let mut parts = rest.splitn(2, char::is_whitespace);
            let guid = parts.next().unwrap_or("").trim().to_string();
            let name = parts
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('(')
                .trim_end_matches('*')
                .trim()
                .trim_end_matches(')')
                .trim()
                .to_string();
            if !guid.is_empty() {
                return (guid, name);
            }
        }
    }
    (String::new(), String::new())
}

/// Collects OS version, CPU, memory, GPU, disk, and active power plan using Win32 APIs.
pub fn collect_system_summary() -> SystemSummary {
    let mut mem_status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    mem_status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem_status) } != 0;

    let mut sys_info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut sys_info) };

    let arch = unsafe {
        match sys_info.Anonymous.Anonymous.wProcessorArchitecture {
            PROCESSOR_ARCHITECTURE_AMD64 => "x64",
            PROCESSOR_ARCHITECTURE_ARM64 => "ARM64",
            PROCESSOR_ARCHITECTURE_INTEL => "x86",
            _ => "Unknown",
        }
    };

    let cpu_name = open_hklm_read("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0")
        .ok()
        .and_then(|k| query_reg_string(k.0, Some("ProcessorNameString")))
        .unwrap_or_default();

    let (os_name, os_version, os_build) =
        if let Ok(key) = open_hklm_read("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") {
            let name = query_reg_string(key.0, Some("ProductName"))
                .unwrap_or_else(|| "Windows".to_string());
            let ver = query_reg_string(key.0, Some("DisplayVersion"))
                .or_else(|| query_reg_string(key.0, Some("ReleaseId")))
                .unwrap_or_else(|| "Unknown".to_string());
            let build = query_reg_string(key.0, Some("CurrentBuildNumber"))
                .or_else(|| query_reg_string(key.0, Some("CurrentBuild")))
                .unwrap_or_else(|| "0".to_string());
            let ubr = query_reg_dword(key.0, "UBR");
            let full_build = match ubr {
                Some(u) => format!("{build}.{u}"),
                None => build,
            };
            (name, ver, full_build)
        } else {
            (
                "Windows".to_string(),
                "Unknown".to_string(),
                "0".to_string(),
            )
        };

    let active_power_plan = run_hidden("powercfg", &["/getactivescheme"])
        .map(|(_, out, _)| {
            let (guid, name) = parse_active_power_scheme(&out);
            if name.is_empty() {
                guid
            } else if guid.is_empty() {
                name
            } else {
                format!("{name} ({guid})")
            }
        })
        .unwrap_or_default();

    SystemSummary {
        os_name,
        os_version,
        os_build,
        architecture: arch.to_string(),
        cpu_name,
        cpu_count: sys_info.dwNumberOfProcessors,
        total_memory_mb: if mem_ok {
            mem_status.ullTotalPhys / (1024 * 1024)
        } else {
            0
        },
        available_memory_mb: if mem_ok {
            mem_status.ullAvailPhys / (1024 * 1024)
        } else {
            0
        },
        memory_load_percent: if mem_ok { mem_status.dwMemoryLoad } else { 0 },
        gpus: collect_gpus_from_registry(),
        disks: collect_fixed_disks(),
        active_power_plan,
    }
}

/// Queries the Windows Update Driver catalog via `Microsoft.Update.Session` COM in PowerShell.
pub fn check_driver_updates() -> UpdateCheckReport {
    let ps_script = r#"
$ErrorActionPreference = 'Stop'
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $res = $searcher.Search("IsInstalled=0 and Type='Driver'")
    $items = @()
    foreach ($u in $res.Updates) {
        $items += [PSCustomObject]@{
            title = [string]$u.Title
            driver_class = [string]$u.DriverClass
            manufacturer = [string]$u.DriverManufacturer
            model = [string]$u.DriverModel
            version = [string]$u.DriverVerVersion
            date = if ($u.DriverVerDate) { $u.DriverVerDate.ToString('yyyy-MM-dd') } else { '' }
            is_mandatory = [bool]$u.IsMandatory
            reboot_required = [bool]$u.RebootRequired
            update_id = if ($u.Identity) { [string]$u.Identity.UpdateID } else { '' }
        }
    }
    if ($items.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($items) -Compress }
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
"#;

    match run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_script],
    ) {
        Ok((0, stdout, _stderr)) => {
            let trimmed = stdout.trim();
            if trimmed.is_empty() || trimmed == "[]" {
                return UpdateCheckReport {
                    ok: true,
                    source: "Microsoft.Update.Session".to_string(),
                    updates_available: 0,
                    updates: Vec::new(),
                    note: "No driver updates currently offered by Windows Update.".to_string(),
                };
            }
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => {
                    let arr = match val {
                        serde_json::Value::Array(a) => a,
                        obj @ serde_json::Value::Object(_) => vec![obj],
                        _ => Vec::new(),
                    };
                    let mut updates = Vec::new();
                    for item in arr {
                        updates.push(DriverUpdateItem {
                            title: item["title"].as_str().unwrap_or("").to_string(),
                            driver_class: item["driver_class"].as_str().unwrap_or("").to_string(),
                            manufacturer: item["manufacturer"].as_str().unwrap_or("").to_string(),
                            model: item["model"].as_str().unwrap_or("").to_string(),
                            version: item["version"].as_str().unwrap_or("").to_string(),
                            date: item["date"].as_str().unwrap_or("").to_string(),
                            is_mandatory: item["is_mandatory"].as_bool().unwrap_or(false),
                            reboot_required: item["reboot_required"].as_bool().unwrap_or(false),
                            update_id: item["update_id"].as_str().unwrap_or("").to_string(),
                        });
                    }
                    let count = updates.len();
                    UpdateCheckReport {
                        ok: true,
                        source: "Microsoft.Update.Session".to_string(),
                        updates_available: count,
                        updates,
                        note: format!("{count} driver update(s) found via Windows Update."),
                    }
                }
                Err(e) => UpdateCheckReport {
                    ok: false,
                    source: "Microsoft.Update.Session".to_string(),
                    updates_available: 0,
                    updates: Vec::new(),
                    note: format!("Failed to parse Windows Update response: {e}"),
                },
            }
        }
        Ok((_, _, stderr)) => UpdateCheckReport {
            ok: false,
            source: "Microsoft.Update.Session".to_string(),
            updates_available: 0,
            updates: Vec::new(),
            note: format!(
                "Windows Update query failed: {}",
                stderr.lines().next().unwrap_or("Unknown error").trim()
            ),
        },
        Err(e) => UpdateCheckReport {
            ok: false,
            source: "Microsoft.Update.Session".to_string(),
            updates_available: 0,
            updates: Vec::new(),
            note: e,
        },
    }
}

/// Installs offered Windows Update driver updates (all or one `update_id`), with dry-run support.
pub fn install_driver_updates(selector: Option<&str>, all: bool, dry_run: bool) -> UpdateInstallReport {
    let requested = if all {
        "all".to_string()
    } else {
        selector.unwrap_or("").trim().to_string()
    };
    let base = |ok: bool, note: String| UpdateInstallReport {
        ok,
        dry_run,
        requested: requested.clone(),
        installed: 0,
        failed: 0,
        reboot_required: false,
        results: Vec::new(),
        note,
    };

    if !all {
        if requested.is_empty() {
            return base(false, "Specify a Windows Update driver ID or --all.".to_string());
        }
        if !is_valid_update_id(&requested) {
            return base(false, "Invalid update ID: only letters, digits, '-', '_', '{' and '}' are allowed.".to_string());
        }
    }

    let offered = check_driver_updates();
    if !offered.ok {
        return base(false, format!("Windows Update query failed: {}", offered.note));
    }
    let selected: Vec<&DriverUpdateItem> = if all {
        offered.updates.iter().collect()
    } else {
        offered
            .updates
            .iter()
            .filter(|u| u.update_id.eq_ignore_ascii_case(&requested))
            .collect()
    };

    if selected.is_empty() {
        let note = if all {
            "No driver updates currently offered by Windows Update.".to_string()
        } else {
            format!("Update ID '{requested}' is not currently offered by Windows Update.")
        };
        return UpdateInstallReport {
            ok: all,
            dry_run,
            requested,
            installed: 0,
            failed: 0,
            reboot_required: false,
            results: Vec::new(),
            note,
        };
    }

    if dry_run {
        let results: Vec<DriverUpdateInstallResult> = selected
            .iter()
            .map(|u| DriverUpdateInstallResult {
                update_id: u.update_id.clone(),
                title: u.title.clone(),
                result_code: 0,
                result_text: "would install".to_string(),
                reboot_required: u.reboot_required,
            })
            .collect();
        return UpdateInstallReport {
            ok: true,
            dry_run: true,
            requested,
            installed: 0,
            failed: 0,
            reboot_required: selected.iter().any(|u| u.reboot_required),
            results,
            note: format!(
                "Dry run: {} driver update(s) would be installed.",
                selected.len()
            ),
        };
    }

    let filter_line = if all {
        String::new()
    } else {
        format!(
            "if ([string]$u.Identity.UpdateID -ne '{}') {{ continue }}",
            requested
        )
    };
    let ps_script = r#"
$ErrorActionPreference = 'Stop'
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $res = $searcher.Search("IsInstalled=0 and Type='Driver'")
    $col = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $res.Updates) {
        __FILTER__
        if (-not $u.EulaAccepted) { try { $u.AcceptEula() } catch {} }
        [void]$col.Add($u)
    }
    if ($col.Count -eq 0) { '[]' } else {
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $col
        [void]$downloader.Download()
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $col
        $ires = $installer.Install()
        $out = @()
        for ($i = 0; $i -lt $col.Count; $i++) {
            $r = $ires.GetUpdateResult($i)
            $out += [PSCustomObject]@{
                update_id = [string]$col.Item($i).Identity.UpdateID
                title = [string]$col.Item($i).Title
                result_code = [int]$r.ResultCode
                reboot_required = [bool]$r.RebootRequired
            }
        }
        ConvertTo-Json -InputObject @($out) -Compress
    }
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
"#
    .replace("__FILTER__", &filter_line);

    match run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_script.as_str()],
    ) {
        Ok((0, stdout, _stderr)) => {
            let trimmed = stdout.trim();
            if trimmed.is_empty() || trimmed == "[]" {
                return base(true, "No matching driver updates were installed.".to_string());
            }
            let val = match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    return base(
                        false,
                        format!("Failed to parse Windows Update install response: {e}"),
                    )
                }
            };
            let arr = match val {
                serde_json::Value::Array(a) => a,
                obj @ serde_json::Value::Object(_) => vec![obj],
                _ => Vec::new(),
            };
            let mut results = Vec::new();
            for item in arr {
                let code = item["result_code"].as_i64().unwrap_or(0) as i32;
                results.push(DriverUpdateInstallResult {
                    update_id: item["update_id"].as_str().unwrap_or("").to_string(),
                    title: item["title"].as_str().unwrap_or("").to_string(),
                    result_code: code,
                    result_text: update_result_text(code).to_string(),
                    reboot_required: item["reboot_required"].as_bool().unwrap_or(false),
                });
            }
            let installed = results
                .iter()
                .filter(|r| r.result_code == 2 || r.result_code == 3)
                .count();
            let failed = results
                .iter()
                .filter(|r| r.result_code != 2 && r.result_code != 3)
                .count();
            let reboot_required = results.iter().any(|r| r.reboot_required);
            UpdateInstallReport {
                ok: failed == 0,
                dry_run: false,
                requested,
                installed,
                failed,
                reboot_required,
                note: format!("Installed {installed} driver update(s), {failed} failed."),
                results,
            }
        }
        Ok((_, _, stderr)) => base(
            false,
            format!(
                "Windows Update install failed: {}",
                stderr.lines().next().unwrap_or("Unknown error").trim()
            ),
        ),
        Err(e) => base(false, e),
    }
}

/// Installs backed-up or offline `.inf` driver packages via `pnputil /add-driver <dir>\*.inf /subdirs /install`.
pub fn restore_drivers(dir: &Path) -> RestoreReport {
    let dir_str = dir.to_string_lossy().to_string();
    if !dir.is_dir() {
        return RestoreReport {
            source_dir: dir_str,
            ok: false,
            exit_code: 2,
            summary: "Selected path is not an existing directory.".to_string(),
            raw_output: String::new(),
        };
    }

    let pattern = dir.join("*.inf").to_string_lossy().to_string();
    match run_hidden(
        "pnputil",
        &["/add-driver", &pattern, "/subdirs", "/install"],
    ) {
        Ok((code, stdout, stderr)) => {
            let combined = if stderr.trim().is_empty() {
                stdout.clone()
            } else {
                format!("{stdout}\n{stderr}")
            };
            let ok = code == 0 || code == 3010;
            let summary = if code == 0 {
                "Driver packages installed successfully.".to_string()
            } else if code == 3010 {
                "Driver packages installed; a system reboot is required.".to_string()
            } else {
                format!(
                    "pnputil returned exit code {code} (administrator privileges may be required)."
                )
            };
            RestoreReport {
                source_dir: dir_str,
                ok,
                exit_code: code,
                summary,
                raw_output: combined,
            }
        }
        Err(e) => RestoreReport {
            source_dir: dir_str,
            ok: false,
            exit_code: -1,
            summary: e,
            raw_output: String::new(),
        },
    }
}

/// Runs a rescue/hot-fix operation: `audio`, `network`, `display`, `devices`, or `ghost`.
pub fn run_fix(target: &str) -> FixReport {
    match target.trim().to_ascii_lowercase().as_str() {
        "audio" => fix_audio(),
        "network" | "net" => fix_network(),
        "display" | "gpu" | "video" => fix_display(),
        "devices" | "dev" => fix_devices(),
        "ghost" | "disconnected" => fix_ghost(),
        other => FixReport {
            target: other.to_string(),
            ok: false,
            summary: format!(
                "Unknown fix target '{other}'. Expected audio, network, display, devices, or ghost."
            ),
            details: Vec::new(),
        },
    }
}

fn fix_display() -> FixReport {
    let mut details = Vec::new();
    let gpus = collect_gpus_from_registry();
    if !gpus.is_empty() {
        details.push(format!("Registry Display Adapter(s): {}", gpus.join("; ")));
    }

    let mut active_modes = 0usize;
    let mut dev_idx = 0u32;
    loop {
        let mut dd: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
        dd.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(null(), dev_idx, &mut dd, 0) } == 0 {
            break;
        }
        dev_idx += 1;

        let dev_name = from_wide(&dd.DeviceName);
        let dev_desc = from_wide(&dd.DeviceString);
        let mut dm: DEVMODEW = unsafe { std::mem::zeroed() };
        dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(dd.DeviceName.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) }
            != 0
        {
            active_modes += 1;
            details.push(format!(
                "Active Display [{dev_name}]: {dev_desc} -> {}x{} @ {} Hz ({}-bit)",
                dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency, dm.dmBitsPerPel
            ));
        } else if !dev_desc.trim().is_empty() {
            details.push(format!(
                "Adapter [{dev_name}]: {dev_desc} (inactive/detached)"
            ));
        }
    }

    if active_modes == 0 {
        let mut dm: DEVMODEW = unsafe { std::mem::zeroed() };
        dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(null(), ENUM_CURRENT_SETTINGS, &mut dm) } != 0 {
            active_modes += 1;
            details.push(format!(
                "Primary Display Mode: {}x{} @ {} Hz ({}-bit)",
                dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency, dm.dmBitsPerPel
            ));
        }
    }

    let display_devs: Vec<PnPDeviceInfo> = run_hidden("pnputil", &["/enum-devices", "/connected"])
        .map(|(_, out, _)| {
            parse_pnputil_devices(&out)
                .into_iter()
                .filter(|d| d.class_name.eq_ignore_ascii_case("Display"))
                .collect()
        })
        .unwrap_or_default();

    let mut problem_count = 0usize;
    for d in &display_devs {
        let prob = match d.problem_code.filter(|&c| c != 0) {
            Some(c) => {
                problem_count += 1;
                format!(" [Problem {c}]")
            }
            None => String::new(),
        };
        details.push(format!(
            "PnP Display: {} ({}, INF: {}){}",
            d.device_desc,
            d.status,
            if d.driver_name.is_empty() {
                "none"
            } else {
                &d.driver_name
            },
            prob
        ));
    }

    let ok = (active_modes > 0 || !gpus.is_empty()) && problem_count == 0;
    let summary = if problem_count > 0 {
        format!(
            "Enumerated {active_modes} active display mode(s); {problem_count} display device(s) reporting errors."
        )
    } else if active_modes > 0 {
        format!("Enumerated {active_modes} active display mode(s); no display errors detected.")
    } else {
        "No active display mode reported by EnumDisplaySettingsW.".to_string()
    };

    FixReport {
        target: "display".to_string(),
        ok,
        summary,
        details,
    }
}

fn fix_audio() -> FixReport {
    let mut details = Vec::new();
    let endpoints: Vec<PnPDeviceInfo> = run_hidden("pnputil", &["/enum-devices", "/connected"])
        .map(|(_, out, _)| {
            parse_pnputil_devices(&out)
                .into_iter()
                .filter(|d| {
                    d.class_name.eq_ignore_ascii_case("AudioEndpoint")
                        || d.class_name.eq_ignore_ascii_case("MEDIA")
                })
                .collect()
        })
        .unwrap_or_default();

    details.push(format!(
        "Detected {} connected audio/media endpoint(s):",
        endpoints.len()
    ));
    for ep in &endpoints {
        let prob = ep
            .problem_code
            .map(|c| format!(" [Problem {c}]"))
            .unwrap_or_default();
        details.push(format!(
            "  - {} ({}, {}){}",
            ep.device_desc, ep.class_name, ep.status, prob
        ));
    }

    let ps = "Restart-Service -Name AudioEndpointBuilder,Audiosrv -Force -ErrorAction Stop; Get-Service AudioEndpointBuilder,Audiosrv | ForEach-Object { \"$($_.Name): $($_.Status)\" }";
    let (svc_ok, svc_msg) = match run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    ) {
        Ok((0, stdout, _)) => {
            for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
                details.push(format!("Service -> {}", line.trim()));
            }
            (true, "Audio services restarted successfully.".to_string())
        }
        Ok((_, _, stderr)) => {
            let err_line = stderr
                .lines()
                .next()
                .unwrap_or("Access denied")
                .trim()
                .to_string();
            details.push(format!("Service restart note: {err_line}"));
            (
                false,
                "Checked audio endpoints; restarting Audiosrv/AudioEndpointBuilder requires elevation.".to_string(),
            )
        }
        Err(e) => {
            details.push(format!("Service restart error: {e}"));
            (false, e)
        }
    };

    FixReport {
        target: "audio".to_string(),
        ok: svc_ok,
        summary: svc_msg,
        details,
    }
}

fn fix_network() -> FixReport {
    let mut details = Vec::new();
    let flush_ok = match run_hidden("ipconfig", &["/flushdns"]) {
        Ok((code, stdout, stderr)) => {
            for line in stdout.lines().chain(stderr.lines()) {
                let t = line.trim();
                if !t.is_empty() {
                    details.push(t.to_string());
                }
            }
            code == 0
        }
        Err(e) => {
            details.push(e);
            false
        }
    };

    if let Ok((_, iface_out, _)) = run_hidden("netsh", &["interface", "show", "interface"]) {
        details.push("Network Interfaces:".to_string());
        for line in iface_out.lines().filter(|l| !l.trim().is_empty()) {
            details.push(format!("  {}", line.trim_end()));
        }
    }

    if let Ok((_, dns_out, _)) = run_hidden("netsh", &["interface", "ip", "show", "dns"]) {
        details.push("DNS Configuration:".to_string());
        for line in dns_out.lines().filter(|l| !l.trim().is_empty()) {
            details.push(format!("  {}", line.trim_end()));
        }
    }

    FixReport {
        target: "network".to_string(),
        ok: flush_ok,
        summary: if flush_ok {
            "DNS resolver cache flushed and active network/DNS status collected.".to_string()
        } else {
            "Network diagnostic collected (DNS flush returned non-zero status).".to_string()
        },
        details,
    }
}

fn fix_devices() -> FixReport {
    let mut details = Vec::new();
    let scan_ok = match run_hidden("pnputil", &["/scan-devices"]) {
        Ok((code, stdout, stderr)) => {
            for line in stdout.lines().chain(stderr.lines()) {
                let t = line.trim();
                if !t.is_empty() {
                    details.push(t.to_string());
                }
            }
            code == 0
        }
        Err(e) => {
            details.push(e);
            false
        }
    };

    let problem_devs: Vec<PnPDeviceInfo> = run_hidden("pnputil", &["/enum-devices", "/connected"])
        .map(|(_, out, _)| {
            parse_pnputil_devices(&out)
                .into_iter()
                .filter(|d| {
                    d.problem_code.is_some_and(|c| c != 0)
                        || d.status.eq_ignore_ascii_case("Problem")
                })
                .collect()
        })
        .unwrap_or_default();

    details.push(format!("Devices with errors: {}", problem_devs.len()));
    for d in &problem_devs {
        let code = d
            .problem_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "?".to_string());
        details.push(format!(
            "  - [{}] {} (Code {}, INF: {})",
            d.class_name,
            d.device_desc,
            code,
            if d.driver_name.is_empty() {
                "none"
            } else {
                &d.driver_name
            }
        ));
    }

    FixReport {
        target: "devices".to_string(),
        ok: scan_ok && problem_devs.is_empty(),
        summary: format!(
            "PnP device scan complete; {} device(s) reporting errors.",
            problem_devs.len()
        ),
        details,
    }
}

fn fix_ghost() -> FixReport {
    match run_hidden("pnputil", &["/enum-devices", "/disconnected"]) {
        Ok((_, out, _)) => {
            let ghosts = parse_pnputil_devices(&out);
            let mut details = Vec::with_capacity(ghosts.len());
            for g in &ghosts {
                details.push(format!(
                    "[{}] {} | INF: {} | ID: {}",
                    if g.class_name.is_empty() {
                        "Unknown"
                    } else {
                        &g.class_name
                    },
                    g.device_desc,
                    if g.driver_name.is_empty() {
                        "none"
                    } else {
                        &g.driver_name
                    },
                    g.instance_id
                ));
            }
            FixReport {
                target: "ghost".to_string(),
                ok: true,
                summary: format!("Found {} disconnected/ghost PnP device(s).", ghosts.len()),
                details,
            }
        }
        Err(e) => FixReport {
            target: "ghost".to_string(),
            ok: false,
            summary: e,
            details: Vec::new(),
        },
    }
}

/// Switches or queries the Windows power plan (`high-perf` or `balanced`).
pub fn set_power_plan(mode: &str) -> PowerPlanReport {
    let norm = mode.trim().to_ascii_lowercase();
    let target_high = matches!(norm.as_str(), "" | "high-perf" | "high" | "boost" | "game");
    let target_balanced = norm == "balanced";

    if !target_high && !target_balanced {
        return PowerPlanReport {
            ok: false,
            requested_mode: mode.to_string(),
            active_plan_name: String::new(),
            active_plan_guid: String::new(),
            message: "Unknown mode. Use 'high-perf' or 'balanced'.".to_string(),
        };
    }

    let list_out = run_hidden("powercfg", &["/list"])
        .map(|(_, o, _)| o)
        .unwrap_or_default();

    let mut chosen_guid: Option<String> = None;
    for line in list_out.lines() {
        let (guid, name) = parse_active_power_scheme(line);
        if guid.is_empty() {
            continue;
        }
        let name_l = name.to_ascii_lowercase();
        if target_high
            && (name_l.contains("ultimate performance") || name_l.contains("high performance"))
        {
            chosen_guid = Some(guid);
            if name_l.contains("high performance") {
                break;
            }
        } else if target_balanced && name_l.contains("balanced") {
            chosen_guid = Some(guid);
            break;
        }
    }

    let target_arg = chosen_guid.unwrap_or_else(|| {
        if target_high {
            "SCHEME_MIN".to_string()
        } else {
            "SCHEME_BALANCED".to_string()
        }
    });

    let set_res = run_hidden("powercfg", &["/setactive", &target_arg]);
    let (active_guid, active_name) = run_hidden("powercfg", &["/getactivescheme"])
        .map(|(_, o, _)| parse_active_power_scheme(&o))
        .unwrap_or_default();

    match set_res {
        Ok((0, _, _)) => PowerPlanReport {
            ok: true,
            requested_mode: if target_high { "high-perf" } else { "balanced" }.to_string(),
            active_plan_name: active_name,
            active_plan_guid: active_guid,
            message: "Power plan updated successfully.".to_string(),
        },
        Ok((code, _, stderr)) => PowerPlanReport {
            ok: false,
            requested_mode: if target_high { "high-perf" } else { "balanced" }.to_string(),
            active_plan_name: active_name,
            active_plan_guid: active_guid,
            message: format!(
                "powercfg /setactive failed (exit {code}): {}",
                stderr.trim()
            ),
        },
        Err(e) => PowerPlanReport {
            ok: false,
            requested_mode: if target_high { "high-perf" } else { "balanced" }.to_string(),
            active_plan_name: active_name,
            active_plan_guid: active_guid,
            message: e,
        },
    }
}

/// Creates a Windows System Restore Point via PowerShell `Checkpoint-Computer`.
pub fn create_restore_point(description: &str) -> RestorePointReport {
    let clean_desc: String = description
        .trim()
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .take(128)
        .collect();
    let final_desc = if clean_desc.is_empty() {
        "drvscan restore point".to_string()
    } else {
        clean_desc
    };
    let escaped = final_desc.replace('\'', "''");
    let ps_cmd = format!(
        "$ErrorActionPreference = 'Stop'; Checkpoint-Computer -Description '{escaped}' -RestorePointType 'MODIFY_SETTINGS'"
    );

    match run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &ps_cmd],
    ) {
        Ok((0, stdout, _)) => {
            let details: Vec<String> = stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            RestorePointReport {
                ok: true,
                description: final_desc,
                message: "System Restore Point created successfully.".to_string(),
                details,
            }
        }
        Ok((_, stdout, stderr)) => {
            let combined = format!("{stdout}\n{stderr}");
            let lower = combined.to_ascii_lowercase();
            let message = if lower.contains("access is denied")
                || lower.contains("administrator")
                || lower.contains("requested registry access is not allowed")
                || lower.contains("privilege")
            {
                "Failed to create restore point: administrator privileges are required.".to_string()
            } else if lower.contains("disabled")
                || lower.contains("system restore")
                || lower.contains("frequency")
                || lower.contains("1440")
            {
                "Failed to create restore point: System Restore is disabled or blocked by the 24-hour creation frequency limit."
                    .to_string()
            } else {
                "Failed to create System Restore Point.".to_string()
            };
            let details: Vec<String> = combined
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .take(8)
                .collect();
            RestorePointReport {
                ok: false,
                description: final_desc,
                message,
                details,
            }
        }
        Err(e) => RestorePointReport {
            ok: false,
            description: final_desc,
            message: e,
            details: Vec::new(),
        },
    }
}

/// Returns the Windows directory path (defaults to `C:\Windows`).
pub fn windows_directory() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Represents a single installed driver instance from the Windows Registry correlated with PnP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DriverRecord {
    pub class_guid: String,
    pub class_name: String,
    pub instance_id: String,
    pub driver_desc: String,
    pub provider_name: String,
    pub driver_version: String,
    pub driver_date: String,
    pub inf_path: String,
    pub matching_device_id: String,
    pub is_third_party: bool,
    #[serde(default)]
    pub pnp_status: String,
    #[serde(default)]
    pub problem_code: Option<u32>,
    #[serde(default)]
    pub is_signed: bool,
    #[serde(default)]
    pub signer_name: String,
}

/// Parsed PnP device entry from `pnputil /enum-devices`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PnPDeviceInfo {
    pub instance_id: String,
    pub device_desc: String,
    pub class_name: String,
    pub class_guid: String,
    pub manufacturer: String,
    pub status: String,
    pub problem_code: Option<u32>,
    pub driver_name: String,
}

/// Parsed driver package signer entry from `pnputil /enum-drivers`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DriverPackageSigner {
    pub published_name: String,
    pub original_name: String,
    pub provider_name: String,
    pub signer_name: String,
}

/// Logical fixed-disk capacity summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSummary {
    pub drive: String,
    pub total_gb: u64,
    pub free_gb: u64,
}

/// Represents a summary of the host operating system and hardware resources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemSummary {
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    pub architecture: String,
    #[serde(default)]
    pub cpu_name: String,
    pub cpu_count: u32,
    pub total_memory_mb: u64,
    pub available_memory_mb: u64,
    pub memory_load_percent: u32,
    #[serde(default)]
    pub gpus: Vec<String>,
    #[serde(default)]
    pub disks: Vec<DiskSummary>,
    #[serde(default)]
    pub active_power_plan: String,
}

/// Represents an individual driver health audit finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub driver_desc: String,
    pub class_name: String,
    pub instance_id: String,
    pub inf_path: String,
    pub provider_name: String,
    pub driver_date: String,
    pub is_third_party: bool,
    pub is_old: bool,
    pub has_missing_metadata: bool,
    #[serde(default)]
    pub is_unsigned: bool,
    #[serde(default)]
    pub is_missing_driver: bool,
    #[serde(default)]
    pub problem_code: Option<u32>,
    pub issues: Vec<String>,
}

/// Signer/Authenticode breakdown entry for driver health audits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerSummary {
    pub signer_name: String,
    pub driver_count: usize,
}

/// Aggregated driver health audit report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditReport {
    pub total_drivers: usize,
    pub microsoft_drivers: usize,
    pub third_party_drivers: usize,
    pub old_drivers: usize,
    pub missing_metadata_drivers: usize,
    #[serde(default)]
    pub problem_devices: usize,
    #[serde(default)]
    pub signed_drivers: usize,
    #[serde(default)]
    pub unsigned_drivers: usize,
    #[serde(default)]
    pub missing_driver_devices: usize,
    #[serde(default)]
    pub signer_summary: Vec<SignerSummary>,
    pub findings: Vec<AuditFinding>,
}

/// Available driver update entry from Windows Update (`Microsoft.Update.Session`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverUpdateItem {
    pub title: String,
    pub driver_class: String,
    pub manufacturer: String,
    pub model: String,
    pub version: String,
    pub date: String,
    pub is_mandatory: bool,
    pub reboot_required: bool,
    pub update_id: String,
}

/// Result of querying Windows Update Driver catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckReport {
    pub ok: bool,
    pub source: String,
    pub updates_available: usize,
    pub updates: Vec<DriverUpdateItem>,
    pub note: String,
}

/// Result of offline/backup driver installation via `pnputil /add-driver`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreReport {
    pub source_dir: String,
    pub ok: bool,
    pub exit_code: i32,
    pub summary: String,
    pub raw_output: String,
}

/// Result of a hot-fix / rescue operation (`audio`, `network`, `display`, `devices`, `ghost`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FixReport {
    pub target: String,
    pub ok: bool,
    pub summary: String,
    pub details: Vec<String>,
}

/// Result of creating a Windows System Restore Point.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestorePointReport {
    pub ok: bool,
    pub description: String,
    pub message: String,
    pub details: Vec<String>,
}

/// Result of querying or switching the active Windows power plan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerPlanReport {
    pub ok: bool,
    pub requested_mode: String,
    pub active_plan_name: String,
    pub active_plan_guid: String,
    pub message: String,
}

/// Integrity metadata for a single backed-up file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupFileEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub crc32: String,
}

/// Manifest entry for a single backed-up driver package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupDriverEntry {
    pub driver: DriverRecord,
    pub package_dir: String,
    pub store_matched: bool,
    pub files: Vec<BackupFileEntry>,
}

/// Top-level JSON manifest written to `backup-manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub format_version: u32,
    pub created_utc: String,
    pub third_party_only: bool,
    pub driver_count: usize,
    pub total_files: usize,
    pub total_bytes: u64,
    pub system: SystemSummary,
    pub drivers: Vec<BackupDriverEntry>,
}

/// Verification result for `verify-backup`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyReport {
    pub manifest_path: String,
    pub expected_files: usize,
    pub verified_files: usize,
    pub missing_files: Vec<String>,
    pub mismatched_files: Vec<String>,
    pub ok: bool,
}

/// Returns true if the provider string identifies Microsoft as the driver vendor.
pub fn is_microsoft_provider(provider: &str) -> bool {
    let norm = provider.trim().to_ascii_lowercase();
    norm == "microsoft" || norm == "microsoft corporation" || norm == "microsoft windows"
}

/// Parses a Windows driver date string (such as `MM-DD-YYYY`, `MM/DD/YYYY`, or `YYYY-MM-DD`)
/// into `(year, month, day)`.
pub fn parse_driver_date(date_str: &str) -> Option<(i32, u32, u32)> {
    let trimmed = date_str.trim();
    if trimmed.is_empty() {
        return None;
    }

    let sep = if trimmed.contains('-') {
        '-'
    } else if trimmed.contains('/') {
        '/'
    } else {
        return None;
    };

    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 3 {
        return None;
    }

    let a: i32 = parts[0].trim().parse().ok()?;
    let b: i32 = parts[1].trim().parse().ok()?;
    let c: i32 = parts[2].trim().parse().ok()?;

    let (year, month, day) = if a >= 1900 && (1..=12).contains(&b) && (1..=31).contains(&c) {
        (a, b as u32, c as u32)
    } else if c >= 1900 && (1..=12).contains(&a) && (1..=31).contains(&b) {
        (c, a as u32, b as u32)
    } else {
        return None;
    };

    Some((year, month, day))
}

/// Converts Unix epoch seconds into `(year, month, day, hour, minute, second)` in UTC.
fn utc_components_from_unix(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u32;
    let minute = ((rem % 3_600) / 60) as u32;
    let second = (rem % 60) as u32;

    // Civil-from-days algorithm (Howard Hinnant)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    (year as i32, m as u32, d as u32, hour, minute, second)
}

/// Returns the current UTC date as `(year, month, day)`.
pub fn current_utc_date() -> (i32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d, _, _, _) = utc_components_from_unix(secs);
    (y, m, d)
}

/// Returns the current UTC timestamp formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, d, hh, mm, ss) = utc_components_from_unix(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Returns true if the parsed driver date is strictly older than `years` relative to `ref_date`.
pub fn is_driver_older_than_years(date_str: &str, ref_date: (i32, u32, u32), years: i32) -> bool {
    let Some((dy, dm, dd)) = parse_driver_date(date_str) else {
        return false;
    };
    let cutoff_year = ref_date.0 - years;
    (dy, dm, dd) < (cutoff_year, ref_date.1, ref_date.2)
}

/// Filters drivers by optional class name (case-insensitive) and third-party flag.
pub fn filter_drivers(
    drivers: &[DriverRecord],
    class_filter: Option<&str>,
    third_party_only: bool,
) -> Vec<DriverRecord> {
    let class_norm = class_filter
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty() && c != "all" && c != "all classes");

    drivers
        .iter()
        .filter(|d| {
            if third_party_only && !d.is_third_party {
                return false;
            }
            if let Some(ref target) = class_norm {
                if d.class_name.trim().to_ascii_lowercase() != *target {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

/// Returns a sorted list of unique non-empty class names from the driver inventory.
pub fn unique_classes(drivers: &[DriverRecord]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for d in drivers {
        let name = d.class_name.trim();
        if !name.is_empty() {
            set.insert(name.to_string());
        }
    }
    set.into_iter().collect()
}

/// Parses the output of `pnputil /enum-devices` into structured `PnPDeviceInfo` records.
pub fn parse_pnputil_devices(output: &str) -> Vec<PnPDeviceInfo> {
    let mut devices = Vec::new();
    let mut cur = PnPDeviceInfo::default();
    let mut has_any = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if has_any && !cur.instance_id.is_empty() {
                devices.push(cur);
                cur = PnPDeviceInfo::default();
                has_any = false;
            }
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        match k {
            "Instance ID" => {
                if has_any && !cur.instance_id.is_empty() {
                    devices.push(cur);
                    cur = PnPDeviceInfo::default();
                }
                cur.instance_id = v.to_string();
                has_any = true;
            }
            "Device Description" => cur.device_desc = v.to_string(),
            "Class Name" => cur.class_name = v.to_string(),
            "Class GUID" => cur.class_guid = v.to_string(),
            "Manufacturer Name" => cur.manufacturer = v.to_string(),
            "Status" => cur.status = v.to_string(),
            "Problem Code" => {
                let code_str = v.split_whitespace().next().unwrap_or("");
                if let Ok(code) = code_str.parse::<u32>() {
                    cur.problem_code = Some(code);
                }
            }
            "Driver Name" => cur.driver_name = v.to_string(),
            _ => {}
        }
    }

    if has_any && !cur.instance_id.is_empty() {
        devices.push(cur);
    }

    devices
}

/// Parses the output of `pnputil /enum-drivers` into `DriverPackageSigner` records.
pub fn parse_pnputil_drivers(output: &str) -> Vec<DriverPackageSigner> {
    let mut drivers = Vec::new();
    let mut cur = DriverPackageSigner::default();
    let mut has_any = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            if has_any && !cur.published_name.is_empty() {
                drivers.push(cur);
                cur = DriverPackageSigner::default();
                has_any = false;
            }
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        match k {
            "Published Name" => {
                if has_any && !cur.published_name.is_empty() {
                    drivers.push(cur);
                    cur = DriverPackageSigner::default();
                }
                cur.published_name = v.to_string();
                has_any = true;
            }
            "Original Name" => cur.original_name = v.to_string(),
            "Provider Name" => cur.provider_name = v.to_string(),
            "Signer Name" => cur.signer_name = v.to_string(),
            _ => {}
        }
    }

    if has_any && !cur.published_name.is_empty() {
        drivers.push(cur);
    }

    drivers
}

/// Correlates Registry `DriverRecord`s with `pnputil /enum-devices /connected` and
/// `pnputil /enum-drivers` signer data, and appends any connected PnP devices with
/// problem codes or missing drivers that lack a Registry class entry.
pub fn merge_pnp_and_signers(
    drivers: &mut Vec<DriverRecord>,
    pnp_devices: &[PnPDeviceInfo],
    signers: &[DriverPackageSigner],
) {
    use std::collections::HashMap;

    let mut signer_by_inf: HashMap<String, &DriverPackageSigner> = HashMap::new();
    for s in signers {
        signer_by_inf.insert(s.published_name.trim().to_ascii_lowercase(), s);
    }

    let mut pnp_by_inf: HashMap<String, Vec<&PnPDeviceInfo>> = HashMap::new();
    for p in pnp_devices {
        let inf = p.driver_name.trim().to_ascii_lowercase();
        if !inf.is_empty() {
            pnp_by_inf.entry(inf).or_default().push(p);
        }
    }

    let mut represented_instances: BTreeSet<String> = BTreeSet::new();

    for d in drivers.iter_mut() {
        let inf_name = Path::new(&d.inf_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&d.inf_path)
            .trim()
            .to_ascii_lowercase();

        if let Some(sig) = signer_by_inf.get(&inf_name) {
            if !sig.signer_name.trim().is_empty() {
                d.is_signed = true;
                d.signer_name = sig.signer_name.clone();
            }
        } else if !inf_name.is_empty()
            && !inf_name.starts_with("oem")
            && is_microsoft_provider(&d.provider_name)
        {
            d.is_signed = true;
            d.signer_name = "Microsoft Windows".to_string();
        }

        if let Some(matches) = pnp_by_inf.get(&inf_name) {
            let best = matches
                .iter()
                .find(|p| {
                    !d.driver_desc.is_empty() && p.device_desc.eq_ignore_ascii_case(&d.driver_desc)
                })
                .or_else(|| {
                    matches
                        .iter()
                        .find(|p| p.problem_code.is_some_and(|c| c != 0))
                })
                .or_else(|| matches.first());

            if let Some(p) = best {
                d.pnp_status = p.status.clone();
                d.problem_code = p.problem_code;
                if d.matching_device_id.trim().is_empty() {
                    d.matching_device_id = p.instance_id.clone();
                }
                represented_instances.insert(p.instance_id.to_ascii_lowercase());
            }
        }

        if d.pnp_status.is_empty() {
            d.pnp_status = "Installed".to_string();
        }
    }

    // Append connected PnP devices that have a problem code != 0 or missing driver INF
    // and were not matched above.
    for p in pnp_devices {
        let has_problem = p.problem_code.is_some_and(|c| c != 0);
        let missing_drv = p.driver_name.trim().is_empty();
        if (has_problem || missing_drv)
            && !represented_instances.contains(&p.instance_id.to_ascii_lowercase())
        {
            let is_tp = !p.manufacturer.trim().is_empty()
                && !is_microsoft_provider(&p.manufacturer)
                && !p.manufacturer.starts_with('(');
            drivers.push(DriverRecord {
                class_guid: p.class_guid.clone(),
                class_name: if p.class_name.is_empty() {
                    "Unknown".to_string()
                } else {
                    p.class_name.clone()
                },
                instance_id: p.instance_id.clone(),
                driver_desc: p.device_desc.clone(),
                provider_name: p.manufacturer.clone(),
                driver_version: String::new(),
                driver_date: String::new(),
                inf_path: p.driver_name.clone(),
                matching_device_id: p.instance_id.clone(),
                is_third_party: is_tp,
                pnp_status: p.status.clone(),
                problem_code: p.problem_code,
                is_signed: false,
                signer_name: String::new(),
            });
        }
    }
}

/// Audits drivers for problem codes, missing/unsigned drivers, age (>3 years), and metadata.
pub fn audit_drivers(drivers: &[DriverRecord], ref_date: (i32, u32, u32)) -> AuditReport {
    use std::collections::BTreeMap;

    let mut microsoft_drivers = 0usize;
    let mut third_party_drivers = 0usize;
    let mut old_drivers = 0usize;
    let mut missing_metadata_drivers = 0usize;
    let mut problem_devices = 0usize;
    let mut signed_drivers = 0usize;
    let mut unsigned_drivers = 0usize;
    let mut missing_driver_devices = 0usize;
    let mut signer_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();

    for d in drivers {
        if d.is_third_party {
            third_party_drivers += 1;
        } else if is_microsoft_provider(&d.provider_name) {
            microsoft_drivers += 1;
        }

        let mut issues = Vec::new();
        let mut has_missing_metadata = false;
        let mut is_unsigned = false;
        let mut is_missing_driver = false;

        if let Some(code) = d.problem_code.filter(|&c| c != 0) {
            issues.push(format!("PnP problem code {code}"));
            problem_devices += 1;
        }

        if d.inf_path.trim().is_empty() {
            issues.push("Missing driver (no INF)".to_string());
            is_missing_driver = true;
            missing_driver_devices += 1;
            has_missing_metadata = true;
        } else if !d.is_signed {
            issues.push("Unsigned driver".to_string());
            is_unsigned = true;
            unsigned_drivers += 1;
        } else {
            signed_drivers += 1;
            let signer = if d.signer_name.trim().is_empty() {
                "(Signed - Unknown Signer)".to_string()
            } else {
                d.signer_name.trim().to_string()
            };
            *signer_counts.entry(signer).or_insert(0) += 1;
        }

        if d.driver_desc.trim().is_empty() {
            issues.push("Missing DriverDesc".to_string());
            has_missing_metadata = true;
        }
        if d.provider_name.trim().is_empty() {
            issues.push("Missing ProviderName".to_string());
            has_missing_metadata = true;
        }
        if d.driver_version.trim().is_empty() && !is_missing_driver {
            issues.push("Missing DriverVersion".to_string());
            has_missing_metadata = true;
        }

        let mut is_old = false;
        if d.driver_date.trim().is_empty() {
            if !is_missing_driver {
                issues.push("Missing DriverDate".to_string());
                has_missing_metadata = true;
            }
        } else if parse_driver_date(&d.driver_date).is_none() {
            issues.push(format!("Invalid DriverDate: {}", d.driver_date));
            has_missing_metadata = true;
        } else if is_driver_older_than_years(&d.driver_date, ref_date, 3) {
            issues.push(format!("Driver older than 3 years ({})", d.driver_date));
            is_old = true;
        }

        if has_missing_metadata {
            missing_metadata_drivers += 1;
        }
        if is_old {
            old_drivers += 1;
        }

        if !issues.is_empty() {
            findings.push(AuditFinding {
                driver_desc: if d.driver_desc.trim().is_empty() {
                    "(Unnamed Driver)".to_string()
                } else {
                    d.driver_desc.clone()
                },
                class_name: d.class_name.clone(),
                instance_id: d.instance_id.clone(),
                inf_path: d.inf_path.clone(),
                provider_name: d.provider_name.clone(),
                driver_date: d.driver_date.clone(),
                is_third_party: d.is_third_party,
                is_old,
                has_missing_metadata,
                is_unsigned,
                is_missing_driver,
                problem_code: d.problem_code,
                issues,
            });
        }
    }

    let mut signer_summary: Vec<SignerSummary> = signer_counts
        .into_iter()
        .map(|(signer_name, driver_count)| SignerSummary {
            signer_name,
            driver_count,
        })
        .collect();
    signer_summary.sort_by(|a, b| {
        b.driver_count
            .cmp(&a.driver_count)
            .then_with(|| a.signer_name.cmp(&b.signer_name))
    });

    AuditReport {
        total_drivers: drivers.len(),
        microsoft_drivers,
        third_party_drivers,
        old_drivers,
        missing_metadata_drivers,
        problem_devices,
        signed_drivers,
        unsigned_drivers,
        missing_driver_devices,
        signer_summary,
        findings,
    }
}

/// Computes lowercase hex SHA-256 and 8-char hex CRC32 digests for a byte slice.
pub fn compute_sha256_and_crc32(bytes: &[u8]) -> (String, String) {
    let mut sha = Sha256::new();
    sha.update(bytes);
    let digest = sha.finalize();
    let mut sha_hex = String::with_capacity(64);
    for b in digest {
        sha_hex.push_str(&format!("{b:02x}"));
    }

    let mut crc = Crc32Hasher::new();
    crc.update(bytes);
    let crc_hex = format!("{:08x}", crc.finalize());

    (sha_hex, crc_hex)
}

fn hash_file(path: &Path) -> Result<(u64, String, String), String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    let size = buf.len() as u64;
    let (sha256, crc32) = compute_sha256_and_crc32(&buf);
    Ok((size, sha256, crc32))
}

fn sanitize_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "driver".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn copy_and_record(
    src: &Path,
    dest_root: &Path,
    rel_path: &Path,
) -> Result<BackupFileEntry, String> {
    let dest = dest_root.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory '{}': {e}", parent.display()))?;
    }
    fs::copy(src, &dest).map_err(|e| {
        format!(
            "Failed to copy '{}' -> '{}': {e}",
            src.display(),
            dest.display()
        )
    })?;
    let (size_bytes, sha256, crc32) = hash_file(&dest)?;
    let rel_str = rel_path.to_string_lossy().replace('\\', "/");
    Ok(BackupFileEntry {
        relative_path: rel_str,
        size_bytes,
        sha256,
        crc32,
    })
}

fn copy_dir_recursive(
    src_dir: &Path,
    dest_root: &Path,
    rel_prefix: &Path,
    entries: &mut Vec<BackupFileEntry>,
) -> Result<(), String> {
    let read_dir = match fs::read_dir(src_dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let rel = rel_prefix.join(&name);
        if path.is_dir() {
            copy_dir_recursive(&path, dest_root, &rel, entries)?;
        } else if path.is_file() {
            if let Ok(rec) = copy_and_record(&path, dest_root, &rel) {
                entries.push(rec);
            }
        }
    }
    Ok(())
}

/// Exports selected drivers' INF/PNF files and DriverStore packages (when accessible)
/// into `out_dir` and writes `backup-manifest.json` with SHA-256 and CRC32 digests.
pub fn backup_drivers(
    drivers: &[DriverRecord],
    system: &SystemSummary,
    out_dir: &Path,
    third_party_only: bool,
    windows_dir: &Path,
) -> Result<BackupManifest, String> {
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "Failed to create backup directory '{}': {e}",
            out_dir.display()
        )
    })?;

    let selected = filter_drivers(drivers, None, third_party_only);
    let inf_dir = windows_dir.join("INF");
    let store_dir = windows_dir
        .join("System32")
        .join("DriverStore")
        .join("FileRepository");

    let store_entries: Vec<PathBuf> = fs::read_dir(&store_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();

    let mut manifest_drivers = Vec::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for (idx, drv) in selected.iter().enumerate() {
        let inf_name = Path::new(&drv.inf_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let folder_name = format!(
            "{:04}_{}_{}",
            idx + 1,
            sanitize_component(&drv.class_name),
            sanitize_component(if inf_name.is_empty() {
                &drv.driver_desc
            } else {
                inf_name
            })
        );
        let rel_pkg_dir = PathBuf::from("packages").join(&folder_name);
        let mut files = Vec::new();
        let mut store_matched = false;

        if !inf_name.is_empty() {
            let inf_src = inf_dir.join(inf_name);
            if inf_src.is_file() {
                let rel = rel_pkg_dir.join("inf").join(inf_name);
                if let Ok(rec) = copy_and_record(&inf_src, out_dir, &rel) {
                    files.push(rec);
                }
            }

            let pnf_name = Path::new(inf_name)
                .with_extension("pnf")
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string());
            if let Some(pnf) = pnf_name {
                let pnf_src = inf_dir.join(&pnf);
                if pnf_src.is_file() {
                    let rel = rel_pkg_dir.join("inf").join(&pnf);
                    if let Ok(rec) = copy_and_record(&pnf_src, out_dir, &rel) {
                        files.push(rec);
                    }
                }
            }

            let inf_lower = inf_name.to_ascii_lowercase();
            let prefix = format!("{inf_lower}_");
            for pkg_path in &store_entries {
                if let Some(dir_name) = pkg_path.file_name().and_then(|n| n.to_str()) {
                    if dir_name.to_ascii_lowercase().starts_with(&prefix) {
                        store_matched = true;
                        let rel_store = rel_pkg_dir.join("store").join(dir_name);
                        let _ = copy_dir_recursive(pkg_path, out_dir, &rel_store, &mut files);
                    }
                }
            }
        }

        // Always write a per-driver metadata.json inside the package folder so every entry
        // has a verifiable metadata artifact even if INF/DriverStore files are inaccessible.
        let meta_rel = rel_pkg_dir.join("metadata.json");
        let meta_dest = out_dir.join(&meta_rel);
        if let Some(parent) = meta_dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create '{}': {e}", parent.display()))?;
        }
        let meta_json = serde_json::to_string_pretty(drv)
            .map_err(|e| format!("Failed to serialize driver metadata: {e}"))?;
        fs::write(&meta_dest, meta_json.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {e}", meta_dest.display()))?;
        let (size_bytes, sha256, crc32) = hash_file(&meta_dest)?;
        files.push(BackupFileEntry {
            relative_path: meta_rel.to_string_lossy().replace('\\', "/"),
            size_bytes,
            sha256,
            crc32,
        });

        for f in &files {
            total_files += 1;
            total_bytes += f.size_bytes;
        }

        manifest_drivers.push(BackupDriverEntry {
            driver: drv.clone(),
            package_dir: rel_pkg_dir.to_string_lossy().replace('\\', "/"),
            store_matched,
            files,
        });
    }

    let manifest = BackupManifest {
        format_version: 1,
        created_utc: current_utc_iso(),
        third_party_only,
        driver_count: manifest_drivers.len(),
        total_files,
        total_bytes,
        system: system.clone(),
        drivers: manifest_drivers,
    };

    let manifest_path = out_dir.join("backup-manifest.json");
    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("Failed to serialize backup manifest: {e}"))?;
    fs::write(&manifest_path, manifest_json.as_bytes())
        .map_err(|e| format!("Failed to write '{}': {e}", manifest_path.display()))?;

    Ok(manifest)
}

/// Verifies every file listed in `<dir>/backup-manifest.json` against its size, SHA-256, and CRC32.
pub fn verify_backup_dir(dir: &Path) -> Result<VerifyReport, String> {
    let manifest_path = dir.join("backup-manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read '{}': {e}", manifest_path.display()))?;
    let manifest: BackupManifest =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid backup-manifest.json: {e}"))?;

    let mut expected_files = 0usize;
    let mut verified_files = 0usize;
    let mut missing_files = Vec::new();
    let mut mismatched_files = Vec::new();

    for drv in &manifest.drivers {
        for f in &drv.files {
            expected_files += 1;
            let full_path = dir.join(f.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            if !full_path.is_file() {
                missing_files.push(f.relative_path.clone());
                continue;
            }
            match hash_file(&full_path) {
                Ok((size, sha, crc)) => {
                    if size == f.size_bytes && sha == f.sha256 && crc == f.crc32 {
                        verified_files += 1;
                    } else {
                        mismatched_files.push(f.relative_path.clone());
                    }
                }
                Err(_) => {
                    mismatched_files.push(f.relative_path.clone());
                }
            }
        }
    }

    let ok = missing_files.is_empty() && mismatched_files.is_empty();
    Ok(VerifyReport {
        manifest_path: manifest_path.to_string_lossy().to_string(),
        expected_files,
        verified_files,
        missing_files,
        mismatched_files,
        ok,
    })
}

/// Formats a driver inventory slice into a fixed-width text table.
pub fn format_drivers_table(drivers: &[DriverRecord]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<15} {:<30} {:<18} {:<14} {:<11} {:<14} {:<24} {:<10} {:<6} {}\r\n",
        "CLASS", "DEVICE", "PROVIDER", "VERSION", "DATE", "INF", "HWID", "STATUS", "SIGN", "ORIGIN"
    ));
    out.push_str(&format!("{}\r\n", "-".repeat(162)));
    for d in drivers {
        let origin = if d.is_third_party {
            "3rd-Party"
        } else if is_microsoft_provider(&d.provider_name) {
            "Microsoft"
        } else {
            "Inbox/Other"
        };
        let status = match d.problem_code {
            Some(c) if c != 0 => format!("Err({c})"),
            _ if !d.pnp_status.is_empty() => d.pnp_status.clone(),
            _ => "OK".to_string(),
        };
        let signed = if d.is_signed { "Yes" } else { "No" };
        out.push_str(&format!(
            "{:<15} {:<30} {:<18} {:<14} {:<11} {:<14} {:<24} {:<10} {:<6} {}\r\n",
            truncate(&d.class_name, 14),
            truncate(&d.driver_desc, 29),
            truncate(&d.provider_name, 17),
            truncate(&d.driver_version, 13),
            truncate(&d.driver_date, 10),
            truncate(&d.inf_path, 13),
            truncate(&d.matching_device_id, 23),
            truncate(&status, 9),
            signed,
            origin
        ));
    }
    out.push_str(&format!("\r\nTotal: {} driver(s)\r\n", drivers.len()));
    out
}

/// Formats an `AuditReport` into human-readable text.
pub fn format_audit_report(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str("Driver Health Audit Summary\r\n");
    out.push_str("===========================\r\n");
    out.push_str(&format!(
        "Total drivers:            {}\r\n",
        report.total_drivers
    ));
    out.push_str(&format!(
        "Microsoft drivers:        {}\r\n",
        report.microsoft_drivers
    ));
    out.push_str(&format!(
        "Third-party drivers:      {}\r\n",
        report.third_party_drivers
    ));
    out.push_str(&format!(
        "Problem devices (!= 0):   {}\r\n",
        report.problem_devices
    ));
    out.push_str(&format!(
        "Missing driver devices:   {}\r\n",
        report.missing_driver_devices
    ));
    out.push_str(&format!(
        "Signed (Authenticode):    {}\r\n",
        report.signed_drivers
    ));
    out.push_str(&format!(
        "Unsigned / Unverified:    {}\r\n",
        report.unsigned_drivers
    ));
    out.push_str(&format!(
        "Old drivers (>3 years):   {}\r\n",
        report.old_drivers
    ));
    out.push_str(&format!(
        "Missing/invalid metadata: {}\r\n",
        report.missing_metadata_drivers
    ));
    out.push_str(&format!(
        "Findings:                 {}\r\n",
        report.findings.len()
    ));

    if !report.signer_summary.is_empty() || report.unsigned_drivers > 0 {
        out.push_str("\r\nSigner / Authenticode Summary:\r\n");
        for s in &report.signer_summary {
            out.push_str(&format!("  {:<52} {}\r\n", s.signer_name, s.driver_count));
        }
        if report.unsigned_drivers > 0 {
            out.push_str(&format!(
                "  {:<52} {}\r\n",
                "(Unsigned / Unverified)", report.unsigned_drivers
            ));
        }
    }
    out.push_str("\r\n");

    for f in &report.findings {
        out.push_str(&format!(
            "[{}] {} ({}) -> {}\r\n",
            f.class_name,
            f.driver_desc,
            if f.inf_path.is_empty() {
                "no inf"
            } else {
                &f.inf_path
            },
            f.issues.join("; ")
        ));
    }
    out
}

/// Formats a `SystemSummary` into human-readable text.
pub fn format_sysinfo(sys: &SystemSummary) -> String {
    let mut out = String::new();
    out.push_str("System Hardware & OS Summary\r\n");
    out.push_str("============================\r\n");
    out.push_str(&format!("OS Name:           {}\r\n", sys.os_name));
    out.push_str(&format!("OS Version:        {}\r\n", sys.os_version));
    out.push_str(&format!("OS Build:          {}\r\n", sys.os_build));
    out.push_str(&format!("Architecture:      {}\r\n", sys.architecture));
    if !sys.cpu_name.is_empty() {
        out.push_str(&format!("Processor:         {}\r\n", sys.cpu_name));
    }
    out.push_str(&format!("CPU Cores:         {}\r\n", sys.cpu_count));
    out.push_str(&format!(
        "Total Memory:      {} MB\r\n",
        sys.total_memory_mb
    ));
    out.push_str(&format!(
        "Available Memory:  {} MB\r\n",
        sys.available_memory_mb
    ));
    out.push_str(&format!(
        "Memory Load:       {}%\r\n",
        sys.memory_load_percent
    ));
    if !sys.gpus.is_empty() {
        out.push_str(&format!("GPU(s):            {}\r\n", sys.gpus.join("; ")));
    }
    if !sys.active_power_plan.is_empty() {
        out.push_str(&format!("Active Power Plan: {}\r\n", sys.active_power_plan));
    }
    if !sys.disks.is_empty() {
        out.push_str("\r\nFixed Disks:\r\n");
        for d in &sys.disks {
            out.push_str(&format!(
                "  {:<6} {} GB free / {} GB total\r\n",
                d.drive, d.free_gb, d.total_gb
            ));
        }
    }
    out
}

/// Formats an `UpdateCheckReport` into human-readable text.
pub fn format_update_check(report: &UpdateCheckReport) -> String {
    let mut out = String::new();
    out.push_str("Windows Update Driver Catalog Check\r\n");
    out.push_str("===================================\r\n");
    out.push_str(&format!("Source:            {}\r\n", report.source));
    out.push_str(&format!(
        "Status:            {}\r\n",
        if report.ok { "OK" } else { "ERROR" }
    ));
    out.push_str(&format!(
        "Updates available: {}\r\n",
        report.updates_available
    ));
    if !report.note.is_empty() {
        out.push_str(&format!("Note:              {}\r\n", report.note));
    }
    out.push_str("\r\n");
    for (idx, u) in report.updates.iter().enumerate() {
        out.push_str(&format!(
            "{}. {}\r\n   Class: {} | Manufacturer: {} | Model: {}\r\n   Version: {} | Date: {} | Mandatory: {} | Reboot: {}\r\n",
            idx + 1,
            u.title,
            u.driver_class,
            u.manufacturer,
            u.model,
            u.version,
            u.date,
            u.is_mandatory,
            u.reboot_required
        ));
    }
    out
}

/// Formats a `RestoreReport` into human-readable text.
pub fn format_restore_report(report: &RestoreReport) -> String {
    let mut out = String::new();
    out.push_str("Driver Restore / Offline Install Report\r\n");
    out.push_str("=======================================\r\n");
    out.push_str(&format!("Source folder: {}\r\n", report.source_dir));
    out.push_str(&format!(
        "Status:        {} (exit code {})\r\n",
        if report.ok { "SUCCESS" } else { "FAILED" },
        report.exit_code
    ));
    out.push_str(&format!("Summary:       {}\r\n", report.summary));
    if !report.raw_output.trim().is_empty() {
        out.push_str("\r\nDetails:\r\n");
        out.push_str(&report.raw_output.replace('\n', "\r\n"));
        if !out.ends_with('\n') {
            out.push_str("\r\n");
        }
    }
    out
}

/// Formats a `FixReport` into human-readable text.
pub fn format_fix_report(report: &FixReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Rescue / Hot-Fix Report ({})\r\n", report.target));
    out.push_str("====================================\r\n");
    out.push_str(&format!(
        "Status:  {}\r\n",
        if report.ok { "OK" } else { "ATTENTION NEEDED" }
    ));
    out.push_str(&format!("Summary: {}\r\n", report.summary));
    if !report.details.is_empty() {
        out.push_str("\r\nDetails:\r\n");
        for line in &report.details {
            out.push_str(&format!("  {line}\r\n"));
        }
    }
    out
}

/// Formats a `RestorePointReport` into human-readable text.
pub fn format_restore_point_report(report: &RestorePointReport) -> String {
    let mut out = String::new();
    out.push_str("Windows System Restore Point\r\n");
    out.push_str("============================\r\n");
    out.push_str(&format!("Description: {}\r\n", report.description));
    out.push_str(&format!(
        "Status:      {}\r\n",
        if report.ok { "CREATED" } else { "FAILED" }
    ));
    out.push_str(&format!("Message:     {}\r\n", report.message));
    if !report.details.is_empty() {
        out.push_str("\r\nDetails:\r\n");
        for line in &report.details {
            out.push_str(&format!("  {line}\r\n"));
        }
    }
    out
}

/// Formats a `PowerPlanReport` into human-readable text.
pub fn format_power_plan_report(report: &PowerPlanReport) -> String {
    let mut out = String::new();
    out.push_str("Power Plan & Performance Boost\r\n");
    out.push_str("==============================\r\n");
    out.push_str(&format!("Requested mode:   {}\r\n", report.requested_mode));
    out.push_str(&format!(
        "Status:           {}\r\n",
        if report.ok { "OK" } else { "FAILED" }
    ));
    out.push_str(&format!(
        "Active plan:      {}\r\n",
        report.active_plan_name
    ));
    if !report.active_plan_guid.is_empty() {
        out.push_str(&format!(
            "Active plan GUID: {}\r\n",
            report.active_plan_guid
        ));
    }
    out.push_str(&format!("Message:          {}\r\n", report.message));
    out
}

/// Formats a `VerifyReport` into human-readable text.
pub fn format_verify_report(report: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str("Backup Verification Report\r\n");
    out.push_str("==========================\r\n");
    out.push_str(&format!("Manifest:       {}\r\n", report.manifest_path));
    out.push_str(&format!("Expected files: {}\r\n", report.expected_files));
    out.push_str(&format!("Verified files: {}\r\n", report.verified_files));
    out.push_str(&format!(
        "Missing files:  {}\r\n",
        report.missing_files.len()
    ));
    out.push_str(&format!(
        "Mismatched:     {}\r\n",
        report.mismatched_files.len()
    ));
    out.push_str(&format!(
        "Status:         {}\r\n",
        if report.ok { "PASS" } else { "FAIL" }
    ));
    for m in &report.missing_files {
        out.push_str(&format!("  MISSING: {m}\r\n"));
    }
    for m in &report.mismatched_files {
        out.push_str(&format!("  MISMATCH: {m}\r\n"));
    }
    out
}

fn truncate(s: &str, max_len: usize) -> String {
    let count = s.chars().count();
    if count <= max_len {
        s.to_string()
    } else if max_len > 3 {
        let mut t: String = s.chars().take(max_len - 3).collect();
        t.push_str("...");
        t
    } else {
        s.chars().take(max_len).collect()
    }
}

/// Result of installing one driver update through Windows Update.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriverUpdateInstallResult {
    pub update_id: String,
    pub title: String,
    pub result_code: i32,
    pub result_text: String,
    pub reboot_required: bool,
}

/// Result of `update` (install offered Windows Update drivers).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInstallReport {
    pub ok: bool,
    pub dry_run: bool,
    pub requested: String,
    pub installed: usize,
    pub failed: usize,
    pub reboot_required: bool,
    pub results: Vec<DriverUpdateInstallResult>,
    pub note: String,
}

/// Converts a Windows Update installation result code to a readable label.
pub fn update_result_text(code: i32) -> &'static str {
    match code {
        1 => "in progress",
        2 => "succeeded",
        3 => "succeeded with errors",
        4 => "failed",
        5 => "aborted",
        _ => "unknown",
    }
}

/// Returns true when `id` is safe to pass to the Windows Update COM selector.
pub fn is_valid_update_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 80
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '{' | '}' | '_'))
}

fn export_csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn export_md_field(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Formats a driver list as JSON, CSV or Markdown for `export`.
pub fn format_driver_export(drivers: &[DriverRecord], format: &str) -> Result<String, String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(drivers)
            .map_err(|e| format!("Failed to serialize drivers to JSON: {e}")),
        "csv" => {
            let mut out = String::from(
                "class_name,driver_desc,provider_name,driver_version,driver_date,inf_path,instance_id,is_third_party,pnp_status,problem_code,is_signed,signer_name\r\n",
            );
            for d in drivers {
                let problem = d.problem_code.map(|c| c.to_string()).unwrap_or_default();
                let fields = [
                    d.class_name.as_str(),
                    d.driver_desc.as_str(),
                    d.provider_name.as_str(),
                    d.driver_version.as_str(),
                    d.driver_date.as_str(),
                    d.inf_path.as_str(),
                    d.instance_id.as_str(),
                    if d.is_third_party { "true" } else { "false" },
                    d.pnp_status.as_str(),
                    problem.as_str(),
                    if d.is_signed { "true" } else { "false" },
                    d.signer_name.as_str(),
                ];
                let row: Vec<String> = fields.iter().map(|f| export_csv_field(f)).collect();
                out.push_str(&row.join(","));
                out.push_str("\r\n");
            }
            Ok(out)
        }
        "md" => {
            let mut out = String::new();
            out.push_str("# Driver Export\n\n");
            let third_party = drivers.iter().filter(|d| d.is_third_party).count();
            out.push_str(&format!(
                "Total drivers: {} (third-party: {}, Microsoft: {})\n\n",
                drivers.len(),
                third_party,
                drivers.len() - third_party
            ));
            out.push_str("| Class | Device | Provider | Version | Date | INF | Third-party | Signed | Status |\n");
            out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
            for d in drivers {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                    export_md_field(&d.class_name),
                    export_md_field(&d.driver_desc),
                    export_md_field(&d.provider_name),
                    export_md_field(&d.driver_version),
                    export_md_field(&d.driver_date),
                    export_md_field(&d.inf_path),
                    if d.is_third_party { "yes" } else { "no" },
                    if d.is_signed { "yes" } else { "no" },
                    export_md_field(if d.pnp_status.is_empty() { "-" } else { &d.pnp_status }),
                ));
            }
            Ok(out)
        }
        other => Err(format!(
            "Unsupported export format '{other}'. Expected one of: json, csv, md."
        )),
    }
}

/// Formats an `UpdateInstallReport` into human-readable text.
pub fn format_update_install_report(report: &UpdateInstallReport) -> String {
    let mut out = String::new();
    out.push_str("Driver Update Install Report\r\n");
    out.push_str("===========================\r\n");
    out.push_str(&format!("Requested:       {}\r\n", report.requested));
    out.push_str(&format!(
        "Mode:            {}\r\n",
        if report.dry_run { "dry-run" } else { "install" }
    ));
    out.push_str(&format!("Installed:       {}\r\n", report.installed));
    out.push_str(&format!("Failed:          {}\r\n", report.failed));
    out.push_str(&format!("Reboot required: {}\r\n", report.reboot_required));
    if !report.results.is_empty() {
        out.push_str("Results:\r\n");
        for r in &report.results {
            out.push_str(&format!(
                "  [{}] {} ({})\r\n",
                r.result_text, r.title, r.update_id
            ));
        }
    }
    out.push_str(&format!("Note: {}\r\n", report.note));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_driver(provider: &str, date: &str, desc: &str) -> DriverRecord {
        DriverRecord {
            class_guid: "{4d36e968-e325-11ce-bfc1-08002be10318}".to_string(),
            class_name: "Display".to_string(),
            instance_id: "0000".to_string(),
            driver_desc: desc.to_string(),
            provider_name: provider.to_string(),
            driver_version: "31.0.15.5123".to_string(),
            driver_date: date.to_string(),
            inf_path: "oem1.inf".to_string(),
            matching_device_id: "PCI\\VEN_10DE".to_string(),
            is_third_party: !provider.is_empty() && !is_microsoft_provider(provider),
            pnp_status: "Started".to_string(),
            problem_code: None,
            is_signed: true,
            signer_name: "Microsoft Windows Hardware Compatibility Publisher".to_string(),
        }
    }

    #[test]
    fn test_parse_driver_date_variants() {
        assert_eq!(parse_driver_date("03-15-2024"), Some((2024, 3, 15)));
        assert_eq!(parse_driver_date("3/5/2021"), Some((2021, 3, 5)));
        assert_eq!(parse_driver_date("2022-11-01"), Some((2022, 11, 1)));
        assert_eq!(parse_driver_date("invalid"), None);
        assert_eq!(parse_driver_date(""), None);
    }

    #[test]
    fn test_old_driver_detection() {
        let ref_date = (2026, 12, 25);
        assert!(is_driver_older_than_years("01-01-2020", ref_date, 3));
        assert!(!is_driver_older_than_years("01-01-2025", ref_date, 3));
    }

    #[test]
    fn test_audit_and_filter() {
        let drivers = vec![
            sample_driver("Microsoft", "06-21-2006", "Microsoft Basic Display Adapter"),
            sample_driver("NVIDIA", "10-15-2025", "NVIDIA GeForce"),
            sample_driver("", "", ""),
        ];
        let third_party = filter_drivers(&drivers, Some("display"), true);
        assert_eq!(third_party.len(), 1);
        assert_eq!(third_party[0].provider_name, "NVIDIA");

        let report = audit_drivers(&drivers, (2026, 12, 25));
        assert_eq!(report.total_drivers, 3);
        assert_eq!(report.microsoft_drivers, 1);
        assert_eq!(report.third_party_drivers, 1);
        assert_eq!(report.old_drivers, 1);
        assert_eq!(report.missing_metadata_drivers, 1);
    }

    #[test]
    fn test_backup_and_verify_roundtrip() {
        let temp_root = std::env::temp_dir().join(format!(
            "drvscan_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let fake_win = temp_root.join("win");
        let fake_inf = fake_win.join("INF");
        let out_dir = temp_root.join("backup");
        fs::create_dir_all(&fake_inf).unwrap();
        fs::write(
            fake_inf.join("oem1.inf"),
            b"[Version]\r\nSignature=\"$Windows NT$\"\r\n",
        )
        .unwrap();

        let drivers = vec![sample_driver("NVIDIA", "10-15-2025", "NVIDIA GeForce")];
        let sys = SystemSummary {
            os_name: "Windows 11".to_string(),
            os_version: "24H2".to_string(),
            os_build: "26100".to_string(),
            architecture: "x64".to_string(),
            cpu_name: "Test CPU".to_string(),
            cpu_count: 8,
            total_memory_mb: 16384,
            available_memory_mb: 8192,
            memory_load_percent: 50,
            gpus: vec!["Test GPU".to_string()],
            disks: vec![],
            active_power_plan: "Balanced".to_string(),
        };

        let manifest = backup_drivers(&drivers, &sys, &out_dir, true, &fake_win).unwrap();
        assert_eq!(manifest.driver_count, 1);
        assert!(manifest.total_files >= 2);

        let verify_ok = verify_backup_dir(&out_dir).unwrap();
        assert!(verify_ok.ok);
        assert_eq!(verify_ok.expected_files, verify_ok.verified_files);

        // Tamper with one backed-up file and confirm verify_backup_dir catches it.
        let inf_backup = out_dir.join(&manifest.drivers[0].files[0].relative_path);
        fs::write(&inf_backup, b"corrupted").unwrap();
        let verify_fail = verify_backup_dir(&out_dir).unwrap();
        assert!(!verify_fail.ok);
        assert_eq!(verify_fail.mismatched_files.len(), 1);

        let _ = fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn test_pnputil_parsing_and_merge() {
        let pnp_text = "\
Microsoft PnP Utility

Instance ID:                PCI\\VEN_10DE&DEV_2684\\4&1234
Device Description:         NVIDIA GeForce RTX
Class Name:                 Display
Class GUID:                 {4d36e968-e325-11ce-bfc1-08002be10318}
Manufacturer Name:          NVIDIA
Status:                     Problem
Problem Code:               43 (0x2B)
Driver Name:                oem1.inf

Instance ID:                USB\\VID_1234&PID_5678\\1
Device Description:         Unknown USB Device
Class Name:                 USB
Class GUID:                 {36fc9e60-c465-11cf-8056-444553540000}
Manufacturer Name:          (Standard USB)
Status:                     Problem
Problem Code:               28 (0x1C)
";
        let drv_text = "\
Published Name:     oem1.inf
Original Name:      nv_dispi.inf
Provider Name:      NVIDIA
Signer Name:        Microsoft Windows Hardware Compatibility Publisher
";
        let pnp = parse_pnputil_devices(pnp_text);
        assert_eq!(pnp.len(), 2);
        assert_eq!(pnp[0].problem_code, Some(43));
        assert_eq!(pnp[1].problem_code, Some(28));
        assert!(pnp[1].driver_name.is_empty());

        let signers = parse_pnputil_drivers(drv_text);
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].published_name, "oem1.inf");

        let mut records = vec![DriverRecord {
            is_signed: false,
            signer_name: String::new(),
            pnp_status: String::new(),
            problem_code: None,
            ..sample_driver("NVIDIA", "10-15-2025", "NVIDIA GeForce RTX")
        }];
        merge_pnp_and_signers(&mut records, &pnp, &signers);
        assert_eq!(records.len(), 2);
        assert!(records[0].is_signed);
        assert_eq!(records[0].problem_code, Some(43));
        assert_eq!(records[1].driver_desc, "Unknown USB Device");
        assert_eq!(records[1].problem_code, Some(28));

        let audit = audit_drivers(&records, (2026, 12, 25));
        assert_eq!(audit.problem_devices, 2);
        assert_eq!(audit.missing_driver_devices, 1);
        assert_eq!(audit.signed_drivers, 1);
        assert_eq!(audit.signer_summary.len(), 1);
        assert_eq!(
            audit.signer_summary[0].signer_name,
            "Microsoft Windows Hardware Compatibility Publisher"
        );
        assert_eq!(audit.signer_summary[0].driver_count, 1);
        let formatted_audit = format_audit_report(&audit);
        assert!(formatted_audit.contains("Signer / Authenticode Summary:"));

        let rp = RestorePointReport {
            ok: false,
            description: "Test RP".to_string(),
            message: "Administrator privileges required.".to_string(),
            details: vec!["Access denied".to_string()],
        };
        let formatted_rp = format_restore_point_report(&rp);
        assert!(formatted_rp.contains("FAILED"));
        assert!(formatted_rp.contains("Test RP"));
    }

    #[test]
    fn test_export_formats_and_update_helpers() {
        let drivers = vec![sample_driver("NVIDIA", "10-15-2025", "NVIDIA GeForce")];
        let json_text = format_driver_export(&drivers, "json").unwrap();
        let parsed: Vec<DriverRecord> = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed.len(), 1);
        let csv_text = format_driver_export(&drivers, "csv").unwrap();
        assert!(csv_text.starts_with("class_name,driver_desc,"));
        assert!(csv_text.contains("NVIDIA GeForce"));
        let md_text = format_driver_export(&drivers, "md").unwrap();
        assert!(md_text.contains("| Class | Device |"));
        assert!(md_text.contains("NVIDIA GeForce"));
        assert!(format_driver_export(&drivers, "xml").is_err());

        assert!(is_valid_update_id("{11111111-2222-3333-4444-555555555555}"));
        assert!(!is_valid_update_id("{1111}; rm -rf"));
        assert!(!is_valid_update_id(""));
        assert_eq!(update_result_text(2), "succeeded");
        assert_eq!(update_result_text(4), "failed");
        let report = UpdateInstallReport {
            ok: false,
            dry_run: false,
            requested: "all".to_string(),
            installed: 0,
            failed: 1,
            reboot_required: true,
            results: vec![DriverUpdateInstallResult {
                update_id: "{A}".to_string(),
                title: "Test Driver".to_string(),
                result_code: 4,
                result_text: "failed".to_string(),
                reboot_required: true,
            }],
            note: "one failed".to_string(),
        };
        let text = format_update_install_report(&report);
        assert!(text.contains("Failed:          1"));
        assert!(text.contains("Test Driver"));
    }
}

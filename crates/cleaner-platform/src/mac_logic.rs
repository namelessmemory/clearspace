//! Pure cross-platform macOS `.app` / `Info.plist` Bundle ID discovery, `~/Library` residue
//! matching, and CLI output parsers (`tmutil`, `simctl`, `brew`).
//!
//! Kept outside `#[cfg(target_os = "macos")]` so all plist parsing, residue matching,
//! and parser edge cases are unit-tested on both Windows and macOS CI.

use crate::common::{dir_age_days_top_level, measure_dir_bytes_readonly, normalize_match_name};
use cleaner_core::{
    is_kernel_protected, is_metadata_reparse, is_path_guard_safe, is_symlink_or_reparse,
    CleanAction, CleanTier, EvidenceKind, InstalledApp, ScanEngine, ScanItem, TokenContext,
};
use plist::Value as PlistValue;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// System/Apple identifiers never flagged as residue under `~/Library`.
const PROTECTED_MAC_PREFIXES: &[&str] = &[
    "com.apple.",
    "group.com.apple.",
    "systemgroup.com.apple.",
    "org.apple.",
];

const PROTECTED_MAC_NAMES: &[&str] = &[
    "apple",
    "system",
    "icloud",
    "keychains",
    "tcc",
    "safari",
    "mail",
    "messages",
    "calendars",
    "contacts",
    "dock",
    "finder",
    "spotlight",
    "loginwindow",
    "cfnetwork",
    "cloudkit",
    "webkit",
    "mobilesync",
    "pbs",
    "knowledge",
    "coreservices",
    "launchservices",
    "accessibility",
    "sharedfilelist",
    "siri",
    "photos",
    "notes",
    "reminders",
    "homekit",
    "passkit",
    "accounts",
    "syncservices",
    "crashreporter",
    "diagnosticreports",
    "callhistorydb",
    "callhistorytransactions",
    "addressbook",
    "assistant",
    "biome",
    "caches",
    "logs",
    "preferences",
    "application support",
    "byhost",
    "group containers",
    "metadata",
    "trial",
    "suggestions",
];

const BUNDLE_TLDS: &[&str] = &[
    "com", "org", "io", "net", "dev", "app", "co", "me", "edu", "gov", "tv", "ai", "jp", "cn",
    "de", "uk", "fr", "us", "ca", "au", "ru", "ch", "nl", "se", "no", "eu", "info", "biz", "group",
];

/// Parses `<app_dir>/Contents/Info.plist` (XML or binary) into an `InstalledApp`.
/// Never follows symlinks on `app_dir` or `Info.plist`.
pub fn parse_app_bundle_plist(app_dir: &Path) -> Option<InstalledApp> {
    if !matches!(is_symlink_or_reparse(app_dir), Ok(false)) || !app_dir.is_dir() {
        return None;
    }
    let plist_path = app_dir.join("Contents").join("Info.plist");
    if !matches!(is_symlink_or_reparse(&plist_path), Ok(false)) || !plist_path.is_file() {
        return None;
    }

    let val = PlistValue::from_file(&plist_path).ok()?;
    let dict = val.as_dictionary()?;

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let fallback_name = app_dir
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    let name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            dict.get("CFBundleName")
                .and_then(|v| v.as_string())
                .filter(|s| !s.trim().is_empty())
        })
        .map(|s| s.trim().to_string())
        .unwrap_or(fallback_name);

    if name.is_empty() && bundle_id.is_none() {
        return None;
    }

    let publisher = bundle_id.as_deref().and_then(|id| {
        let parts: Vec<&str> = id.split('.').collect();
        if parts.len() >= 3 {
            Some(parts[1].to_string())
        } else {
            None
        }
    });

    Some(InstalledApp {
        name,
        identifier: bundle_id,
        publisher,
        install_location: Some(app_dir.to_string_lossy().to_string()),
        source: "AppBundle".to_string(),
    })
}

/// Discovers installed `.app` bundles under `app_dirs` (and 1-level subdirs like `Utilities/`).
/// Skips symlinked `.app` bundles and subdirectories; deduplicates by Bundle ID / path.
pub fn discover_installed_apps_in_dirs(app_dirs: &[PathBuf]) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_paths = HashSet::new();

    for root in app_dirs {
        if !matches!(is_symlink_or_reparse(root), Ok(false)) || !root.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_metadata_reparse(&meta) || !meta.is_dir() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.ends_with(".app") {
                push_bundle_if_unique(&p, &mut apps, &mut seen_ids, &mut seen_paths);
                continue;
            }
            // One level deeper for folders such as `/Applications/Utilities`
            if let Ok(sub_rd) = fs::read_dir(&p) {
                for sub in sub_rd.flatten() {
                    let sp = sub.path();
                    let Ok(smeta) = fs::symlink_metadata(&sp) else {
                        continue;
                    };
                    if is_metadata_reparse(&smeta) || !smeta.is_dir() {
                        continue;
                    }
                    if sub.file_name().to_string_lossy().ends_with(".app") {
                        push_bundle_if_unique(&sp, &mut apps, &mut seen_ids, &mut seen_paths);
                    }
                }
            }
        }
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

fn push_bundle_if_unique(
    path: &Path,
    apps: &mut Vec<InstalledApp>,
    seen_ids: &mut HashSet<String>,
    seen_paths: &mut HashSet<String>,
) {
    let p_key = path.to_string_lossy().to_lowercase();
    if !seen_paths.insert(p_key) {
        return;
    }
    if let Some(app) = parse_app_bundle_plist(path) {
        if let Some(ref id) = app.identifier {
            if !seen_ids.insert(id.to_ascii_lowercase()) {
                return;
            }
        }
        apps.push(app);
    }
}

/// Returns `true` if the identifier or folder name belongs to Apple / macOS core components.
pub fn is_protected_macos_identifier(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if PROTECTED_MAC_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    PROTECTED_MAC_NAMES.contains(&lower.as_str())
}

/// Returns `true` if `name` looks like a reverse-DNS macOS Bundle Identifier (e.g. `com.vendor.app`).
pub fn looks_like_bundle_id(name: &str) -> bool {
    let trimmed = strip_macos_entry_suffix(name.trim());
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let first = parts[0].to_ascii_lowercase();
    if !BUNDLE_TLDS.contains(&first.as_str()) {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn strip_macos_entry_suffix(name: &str) -> &str {
    for suffix in [".plist", ".savedState", ".binarycookies", ".lockfile"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped;
        }
    }
    name
}

/// Extracts the target executable path from a LaunchAgent `.plist` (`Program` or `ProgramArguments[0]`).
pub fn extract_launch_agent_program(plist_path: &Path) -> Option<String> {
    if !matches!(is_symlink_or_reparse(plist_path), Ok(false)) || !plist_path.is_file() {
        return None;
    }
    let val = PlistValue::from_file(plist_path).ok()?;
    let dict = val.as_dictionary()?;

    if let Some(prog) = dict.get("Program").and_then(|v| v.as_string()) {
        let trimmed = prog.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    if let Some(args) = dict.get("ProgramArguments").and_then(|v| v.as_array()) {
        if let Some(first) = args.first().and_then(|v| v.as_string()) {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    None
}

fn matches_installed_bundle_or_name(
    raw_name: &str,
    installed_ids: &HashSet<String>,
    installed_prefixes: &HashSet<String>,
    installed_norm_names: &HashSet<String>,
    running_norm_names: &HashSet<String>,
) -> bool {
    let base = strip_macos_entry_suffix(raw_name).to_ascii_lowercase();
    let without_group = base.strip_prefix("group.").unwrap_or(&base);

    if installed_ids.contains(without_group) || installed_ids.contains(&base) {
        return true;
    }
    // Match helper sub-bundles like `com.vendor.app.helper` against `com.vendor.app`
    for id in installed_ids {
        if without_group.starts_with(&format!("{}.", id)) {
            return true;
        }
    }
    // Match sibling vendor+app prefix (e.g. 3+ segments sharing first 3 segments)
    let segs: Vec<&str> = without_group.split('.').collect();
    if segs.len() >= 3 {
        let prefix = format!("{}.{}.{}", segs[0], segs[1], segs[2]);
        if installed_prefixes.contains(&prefix) {
            return true;
        }
    }

    let norm = normalize_match_name(without_group);
    if norm.is_empty() {
        return true;
    }
    if installed_norm_names.contains(&norm) || running_norm_names.contains(&norm) {
        return true;
    }
    if norm.chars().count() >= 4 {
        if installed_norm_names
            .iter()
            .any(|ins| ins.chars().count() >= 4 && (ins.contains(&norm) || norm.contains(ins.as_str())))
        {
            return true;
        }
        if running_norm_names
            .iter()
            .any(|r| r.chars().count() >= 4 && (r.contains(&norm) || norm.contains(r.as_str())))
        {
            return true;
        }
    }

    false
}

/// Scans `~/Library` subdirectories for uninstalled third-party app residue and broken LaunchAgents.
///
/// Strictly read-only, non-reparse, and enforces `is_kernel_protected` + `is_path_guard_safe`
/// on every candidate entry.
pub fn scan_macos_library_residue(
    home_dir: &Path,
    installed_apps: &[InstalledApp],
    running_apps: &[String],
    ctx: &TokenContext,
) -> Vec<ScanItem> {
    let mut items = Vec::new();

    let mut installed_ids = HashSet::new();
    let mut installed_prefixes = HashSet::new();
    let mut installed_norm_names = HashSet::new();
    for app in installed_apps {
        let norm_name = normalize_match_name(&app.name);
        if norm_name.chars().count() >= 2 {
            installed_norm_names.insert(norm_name);
        }
        if let Some(ref id) = app.identifier {
            let id_lower = id.trim().to_ascii_lowercase();
            if !id_lower.is_empty() {
                let segs: Vec<&str> = id_lower.split('.').collect();
                if segs.len() >= 3 {
                    installed_prefixes.insert(format!("{}.{}.{}", segs[0], segs[1], segs[2]));
                }
                installed_ids.insert(id_lower);
            }
        }
    }

    let running_norm_names: HashSet<String> = running_apps
        .iter()
        .map(|s| normalize_match_name(s))
        .filter(|s| s.chars().count() >= 3)
        .collect();

    let lib = home_dir.join("Library");
    if !matches!(is_symlink_or_reparse(&lib), Ok(false)) || !lib.is_dir() {
        return items;
    }

    // 1. Broken LaunchAgents (*.plist pointing to missing absolute binary)
    let launch_agents = lib.join("LaunchAgents");
    if matches!(is_symlink_or_reparse(&launch_agents), Ok(false)) && launch_agents.is_dir() {
        if let Ok(rd) = fs::read_dir(&launch_agents) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if is_metadata_reparse(&meta) || !meta.is_file() {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().to_string();
                if !fname.ends_with(".plist") || is_protected_macos_identifier(&fname) {
                    continue;
                }
                if is_kernel_protected(&p) || !is_path_guard_safe(&p, Some(ctx)) {
                    continue;
                }
                let Some(prog) = extract_launch_agent_program(&p) else {
                    continue;
                };
                if !prog.starts_with('/') {
                    continue;
                }
                if Path::new(&prog).exists() {
                    continue;
                }
                let bundle = strip_macos_entry_suffix(&fname).to_string();
                items.push(ScanItem {
                    id: format!("mac_launch_agent:{}", fname),
                    app: bundle.clone(),
                    category: "LaunchAgent".to_string(),
                    group_key: format!("mac_agent:{}", bundle.to_ascii_lowercase()),
                    desc: format!("Broken LaunchAgent: {}", fname),
                    path: p.to_string_lossy().to_string(),
                    bytes: meta.len(),
                    files: 1,
                    needs_admin: false,
                    evidence_kind: EvidenceKind::DeadPath,
                    evidence: format!("Executable does not exist: {}", prog),
                    impact: "Moves this broken LaunchAgent plist to Trash (restorable).".to_string(),
                    action: CleanAction::File,
                    tier: CleanTier::PromptCard,
                    engine: ScanEngine::Residue,
                    bundle_id: Some(bundle),
                    ..ScanItem::default()
                });
            }
        }
    }

    // 2. ~/Library residue locations
    let locations: &[(&str, &str, bool)] = &[
        ("Application Support", "Application Support", true),
        ("Caches", "Cache", false),
        ("Preferences", "Preferences", false),
        ("Logs", "Logs", false),
        ("Containers", "Container", false),
        ("Saved Application State", "Saved State", false),
    ];

    for (subdir, category, allow_non_bundle_name) in locations {
        let dir = lib.join(subdir);
        if !matches!(is_symlink_or_reparse(&dir), Ok(false)) || !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_metadata_reparse(&meta) {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            let stem = strip_macos_entry_suffix(&fname);
            if is_protected_macos_identifier(&fname) || is_protected_macos_identifier(stem) {
                continue;
            }
            if is_kernel_protected(&p) || !is_path_guard_safe(&p, Some(ctx)) {
                continue;
            }

            let is_bundle = looks_like_bundle_id(&fname);
            if !is_bundle && !*allow_non_bundle_name {
                continue;
            }
            if matches_installed_bundle_or_name(
                &fname,
                &installed_ids,
                &installed_prefixes,
                &installed_norm_names,
                &running_norm_names,
            ) {
                continue;
            }

            let (age_days, last_write_ticks) = dir_age_days_top_level(&p);
            if !is_bundle && age_days >= 0 && age_days < 30 {
                // Recently modified non-bundle directory is likely still in active use.
                continue;
            }

            let bytes = if meta.is_dir() {
                measure_dir_bytes_readonly(&p)
            } else {
                meta.len()
            };
            if bytes == 0 && !meta.is_file() {
                continue;
            }

            let action = if meta.is_dir() {
                CleanAction::Folder
            } else {
                CleanAction::File
            };
            let evidence_kind = if is_bundle {
                EvidenceKind::PathLinked
            } else {
                EvidenceKind::NameOnly
            };
            let evidence = if is_bundle {
                format!("No installed app matches Bundle ID '{}'", stem)
            } else {
                format!("No installed app matches folder '{}'", fname)
            };

            items.push(ScanItem {
                id: format!("mac_residue:{}:{}", subdir, fname),
                app: stem.to_string(),
                category: (*category).to_string(),
                group_key: format!("mac_res:{}", normalize_match_name(stem)),
                desc: format!("{} ({})", stem, subdir),
                path: p.to_string_lossy().to_string(),
                bytes,
                files: if meta.is_file() { 1 } else { 0 },
                age_days,
                last_write_ticks,
                needs_admin: false,
                evidence_kind,
                evidence,
                impact: "Moves this leftover item to Trash so it can be restored.".to_string(),
                action,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                bundle_id: if is_bundle {
                    Some(stem.to_string())
                } else {
                    None
                },
                ..ScanItem::default()
            });
        }
    }

    items
}

/// Parses `tmutil listlocalsnapshots /` output into snapshot identifiers.
pub fn parse_tmutil_local_snapshots(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("com.apple.TimeMachine."))
        .map(|s| s.to_string())
        .collect()
}

/// Parses `xcrun simctl list devices unavailable -j` JSON output and counts unavailable simulators.
pub fn parse_simctl_unavailable_count(stdout: &str) -> usize {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout) else {
        return 0;
    };
    let Some(devices_obj) = val.get("devices").and_then(|v| v.as_object()) else {
        return 0;
    };
    devices_obj
        .values()
        .filter_map(|v| v.as_array())
        .flatten()
        .filter(|dev| {
            let avail = dev.get("isAvailable").and_then(|b| b.as_bool());
            let err = dev.get("availabilityError").and_then(|s| s.as_str());
            avail == Some(false) || err.map(|s| !s.is_empty()).unwrap_or(false)
        })
        .count()
}

/// Parses `brew cleanup --dry-run` output into `(item_count, estimated_bytes)`.
pub fn parse_brew_cleanup_dry_run(stdout: &str) -> (usize, u64) {
    let mut count = 0usize;
    let mut total_bytes: u64 = 0;

    for line in stdout.lines().map(str::trim) {
        if line.starts_with("Would remove:") {
            count += 1;
            if let Some(paren_start) = line.rfind('(') {
                if let Some(paren_end) = line[paren_start..].find(')') {
                    let inside = &line[paren_start + 1..paren_start + paren_end];
                    total_bytes = total_bytes.saturating_add(parse_human_size(inside));
                }
            }
        }
    }

    (count, total_bytes)
}

fn parse_human_size(raw: &str) -> u64 {
    let s = raw.trim().replace(',', "");
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num_str = s[..split].trim();
    let unit = s[split..].trim().to_ascii_uppercase();
    let Ok(val) = num_str.parse::<f64>() else {
        return 0;
    };
    let mult: f64 = match unit.as_str() {
        "B" | "" => 1.0,
        "KB" | "K" | "KIB" => 1024.0,
        "MB" | "M" | "MIB" => 1024.0 * 1024.0,
        "GB" | "G" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "T" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    if val.is_finite() && val > 0.0 {
        (val * mult) as u64
    } else {
        0
    }
}

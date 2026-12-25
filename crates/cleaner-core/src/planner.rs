//! 4-tier Smart Classification Planner (`AutoSafe` / `AdminLocked` / `PromptCard` / `HiddenNoise`),
//! policy memory, and residue folder fingerprint tracking.

use crate::content_guard::{inspect_folder_content, DEFAULT_CONTENT_SAMPLE_LIMIT};
use crate::safety::{is_kernel_protected_str, normalize_lexical_path};
use crate::types::{
    CleanAction, CleanTier, DecisionCard, EvidenceKind, ScanEngine, ScanItem, SmartCleanPlan,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

pub const RECYCLE_BIN_PROMPT_MIN_BYTES: u64 = 1024 * 1024; // 1 MB
pub const SENSITIVE_APP_CACHE_MIN_BYTES: u64 = 5 * 1024 * 1024; // 5 MB
pub const HEAVY_CACHE_PROMPT_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MB
pub const RESIDUE_FOLDER_PROMPT_MIN_BYTES: u64 = 20 * 1024 * 1024; // 20 MB

/// Fingerprint saved when a user ignores a suspect residue folder.
/// If either `bytes` or `last_write_ticks` changes later, the folder re-surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderFingerprint {
    pub bytes: u64,
    pub last_write_ticks: i64,
}

/// Persistent user policy settings (remembered choices & ignored fingerprints).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySettings {
    pub version: u32,
    #[serde(default)]
    pub always_clean_groups: HashSet<String>,
    #[serde(default)]
    pub never_clean_groups: HashSet<String>,
    #[serde(default)]
    pub ignore_paths: Vec<String>,
    #[serde(default)]
    pub ignored_folders: HashMap<String, FolderFingerprint>,
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            version: 1,
            always_clean_groups: HashSet::new(),
            never_clean_groups: HashSet::new(),
            ignore_paths: Vec::new(),
            ignored_folders: HashMap::new(),
        }
    }
}

impl PolicySettings {
    fn fp_key(path: &str) -> String {
        normalize_lexical_path(path).to_lowercase()
    }

    /// Records a residue folder's `(normalized_path, bytes, last_write_ticks)` fingerprint.
    /// Never writes residue folders to `never_clean_groups`.
    pub fn ignore_folder(&mut self, item: &ScanItem) {
        let key = Self::fp_key(&item.path);
        if key.is_empty() {
            return;
        }
        self.ignored_folders.insert(
            key,
            FolderFingerprint {
                bytes: item.bytes,
                last_write_ticks: item.last_write_ticks,
            },
        );
    }

    /// Returns `true` iff the folder exists in `ignored_folders` with unchanged bytes and mtime ticks.
    pub fn is_folder_fingerprint_unchanged(&self, item: &ScanItem) -> bool {
        let key = Self::fp_key(&item.path);
        if let Some(fp) = self.ignored_folders.get(&key) {
            return fp.bytes == item.bytes && fp.last_write_ticks == item.last_write_ticks;
        }
        false
    }

    /// Returns `true` iff `path` matches an entry in `ignore_paths` (normalized, case-insensitive).
    pub fn is_ignored_path(&self, path: &str) -> bool {
        let target = Self::fp_key(path);
        if target.is_empty() {
            return false;
        }
        self.ignore_paths.iter().any(|p| Self::fp_key(p) == target)
    }

    /// Parses policy settings from JSON, falling back to `PolicySettings::default()` if corrupt.
    pub fn load_from_str_or_default(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// Loads policy settings from disk, returning defaults if missing or corrupt.
    pub fn load_from_file_or_default(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => Self::load_from_str_or_default(&raw),
            Err(_) => Self::default(),
        }
    }

    /// Persists policy settings as pretty-printed JSON.
    pub fn save_to_file(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json)?;
        fs::rename(&tmp, path)
    }
}

/// Runtime permission and running-process context passed to `build_smart_plan`.
#[derive(Debug, Clone, Default)]
pub struct PlannerCapabilities {
    pub is_admin: bool,
    pub has_full_disk_access: bool,
    pub running_apps: Vec<String>,
}

impl PlannerCapabilities {
    pub fn has_permission_for(&self, item: &ScanItem) -> bool {
        if !item.needs_admin {
            return true;
        }
        if item.group_key == "mac_safari" {
            return self.has_full_disk_access;
        }
        self.is_admin
    }
}

fn item_key(item: &ScanItem) -> &str {
    if !item.group_key.is_empty() {
        &item.group_key
    } else if !item.id.is_empty() {
        &item.id
    } else {
        &item.path
    }
}

fn is_non_filesystem_action(action: CleanAction) -> bool {
    matches!(
        action,
        CleanAction::RegKey
            | CleanAction::RegValue
            | CleanAction::Service
            | CleanAction::Task
            | CleanAction::DeliveryOpt
            | CleanAction::RecycleBin
            | CleanAction::WinSxS
            | CleanAction::TmSnapshots
    )
}

/// Only rebuildable caches may be remembered as "Always clean".
/// Residue folders and mixed groups must never bypass user confirmation.
pub fn is_group_rememberable(items: &[ScanItem]) -> bool {
    !items.is_empty()
        && items
            .iter()
            .all(|it| it.engine == ScanEngine::Junk && it.evidence_kind == EvidenceKind::Rebuildable)
}

/// Computes the base cleanup tier for an item without user overrides or content sampling.
pub fn resolve_base_tier(item: &ScanItem) -> CleanTier {
    if item.action == CleanAction::None {
        return CleanTier::Never;
    }

    if !is_non_filesystem_action(item.action)
        && !item.path.is_empty()
        && is_kernel_protected_str(&item.path)
    {
        return CleanTier::Never;
    }

    match item.engine {
        ScanEngine::Junk => match item.evidence_kind {
            EvidenceKind::Expired | EvidenceKind::SafeCache => CleanTier::AutoSafe,
            EvidenceKind::Rebuildable | EvidenceKind::DeepAction => CleanTier::PromptCard,
            _ => CleanTier::Never,
        },
        ScanEngine::Residue => {
            if item.action == CleanAction::Service {
                return CleanTier::PromptCard;
            }
            match item.evidence_kind {
                EvidenceKind::PathLinked => {
                    let recent = item.age_days >= 0 && item.age_days < 30;
                    if item.under_program_files && !item.live_refs && !recent {
                        CleanTier::AutoSafe
                    } else {
                        CleanTier::PromptCard
                    }
                }
                EvidenceKind::DeadPath => {
                    if !item.explicit_path
                        || !item.drive_present
                        || item.group_key == "lnk-desktop"
                    {
                        CleanTier::PromptCard
                    } else {
                        CleanTier::AutoSafe
                    }
                }
                _ => CleanTier::PromptCard,
            }
        }
    }
}

/// Filters ignored items/fingerprints, resolves base tiers, and applies safe "Always clean" overrides.
pub fn apply_policy(items: &[ScanItem], settings: &PolicySettings) -> Vec<ScanItem> {
    let mut out = Vec::with_capacity(items.len());

    for raw in items {
        let key = item_key(raw);
        if !key.is_empty() && settings.never_clean_groups.contains(key) {
            continue;
        }
        if !raw.path.is_empty() && settings.is_ignored_path(&raw.path) {
            continue;
        }
        if raw.engine == ScanEngine::Residue
            && raw.action == CleanAction::Folder
            && !raw.path.is_empty()
            && settings.is_folder_fingerprint_unchanged(raw)
        {
            continue;
        }

        let mut item = raw.clone();
        item.tier = resolve_base_tier(&item);

        // "Always clean" only applies to Rebuildable Junk caches — never residue folders.
        if item.tier == CleanTier::PromptCard
            && !key.is_empty()
            && item.engine == ScanEngine::Junk
            && item.evidence_kind == EvidenceKind::Rebuildable
            && settings.always_clean_groups.contains(key)
        {
            item.tier = CleanTier::AutoSafe;
            item.remembered = Some("always".to_string());
        }

        out.push(item);
    }

    out
}

fn detect_running_app_warnings(running_apps: &[String], auto_safe: &[ScanItem]) -> Vec<String> {
    if running_apps.is_empty() || auto_safe.is_empty() {
        return Vec::new();
    }

    let running_lower: Vec<String> = running_apps
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let paths_lower: String = auto_safe
        .iter()
        .map(|it| it.path.to_ascii_lowercase().replace('/', "\\"))
        .collect::<Vec<_>>()
        .join("\n");

    let rules: &[(&[&str], &str, &[&str])] = &[
        (&["chrome", "google chrome"], "Chrome", &["chrome"]),
        (&["msedge", "edge", "microsoft edge"], "Edge", &["\\edge\\"]),
        (&["firefox"], "Firefox", &["firefox"]),
        (&["code", "vs code", "vscode"], "VS Code", &["\\code\\"]),
        (&["steam"], "Steam", &["steam"]),
    ];

    let mut found = Vec::new();
    for (proc_aliases, label, path_hints) in rules {
        let proc_running = running_lower
            .iter()
            .any(|p| proc_aliases.iter().any(|a| p == a || p.contains(a)));
        if !proc_running {
            continue;
        }
        let path_hit = path_hints.iter().any(|h| paths_lower.contains(h));
        if path_hit {
            found.push((*label).to_string());
        }
    }

    found
}

fn is_sensitive_app_cache_key(group_key: &str) -> bool {
    matches!(
        group_key,
        "teams" | "win_teams" | "spotify" | "win_spotify" | "mac_spotify"
    )
}

fn heavy_cache_warning(group_key: &str) -> Option<String> {
    match group_key {
        "teams" | "win_teams" => {
            Some("Cleaning Teams cache may require signing back into Teams.".to_string())
        }
        "spotify" | "win_spotify" | "mac_spotify" => {
            Some("Buffered/offline Spotify songs will need to re-download.".to_string())
        }
        "huggingface" | "dev_huggingface" => {
            Some("Contains downloaded AI model weights; re-downloading can be very large.".to_string())
        }
        "steam-dl" | "win_steam_dl" => {
            Some("Paused Steam downloads restart from zero (auto-skipped while Steam runs).".to_string())
        }
        _ => None,
    }
}

/// Builds the 4-tier `SmartCleanPlan` (`AutoSafe` / `AdminLocked` / `PromptCard` / `HiddenNoise`).
pub fn build_smart_plan(
    items: &[ScanItem],
    settings: &PolicySettings,
    caps: &PlannerCapabilities,
) -> SmartCleanPlan {
    let mut plan = SmartCleanPlan::default();
    let tiered = apply_policy(items, settings);
    let mut rebuild_groups: BTreeMap<String, Vec<ScanItem>> = BTreeMap::new();

    for it in tiered {
        if it.action == CleanAction::None || it.tier == CleanTier::Never {
            continue;
        }

        // ---------- AutoSafe candidates ----------
        if it.tier == CleanTier::AutoSafe {
            if !caps.has_permission_for(&it) {
                plan.admin_locked.push(it);
                continue;
            }

            if it.engine == ScanEngine::Junk
                || matches!(
                    it.action,
                    CleanAction::File
                        | CleanAction::RegKey
                        | CleanAction::RegValue
                        | CleanAction::Task
                )
            {
                plan.auto_safe.push(it);
                continue;
            }

            // Layer 4: Content-Aware Guard before auto-cleaning any PathLinked residue folder.
            if it.action == CleanAction::Folder && it.evidence_kind == EvidenceKind::PathLinked {
                let profile =
                    inspect_folder_content(Path::new(&it.path), DEFAULT_CONTENT_SAMPLE_LIMIT);
                if profile.has_user_data {
                    let warn = format!(
                        "Detected possible personal/save/code file ({} , {} sampled hits). Auto-demoted to PromptCard — recommend skipping.",
                        profile.first_user_ext, profile.user_data_files
                    );
                    plan.prompt_cards.push(DecisionCard {
                        kind: "residue_warn".to_string(),
                        title: format!("Residue Folder: {}", it.app),
                        bytes: it.bytes,
                        path: it.path.clone(),
                        impact: it.impact.clone(),
                        warning: Some(warn),
                        undoable: true,
                        can_ignore: true,
                        items: vec![it],
                    });
                } else {
                    plan.auto_safe.push(it);
                }
                continue;
            }

            // Conservative fallback for any other AutoSafe item
            if it.bytes >= RESIDUE_FOLDER_PROMPT_MIN_BYTES {
                plan.prompt_cards.push(DecisionCard {
                    kind: "residue_folder".to_string(),
                    title: format!("{} - {}", it.app, it.desc),
                    bytes: it.bytes,
                    path: it.path.clone(),
                    impact: it.impact.clone(),
                    warning: None,
                    undoable: true,
                    can_ignore: true,
                    items: vec![it],
                });
            } else {
                plan.hidden_noise_count += 1;
            }
            continue;
        }

        // ---------- PromptCard candidates ----------
        if it.action == CleanAction::RecycleBin {
            if it.bytes >= RECYCLE_BIN_PROMPT_MIN_BYTES {
                plan.prompt_cards.push(DecisionCard {
                    kind: "recycle_bin".to_string(),
                    title: "Empty Recycle Bin / Trash".to_string(),
                    bytes: it.bytes,
                    path: it.path.clone(),
                    impact: "Items in Recycle Bin / Trash will be permanently deleted and cannot be restored.".to_string(),
                    warning: None,
                    undoable: false,
                    can_ignore: true,
                    items: vec![it],
                });
            } else {
                plan.hidden_noise_count += 1;
            }
            continue;
        }

        if it.action == CleanAction::WinSxS || it.action == CleanAction::TmSnapshots {
            if !caps.is_admin {
                plan.admin_locked.push(it);
                continue;
            }
            let (kind, title, impact) = if it.action == CleanAction::WinSxS {
                (
                    "winsxs",
                    "WinSxS Component Cleanup (ref size)",
                    "Runs official DISM /StartComponentCleanup to remove superseded components. Cannot uninstall older updates afterwards.",
                )
            } else {
                (
                    "tm_snapshots",
                    "Time Machine Local Snapshots",
                    "Thins local Time Machine snapshots to reclaim disk space. Cannot undo automatically.",
                )
            };
            plan.prompt_cards.push(DecisionCard {
                kind: kind.to_string(),
                title: title.to_string(),
                bytes: it.bytes,
                path: it.path.clone(),
                impact: impact.to_string(),
                warning: None,
                undoable: false,
                can_ignore: true,
                items: vec![it],
            });
            continue;
        }

        if it.engine == ScanEngine::Junk && it.evidence_kind == EvidenceKind::Rebuildable {
            if !caps.has_permission_for(&it) {
                plan.admin_locked.push(it);
                continue;
            }
            let gk = if !it.group_key.is_empty() {
                it.group_key.clone()
            } else {
                format!("junk:{}", it.app)
            };
            rebuild_groups.entry(gk).or_default().push(it);
            continue;
        }

        if it.engine == ScanEngine::Residue && it.action == CleanAction::Folder {
            if !caps.has_permission_for(&it) {
                plan.admin_locked.push(it);
                continue;
            }
            if it.bytes >= RESIDUE_FOLDER_PROMPT_MIN_BYTES {
                let profile =
                    inspect_folder_content(Path::new(&it.path), DEFAULT_CONTENT_SAMPLE_LIMIT);
                let warning = if profile.has_user_data {
                    Some(format!(
                        "Detected possible personal/save/code file ({}, {} sampled hits). Verify carefully before cleaning — recommend skipping.",
                        profile.first_user_ext, profile.user_data_files
                    ))
                } else {
                    None
                };
                let impact = format!(
                    "Suspect residue folder (evidence: {}). Cleaning moves it to Recycle Bin / Trash so it can be restored.",
                    it.evidence
                );
                plan.prompt_cards.push(DecisionCard {
                    kind: "residue_folder".to_string(),
                    title: format!("Suspect Residue: {}", it.app),
                    bytes: it.bytes,
                    path: it.path.clone(),
                    impact,
                    warning,
                    undoable: true,
                    can_ignore: true,
                    items: vec![it],
                });
            } else {
                plan.hidden_noise_count += 1;
            }
            continue;
        }

        // Other tiny or high-risk items (e.g. Services) stay hidden in Advanced tabs.
        plan.hidden_noise_count += 1;
    }

    // Aggregate heavy/rebuildable cache groups
    for (gk, grp) in rebuild_groups {
        let group_bytes: u64 = grp.iter().map(|x| x.bytes).sum();
        let min_bytes = if is_sensitive_app_cache_key(&gk) {
            SENSITIVE_APP_CACHE_MIN_BYTES
        } else {
            HEAVY_CACHE_PROMPT_MIN_BYTES
        };
        if group_bytes < min_bytes {
            plan.hidden_noise_count += grp.len();
            continue;
        }
        let first = &grp[0];
        let path_summary = if grp.len() > 1 {
            format!("{} (+{} more)", first.path, grp.len() - 1)
        } else {
            first.path.clone()
        };
        plan.prompt_cards.push(DecisionCard {
            kind: "heavy_cache".to_string(),
            title: format!("{} - {}", first.app, first.desc),
            bytes: group_bytes,
            path: path_summary,
            impact: first.impact.clone(),
            warning: heavy_cache_warning(&gk),
            undoable: false,
            can_ignore: true,
            items: grp,
        });
    }

    // Sort cards largest-first (tie-break by title for deterministic output)
    plan.prompt_cards
        .sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.title.cmp(&b.title)));

    plan.auto_safe_bytes = plan.auto_safe.iter().map(|x| x.bytes).sum();
    plan.admin_locked_bytes = plan.admin_locked.iter().map(|x| x.bytes).sum();
    plan.running_apps = detect_running_app_warnings(&caps.running_apps, &plan.auto_safe);

    plan
}

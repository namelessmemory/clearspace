//! Shared domain types for ClearSpace cleanup rules, scan items, smart plans, and undo records.

use crate::journal::UndoJournal;
use crate::rules::TokenContext;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Windows,
    Macos,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ScanEngine {
    #[default]
    Junk,
    Residue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum EvidenceKind {
    Expired,
    SafeCache,
    Rebuildable,
    DeepAction,
    DeadPath,
    PathLinked,
    NameOnly,
    UserData,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CleanAction {
    None,
    Aged,
    Filtered,
    Clear,
    WholeDir,
    Folder,
    File,
    RegKey,
    RegValue,
    Service,
    Task,
    DeliveryOpt,
    RecycleBin,
    WinSxS,
    TmSnapshots,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CleanTier {
    AutoSafe,
    AdminLocked,
    PromptCard,
    HiddenNoise,
    Never,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentProfile {
    pub sampled_files: usize,
    pub user_data_files: usize,
    pub junk_files: usize,
    pub has_user_data: bool,
    pub first_user_ext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanItem {
    pub id: String,
    pub app: String,
    pub category: String,
    pub group_key: String,
    pub desc: String,
    pub path: String,
    pub bytes: u64,
    pub files: u64,
    pub age_days: i32,
    pub last_write_ticks: i64,
    pub needs_admin: bool,
    pub evidence_kind: EvidenceKind,
    pub evidence: String,
    pub impact: String,
    pub action: CleanAction,
    pub tier: CleanTier,
    #[serde(default)]
    pub engine: ScanEngine,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub old_days: u32,
    #[serde(default)]
    pub top_only: bool,
    #[serde(default)]
    pub whole_dir: bool,
    #[serde(default)]
    pub under_program_files: bool,
    #[serde(default)]
    pub live_refs: bool,
    #[serde(default = "default_true")]
    pub drive_present: bool,
    #[serde(default = "default_true")]
    pub explicit_path: bool,
    #[serde(default)]
    pub reg_full_name: Option<String>,
    #[serde(default)]
    pub value_name: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub task_name: Option<String>,
    #[serde(default)]
    pub task_path: Option<String>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub remembered: Option<String>,
}

impl Default for ScanItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            app: String::new(),
            category: String::new(),
            group_key: String::new(),
            desc: String::new(),
            path: String::new(),
            bytes: 0,
            files: 0,
            age_days: -1,
            last_write_ticks: 0,
            needs_admin: false,
            evidence_kind: EvidenceKind::Rebuildable,
            evidence: String::new(),
            impact: String::new(),
            action: CleanAction::None,
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Junk,
            filter: None,
            old_days: 0,
            top_only: false,
            whole_dir: false,
            under_program_files: false,
            live_refs: false,
            drive_present: true,
            explicit_path: true,
            reg_full_name: None,
            value_name: None,
            service_name: None,
            task_name: None,
            task_path: None,
            bundle_id: None,
            remembered: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCard {
    pub kind: String,
    pub title: String,
    pub bytes: u64,
    pub path: String,
    pub impact: String,
    pub warning: Option<String>,
    pub undoable: bool,
    pub can_ignore: bool,
    pub items: Vec<ScanItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCleanPlan {
    pub auto_safe: Vec<ScanItem>,
    pub auto_safe_bytes: u64,
    pub admin_locked: Vec<ScanItem>,
    pub admin_locked_bytes: u64,
    pub prompt_cards: Vec<DecisionCard>,
    pub hidden_noise_count: usize,
    pub running_apps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleItem {
    #[serde(rename = "type")]
    pub item_type: String,
    pub path: String,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub top_only: bool,
    #[serde(default)]
    pub whole: bool,
    #[serde(default)]
    pub old_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEntry {
    pub key: String,
    pub app: String,
    pub desc: String,
    pub kind: String,
    #[serde(default)]
    pub admin: bool,
    pub impact: String,
    pub items: Vec<RuleItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePack {
    pub version: u32,
    pub os: TargetOs,
    #[serde(default)]
    pub dynamic_skip_apps: Vec<String>,
    pub rules: Vec<RuleEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoEntry {
    pub kind: String,
    pub original_path: String,
    pub backup_file: Option<String>,
    pub timestamp_utc: String,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub undoable: bool,
    #[serde(default)]
    pub reg_key: Option<String>,
    #[serde(default)]
    pub reg_value_name: Option<String>,
    #[serde(default)]
    pub reg_value_type: Option<String>,
    #[serde(default)]
    pub reg_value_data: Option<serde_json::Value>,
    #[serde(default)]
    pub task_name: Option<String>,
    #[serde(default)]
    pub task_path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopAppProcessesReport {
    #[serde(default)]
    pub stopped_pids: Vec<u32>,
    #[serde(default)]
    pub stopped_names: Vec<String>,
    #[serde(default)]
    pub failed: Vec<String>,
    #[serde(default)]
    pub still_running: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    pub mount_point: String,
    pub label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub is_fixed: bool,
    pub is_system: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionStatus {
    pub os: String,
    pub is_elevated: bool,
    pub has_full_disk_access: bool,
    pub current_user: Option<String>,
    pub current_sid: Option<String>,
    pub target_user_sid: Option<String>,
    pub target_profile: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub install_location: Option<String>,
    #[serde(default)]
    pub uninstall_command: Option<String>,
    #[serde(default)]
    pub quiet_uninstall_command: Option<String>,
    #[serde(default)]
    pub install_date: Option<String>,
    #[serde(default)]
    pub estimated_bytes: u64,
    #[serde(default)]
    pub registry_key: Option<String>,
    #[serde(default)]
    pub is_system_component: bool,
    #[serde(default)]
    pub is_protected: bool,
    #[serde(default)]
    pub is_running: bool,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundledAppMatch {
    pub app: InstalledApp,
    pub reason: String,
    pub high_confidence: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppArtifactScanResult {
    pub app: InstalledApp,
    #[serde(default)]
    pub running_processes: Vec<String>,
    #[serde(default)]
    pub bundled_apps: Vec<BundledAppMatch>,
    #[serde(default)]
    pub items: Vec<ScanItem>,
    #[serde(default)]
    pub recommended_ids: Vec<String>,
    #[serde(default)]
    pub blocked_items: Vec<String>,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResidueScanOptions {
    pub include_files: bool,
    pub include_services: bool,
    pub include_tasks: bool,
    pub deep: bool,
    #[serde(default)]
    pub extra_installed_names: Vec<String>,
}

impl Default for ResidueScanOptions {
    fn default() -> Self {
        Self {
            include_files: true,
            include_services: true,
            include_tasks: true,
            deep: false,
            extra_installed_names: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SystemActionKind {
    WinSxSCleanup,
    DeliveryOptimization,
    TimeMachineSnapshots,
    XcodeUnavailableSimulators,
    HomebrewCleanup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemActionResult {
    pub action: SystemActionKind,
    pub success: bool,
    pub freed_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoReport {
    pub session_id: String,
    pub restored: usize,
    pub failed: usize,
    pub manual_items: Vec<String>,
    pub errors: Vec<String>,
}

/// Platform-specific operations implemented in `cleaner-platform`.
pub trait PlatformAdapter: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn has_full_disk_access(&self) -> bool;
    fn permission_status(&self) -> PermissionStatus;
    fn open_permission_settings(&self) -> Result<(), String>;
    fn build_token_context(&self, app_self_dir: Option<&Path>) -> TokenContext;
    fn list_drives(&self) -> Vec<DriveInfo>;
    fn drive_free_bytes(&self, path: &Path) -> u64;
    fn move_to_trash(&self, path: &Path) -> Result<(), String>;
    fn restore_from_trash(&self, original_path: &Path) -> Result<(), String>;
    fn recycle_bin_size(&self) -> u64;
    fn clear_recycle_bin(&self) -> Result<u64, String>;
    fn running_app_names(&self) -> Vec<String>;
    fn running_process_paths(&self) -> Vec<PathBuf>;
    fn list_installed_apps(&self) -> Vec<InstalledApp>;
    fn scan_app_artifacts(
        &self,
        app: &InstalledApp,
        _include_bundled: bool,
        _selected_bundled_ids: &[String],
    ) -> AppArtifactScanResult {
        AppArtifactScanResult {
            app: app.clone(),
            ..AppArtifactScanResult::default()
        }
    }
    fn launch_official_uninstaller(&self, _app: &InstalledApp) -> Result<String, String> {
        Err("Official uninstaller launch is not supported on this platform.".to_string())
    }
    fn stop_app_processes(
        &self,
        _app: &InstalledApp,
        _bundled_apps: &[InstalledApp],
    ) -> Result<StopAppProcessesReport, String> {
        Err("Stopping app processes is not supported on this platform.".to_string())
    }
    fn scan_residue(&self, opts: &ResidueScanOptions) -> Vec<ScanItem>;
    fn scan_system_deep_items(&self) -> Vec<ScanItem>;
    fn run_system_action(&self, action: SystemActionKind) -> Result<SystemActionResult, String>;
    fn backup_and_remove_item(
        &self,
        item: &ScanItem,
        journal: &mut UndoJournal,
    ) -> Result<u64, String>;
    fn restore_undo_entry(&self, entry: &UndoEntry, session_dir: &Path) -> Result<(), String>;

    fn restore_undo_session(&self, session_dir: &Path) -> Result<UndoReport, String> {
        let mut session = UndoJournal::load_session(session_dir)
            .map_err(|e| format!("failed to load undo manifest: {}", e))?;
        let mut report = UndoReport {
            session_id: session.session_id.clone(),
            ..UndoReport::default()
        };

        for entry in session.entries.iter().rev() {
            if entry.kind == "deleted" {
                report.manual_items.push(entry.original_path.clone());
                continue;
            }
            if !entry.undoable {
                report.manual_items.push(entry.original_path.clone());
                continue;
            }
            match self.restore_undo_entry(entry, session_dir) {
                Ok(()) => report.restored += 1,
                Err(err) => {
                    report.failed += 1;
                    report
                        .errors
                        .push(format!("{}: {}", entry.original_path, err));
                }
            }
        }

        if report.failed == 0 && report.restored > 0 {
            session.undone = true;
            let manifest_path = session_dir.join("manifest.json");
            let tmp_path = session_dir.join("manifest.json.tmp");
            if let Ok(json) = serde_json::to_string_pretty(&session) {
                if std::fs::write(&tmp_path, json).is_ok() {
                    let _ = std::fs::rename(&tmp_path, &manifest_path);
                }
            }
        }

        Ok(report)
    }
}

//! Shared domain types for ClearSpace cleanup rules, scan items, smart plans, and undo records.

use serde::{Deserialize, Serialize};
use std::path::Path;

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

/// Platform-specific operations implemented in `cleaner-platform`.
pub trait PlatformAdapter {
    fn is_elevated(&self) -> bool;
    fn has_full_disk_access(&self) -> bool;
    fn move_to_trash(&self, path: &Path) -> Result<(), String>;
    fn recycle_bin_size(&self) -> u64;
    fn clear_recycle_bin(&self) -> Result<u64, String>;
    fn running_app_names(&self) -> Vec<String>;
}

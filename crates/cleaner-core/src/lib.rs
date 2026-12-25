//! ClearSpace shared cross-platform cleanup engine & safety kernel.
//!
//! Strictly 100% offline with zero network dependencies.
//! See `docs/SAFETY_MODEL.md` for the 5-layer anti-data-loss invariants.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Maximum files sampled by the content-aware guard before auto-cleaning an orphan folder.
pub const DEFAULT_CONTENT_SAMPLE_LIMIT: usize = 200;

/// Hardcoded path segments that may NEVER be targeted by any rule or UI action.
pub const KERNEL_PROTECTED_SEGMENTS: &[&str] = &[
    "wechat files",
    "xwechat_files",
    "tencent files",
    "telegram desktop",
    "whatsapp",
    "$recycle.bin",
    ".trash",
    "keychains",
];

/// File extensions treated as personal documents, media, archives, databases, keys, or game saves.
pub const USER_DATA_EXTENSIONS: &[&str] = &[
    ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".pdf", ".md",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp",
    ".mp4", ".mkv", ".avi", ".mp3", ".wav", ".flac",
    ".psd", ".ai", ".dwg",
    ".sav", ".save", ".slot", ".world",
    ".sqlite", ".sqlite3", ".db",
    ".zip", ".rar", ".7z",
    ".kdbx", ".pfx", ".pem", ".key",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Windows,
    Macos,
    All,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentProfile {
    pub sampled_files: usize,
    pub user_data_files: usize,
    pub junk_files: usize,
    pub has_user_data: bool,
    pub first_user_ext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmartCleanPlan {
    pub auto_safe: Vec<ScanItem>,
    pub auto_safe_bytes: u64,
    pub admin_locked: Vec<ScanItem>,
    pub admin_locked_bytes: u64,
    pub prompt_cards: Vec<DecisionCard>,
    pub hidden_noise_count: usize,
    pub running_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    pub version: u32,
    pub os: TargetOs,
    #[serde(default)]
    pub dynamic_skip_apps: Vec<String>,
    pub rules: Vec<RuleEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoEntry {
    pub kind: String,
    pub original_path: String,
    pub backup_file: Option<String>,
    pub timestamp_utc: String,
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

/// Checks whether a normalized path hits the unoverrideable kernel denylist.
pub fn is_kernel_protected(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase().replace('/', "\\");
    KERNEL_PROTECTED_SEGMENTS.iter().any(|seg| {
        let token = format!("\\{}\\", seg);
        let suffix = format!("\\{}", seg);
        lower.contains(&token) || lower.ends_with(&suffix)
    })
}

/// Checks whether a filename extension indicates personal data, media, keys, or game saves.
pub fn is_user_data_extension(ext: &str) -> bool {
    let lower = ext.to_lowercase();
    USER_DATA_EXTENSIONS.contains(&lower.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_blocks_wechat_4x_and_qq() {
        assert!(is_kernel_protected(Path::new(r"C:\Users\demo\Documents\xwechat_files\wxid")));
        assert!(is_kernel_protected(Path::new(r"C:\Users\demo\Documents\WeChat Files")));
        assert!(is_kernel_protected(Path::new(r"C:\Users\demo\Documents\Tencent Files\123")));
        assert!(!is_kernel_protected(Path::new(r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Cache")));
    }

    #[test]
    fn detects_sensitive_extensions() {
        assert!(is_user_data_extension(".docx"));
        assert!(is_user_data_extension(".SAV"));
        assert!(is_user_data_extension(".kdbx"));
        assert!(!is_user_data_extension(".tmp"));
        assert!(!is_user_data_extension(".log"));
    }
}

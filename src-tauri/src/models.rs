use cleaner_core::{CleanAction, InstalledApp, ScanItem, SmartCleanPlan};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub message: String,
    pub app_version: String,
    pub os: String,
    pub is_admin: bool,
    pub full_disk_access: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionsResponse {
    pub os: String,
    pub is_admin: bool,
    pub full_disk_access: bool,
    pub is_elevated: bool,
    pub has_full_disk_access: bool,
    pub current_user: Option<String>,
    pub current_sid: Option<String>,
    pub target_user_sid: Option<String>,
    pub target_profile: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionActionResult {
    pub action: String,
    pub message: String,
    pub should_exit: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    pub phase: String,
    pub completed: usize,
    pub total: usize,
    pub current_path: String,
    pub found_items: usize,
    pub found_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanProgressEvent {
    pub completed: usize,
    pub total: usize,
    pub current_item: String,
    pub current_path: String,
    pub freed_bytes: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSmartRequest {
    #[serde(default = "default_true")]
    pub include_deep: bool,
    #[serde(default = "default_true")]
    pub include_residue: bool,
    #[serde(default)]
    pub residue_deep: bool,
}

impl Default for ScanSmartRequest {
    fn default() -> Self {
        Self {
            include_deep: true,
            include_residue: true,
            residue_deep: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartScanResponse {
    pub plan: SmartCleanPlan,
    pub hidden_noise_items: Vec<ScanItem>,
    pub deep_items: Vec<ScanItem>,
    pub residue_items: Vec<ScanItem>,
    pub duration_ms: u64,
    pub scanned_targets: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvancedScanRequest {
    pub mode: String,
    #[serde(default)]
    pub deep_residue: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvancedScanResponse {
    pub mode: String,
    pub items: Vec<ScanItem>,
    pub hidden_noise_ids: Vec<String>,
    pub running_apps: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutePlanRequest {
    pub items: Vec<ScanItem>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanItemResult {
    pub id: String,
    pub app: String,
    pub desc: String,
    pub path: String,
    pub action: CleanAction,
    pub status: String,
    pub freed_bytes: u64,
    pub deleted_files: u64,
    pub failed_files: u64,
    pub undoable: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveDelta {
    pub mount_point: String,
    pub label: String,
    pub before_available_bytes: u64,
    pub after_available_bytes: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanReport {
    pub dry_run: bool,
    pub session_id: Option<String>,
    pub total_freed_bytes: u64,
    pub cleaned_count: usize,
    pub partial_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub undoable_count: usize,
    pub locked_apps: Vec<String>,
    pub drive_deltas: Vec<DriveDelta>,
    pub results: Vec<CleanItemResult>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoreItemRequest {
    pub item: ScanItem,
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyMutationRequest {
    pub action: String,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDiagnostics {
    pub app_version: String,
    pub os: String,
    pub data_dir: String,
    pub rules_loaded: usize,
    pub rule_source: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppsResponse {
    pub apps: Vec<InstalledApp>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanAppArtifactsRequest {
    pub app: InstalledApp,
    #[serde(default = "default_true")]
    pub include_bundled: bool,
    #[serde(default)]
    pub selected_bundled_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchUninstallerRequest {
    pub app: InstalledApp,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchUninstallerResponse {
    pub launched: bool,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopAppProcessesRequest {
    pub app: InstalledApp,
    #[serde(default)]
    pub bundled_apps: Vec<InstalledApp>,
}

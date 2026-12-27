use crate::models::{
    AdvancedScanRequest, AdvancedScanResponse, AppDiagnostics, CleanItemResult, CleanProgressEvent,
    CleanReport, DriveDelta, ExecutePlanRequest, IgnoreItemRequest, InstalledAppsResponse,
    LaunchUninstallerRequest, LaunchUninstallerResponse, PermissionActionResult,
    PermissionsResponse, PolicyMutationRequest, ScanAppArtifactsRequest, ScanProgressEvent,
    ScanSmartRequest, SmartScanResponse, StopAppProcessesRequest,
};
use cleaner_core::{
    apply_policy, build_smart_plan, expand_rule_targets, is_kernel_protected, is_path_guard_safe,
    is_reg_key_guard_safe, is_reg_value_guard_safe, is_symlink_or_reparse, load_rule_pack_from_str,
    load_rule_packs_from_dir, normalize_lexical_path, scan_targets_parallel, tree_operation,
    AppArtifactScanResult, CleanAction, CleanTier, DriveInfo, LoadedRuleSet, PlannerCapabilities,
    PlatformAdapter, PolicySettings, ResidueScanOptions, ScanEngine, ScanItem, ScanProgress,
    SmartCleanPlan, StopAppProcessesReport, TargetOs, TreeOpOptions, UndoEntry, UndoJournal,
    UndoReport, UndoSession,
};
use cleaner_platform::common::{unix_secs_to_iso8601, utc_now_iso8601};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EMBEDDED_WINDOWS_RULES: &str = include_str!("../../rules/windows.json");
const EMBEDDED_MACOS_RULES: &str = include_str!("../../rules/macos.json");
const EMBEDDED_DEV_COMMON_RULES: &str = include_str!("../../rules/dev_common.json");
const MAX_UNDO_SESSIONS_TO_KEEP: usize = 30;
const PROGRESS_THROTTLE_MS: u64 = 30;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub rules_dir: Option<PathBuf>,
    pub app_self_dir: Option<PathBuf>,
    pub app_version: String,
    pub target_os: TargetOs,
}

impl EngineConfig {
    pub fn policy_path(&self) -> PathBuf {
        self.data_dir.join("policy.json")
    }

    pub fn undo_dir(&self) -> PathBuf {
        self.data_dir.join("undo")
    }
}

pub fn active_target_os() -> TargetOs {
    #[cfg(target_os = "windows")]
    {
        TargetOs::Windows
    }
    #[cfg(target_os = "macos")]
    {
        TargetOs::Macos
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        TargetOs::All
    }
}

pub fn parse_target_user_args<I, S>(args: I) -> (Option<String>, Option<PathBuf>)
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut target_sid: Option<String> = None;
    let mut target_profile: Option<PathBuf> = None;

    let mut i = 0;
    while i < items.len() {
        match items[i].as_str() {
            "--target-sid" => {
                if let Some(val) = items.get(i + 1) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        target_sid = Some(trimmed.to_string());
                    }
                    i += 1;
                }
            }
            "--target-profile" => {
                if let Some(val) = items.get(i + 1) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        target_profile = Some(PathBuf::from(trimmed));
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    (target_sid, target_profile)
}

fn load_embedded_rule_set(target_os: TargetOs) -> Result<LoadedRuleSet, String> {
    let mut packs = Vec::new();
    match target_os {
        TargetOs::Windows => {
            packs.push(load_rule_pack_from_str(EMBEDDED_WINDOWS_RULES).map_err(|e| e.to_string())?);
        }
        TargetOs::Macos => {
            packs.push(load_rule_pack_from_str(EMBEDDED_MACOS_RULES).map_err(|e| e.to_string())?);
        }
        TargetOs::All => {
            packs.push(load_rule_pack_from_str(EMBEDDED_WINDOWS_RULES).map_err(|e| e.to_string())?);
            packs.push(load_rule_pack_from_str(EMBEDDED_MACOS_RULES).map_err(|e| e.to_string())?);
        }
    }
    packs.push(load_rule_pack_from_str(EMBEDDED_DEV_COMMON_RULES).map_err(|e| e.to_string())?);

    let mut rules = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut skip_apps = Vec::new();
    let mut seen_skip = HashSet::new();

    for pack in packs {
        for app in pack.dynamic_skip_apps {
            let lower = app.trim().to_ascii_lowercase();
            if !lower.is_empty() && seen_skip.insert(lower.clone()) {
                skip_apps.push(lower);
            }
        }
        for rule in pack.rules {
            let key_lower = rule.key.trim().to_ascii_lowercase();
            if seen_keys.insert(key_lower) {
                rules.push(rule);
            }
        }
    }

    Ok(LoadedRuleSet {
        rules,
        dynamic_skip_apps: skip_apps,
    })
}

pub fn load_active_rule_set(cfg: &EngineConfig) -> Result<(LoadedRuleSet, String), String> {
    if let Some(ref dir) = cfg.rules_dir {
        let has_dev = dir.join("dev_common.json").is_file();
        let has_os = match cfg.target_os {
            TargetOs::Windows => dir.join("windows.json").is_file(),
            TargetOs::Macos => dir.join("macos.json").is_file(),
            TargetOs::All => {
                dir.join("windows.json").is_file() && dir.join("macos.json").is_file()
            }
        };
        if has_dev && has_os {
            if let Ok(rs) = load_rule_packs_from_dir(dir, cfg.target_os) {
                return Ok((rs, format!("file:{}", dir.display())));
            }
        }
    }

    let rs = load_embedded_rule_set(cfg.target_os)?;
    Ok((rs, "embedded".to_string()))
}

pub fn build_diagnostics(cfg: &EngineConfig) -> AppDiagnostics {
    let (rules_loaded, rule_source) = match load_active_rule_set(cfg) {
        Ok((rs, src)) => (rs.rules.len(), src),
        Err(err) => (0, format!("error:{}", err)),
    };
    AppDiagnostics {
        app_version: cfg.app_version.clone(),
        os: std::env::consts::OS.to_string(),
        data_dir: cfg.data_dir.to_string_lossy().to_string(),
        rules_loaded,
        rule_source,
    }
}

pub fn build_permissions_response(adapter: &dyn PlatformAdapter) -> PermissionsResponse {
    let status = adapter.permission_status();
    PermissionsResponse {
        os: status.os,
        is_admin: status.is_elevated,
        full_disk_access: status.has_full_disk_access,
        is_elevated: status.is_elevated,
        has_full_disk_access: status.has_full_disk_access,
        current_user: status.current_user,
        current_sid: status.current_sid,
        target_user_sid: status.target_user_sid,
        target_profile: status
            .target_profile
            .map(|p| p.to_string_lossy().to_string()),
    }
}

#[cfg(target_os = "windows")]
fn ps_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

pub fn request_permission_action(
    adapter: &dyn PlatformAdapter,
) -> Result<PermissionActionResult, String> {
    #[cfg(target_os = "windows")]
    {
        if adapter.is_elevated() {
            return Ok(PermissionActionResult {
                action: "already_elevated".to_string(),
                message: "ClearSpace is already running as Administrator.".to_string(),
                should_exit: false,
            });
        }
        let status = adapter.permission_status();
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {}", e))?;
        let mut arg_parts: Vec<String> = Vec::new();
        if let Some(sid) = status.target_user_sid.or(status.current_sid) {
            if !sid.trim().is_empty() {
                arg_parts.push(ps_single_quote("--target-sid"));
                arg_parts.push(ps_single_quote(&sid));
            }
        }
        if let Some(prof) = status.target_profile {
            let s = prof.to_string_lossy().to_string();
            if !s.trim().is_empty() {
                arg_parts.push(ps_single_quote("--target-profile"));
                arg_parts.push(ps_single_quote(&s));
            }
        }
        let ps_cmd = if arg_parts.is_empty() {
            format!(
                "Start-Process -FilePath {} -Verb RunAs",
                ps_single_quote(&exe.to_string_lossy())
            )
        } else {
            format!(
                "Start-Process -FilePath {} -ArgumentList @({}) -Verb RunAs",
                ps_single_quote(&exe.to_string_lossy()),
                arg_parts.join(", ")
            )
        };
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("failed to invoke UAC elevation prompt: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "UAC elevation request was cancelled or denied.".to_string()
            } else {
                format!("UAC elevation request failed: {}", stderr)
            });
        }
        Ok(PermissionActionResult {
            action: "relaunch_requested".to_string(),
            message: "Elevated instance requested. This window will close if approved.".to_string(),
            should_exit: true,
        })
    }

    #[cfg(target_os = "macos")]
    {
        adapter.open_permission_settings()?;
        Ok(PermissionActionResult {
            action: "opened_settings".to_string(),
            message: "Opened System Settings → Full Disk Access.".to_string(),
            should_exit: false,
        })
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = adapter;
        Ok(PermissionActionResult {
            action: "unsupported".to_string(),
            message: "Permission elevation helper is not supported on this OS.".to_string(),
            should_exit: false,
        })
    }
}

fn collect_visible_ids(plan: &SmartCleanPlan) -> HashSet<String> {
    let mut visible = HashSet::new();
    for it in &plan.auto_safe {
        visible.insert(it.id.clone());
    }
    for it in &plan.admin_locked {
        visible.insert(it.id.clone());
    }
    for card in &plan.prompt_cards {
        for it in &card.items {
            visible.insert(it.id.clone());
        }
    }
    visible
}

fn scan_rules_with_progress(
    adapter: &dyn PlatformAdapter,
    cfg: &EngineConfig,
    on_progress: &(dyn Fn(ScanProgressEvent) + Send + Sync),
) -> Result<(Vec<ScanItem>, usize), String> {
    on_progress(ScanProgressEvent {
        phase: "rules".to_string(),
        completed: 0,
        total: 0,
        current_path: String::new(),
        found_items: 0,
        found_bytes: 0,
    });

    let (rule_set, _) = load_active_rule_set(cfg)?;
    let token_ctx = adapter.build_token_context(cfg.app_self_dir.as_deref());
    let targets = expand_rule_targets(&rule_set.rules, &token_ctx, cfg.target_os);
    let total_targets = targets.len();

    let last_emit = Mutex::new(
        Instant::now()
            .checked_sub(Duration::from_millis(PROGRESS_THROTTLE_MS * 2))
            .unwrap_or_else(Instant::now),
    );
    let cb = |p: ScanProgress| {
        let should_emit = p.completed == p.total
            || p.completed == 1
            || {
                let mut guard = last_emit.lock().unwrap();
                if guard.elapsed() >= Duration::from_millis(PROGRESS_THROTTLE_MS) {
                    *guard = Instant::now();
                    true
                } else {
                    false
                }
            };
        if should_emit {
            on_progress(ScanProgressEvent {
                phase: "scanning".to_string(),
                completed: p.completed,
                total: p.total,
                current_path: p.current_path,
                found_items: 0,
                found_bytes: 0,
            });
        }
    };

    let items = scan_targets_parallel(&targets, &token_ctx, None, Some(&cb));
    Ok((items, total_targets))
}

fn build_capabilities(adapter: &dyn PlatformAdapter) -> (PlannerCapabilities, Vec<String>) {
    let running_apps = adapter.running_app_names();
    let caps = PlannerCapabilities {
        is_admin: adapter.is_elevated(),
        has_full_disk_access: adapter.has_full_disk_access(),
        running_apps: running_apps.clone(),
    };
    (caps, running_apps)
}

pub fn run_smart_scan(
    adapter: &dyn PlatformAdapter,
    cfg: &EngineConfig,
    req: &ScanSmartRequest,
    on_progress: &(dyn Fn(ScanProgressEvent) + Send + Sync),
) -> Result<SmartScanResponse, String> {
    let start = Instant::now();

    // Run rule scanning, deep system inspection, and residue discovery concurrently
    // so wall-clock latency is max(rules, deep, residue) rather than their sum.
    let (rules_res, deep_items_raw, residue_items_raw) = std::thread::scope(|s| {
        let rules_handle = s.spawn(|| scan_rules_with_progress(adapter, cfg, on_progress));
        let deep_handle = if req.include_deep {
            Some(s.spawn(|| adapter.scan_system_deep_items()))
        } else {
            None
        };
        let residue_handle = if req.include_residue {
            let residue_deep = req.residue_deep;
            Some(s.spawn(move || {
                adapter.scan_residue(&ResidueScanOptions {
                    include_files: true,
                    include_services: true,
                    include_tasks: true,
                    deep: residue_deep,
                    extra_installed_names: Vec::new(),
                })
            }))
        } else {
            None
        };

        let rules = rules_handle
            .join()
            .map_err(|_| "rule scan thread panicked".to_string())?;
        let deep = match deep_handle {
            Some(h) => h.join().unwrap_or_default(),
            None => Vec::new(),
        };
        let residue = match residue_handle {
            Some(h) => h.join().unwrap_or_default(),
            None => Vec::new(),
        };
        Ok::<_, String>((rules, deep, residue))
    })?;

    let (mut all_items, scanned_targets) = rules_res?;
    all_items.extend(deep_items_raw);
    all_items.extend(residue_items_raw);

    let found_bytes: u64 = all_items.iter().map(|i| i.bytes).sum();
    on_progress(ScanProgressEvent {
        phase: "planning".to_string(),
        completed: scanned_targets,
        total: scanned_targets,
        current_path: String::new(),
        found_items: all_items.len(),
        found_bytes,
    });

    let policy = PolicySettings::load_from_file_or_default(&cfg.policy_path());
    let (caps, _) = build_capabilities(adapter);
    let plan = build_smart_plan(&all_items, &policy, &caps);
    let visible_ids = collect_visible_ids(&plan);
    let tiered_all = apply_policy(&all_items, &policy);

    let mut deep_items = Vec::new();
    let mut residue_items = Vec::new();
    let mut hidden_noise_items = Vec::new();

    for it in tiered_all {
        if it.action != CleanAction::None
            && it.tier != CleanTier::Never
            && !visible_ids.contains(&it.id)
        {
            hidden_noise_items.push(it.clone());
        }
        match it.engine {
            ScanEngine::Junk => deep_items.push(it),
            ScanEngine::Residue => residue_items.push(it),
        }
    }

    deep_items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.app.cmp(&b.app)));
    residue_items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.app.cmp(&b.app)));
    hidden_noise_items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.app.cmp(&b.app)));

    on_progress(ScanProgressEvent {
        phase: "done".to_string(),
        completed: scanned_targets,
        total: scanned_targets,
        current_path: String::new(),
        found_items: all_items.len(),
        found_bytes,
    });

    Ok(SmartScanResponse {
        plan,
        hidden_noise_items,
        deep_items,
        residue_items,
        duration_ms: start.elapsed().as_millis() as u64,
        scanned_targets,
    })
}

pub fn run_advanced_scan(
    adapter: &dyn PlatformAdapter,
    cfg: &EngineConfig,
    req: &AdvancedScanRequest,
    on_progress: &(dyn Fn(ScanProgressEvent) + Send + Sync),
) -> Result<AdvancedScanResponse, String> {
    let start = Instant::now();
    let mode = req.mode.trim().to_ascii_lowercase();
    let all_items = match mode.as_str() {
        "deep" => {
            let (mut items, scanned_targets) = scan_rules_with_progress(adapter, cfg, on_progress)?;
            let found_bytes: u64 = items.iter().map(|i| i.bytes).sum();
            on_progress(ScanProgressEvent {
                phase: "system_deep".to_string(),
                completed: scanned_targets,
                total: scanned_targets,
                current_path: String::new(),
                found_items: items.len(),
                found_bytes,
            });
            items.extend(adapter.scan_system_deep_items());
            items
        }
        "residue" => {
            on_progress(ScanProgressEvent {
                phase: "residue".to_string(),
                completed: 0,
                total: 0,
                current_path: String::new(),
                found_items: 0,
                found_bytes: 0,
            });
            adapter.scan_residue(&ResidueScanOptions {
                include_files: true,
                include_services: true,
                include_tasks: true,
                deep: req.deep_residue,
                extra_installed_names: Vec::new(),
            })
        }
        other => {
            return Err(format!(
                "unsupported advanced scan mode '{}' (expected 'deep' or 'residue')",
                other
            ));
        }
    };

    let policy = PolicySettings::load_from_file_or_default(&cfg.policy_path());
    let (caps, running_apps) = build_capabilities(adapter);
    let plan = build_smart_plan(&all_items, &policy, &caps);
    let visible_ids = collect_visible_ids(&plan);
    let mut items = apply_policy(&all_items, &policy);
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.app.cmp(&b.app)));

    let hidden_noise_ids: Vec<String> = items
        .iter()
        .filter(|it| {
            it.action != CleanAction::None
                && it.tier != CleanTier::Never
                && !visible_ids.contains(&it.id)
        })
        .map(|it| it.id.clone())
        .collect();

    on_progress(ScanProgressEvent {
        phase: "done".to_string(),
        completed: items.len(),
        total: items.len(),
        current_path: String::new(),
        found_items: items.len(),
        found_bytes: items.iter().map(|i| i.bytes).sum(),
    });

    Ok(AdvancedScanResponse {
        mode,
        items,
        hidden_noise_ids,
        running_apps,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn generate_session_id() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let iso = unix_secs_to_iso8601(dur.as_secs());
    let compact: String = iso.chars().filter(|c| c.is_ascii_digit()).collect();
    let ms = dur.subsec_millis();
    if compact.len() >= 14 {
        format!("{}_{}_{:03}", &compact[..8], &compact[8..14], ms)
    } else {
        format!("{}_{:03}", dur.as_secs(), ms)
    }
}

fn is_steam_running(running_apps: &[String]) -> bool {
    running_apps
        .iter()
        .any(|name| name.to_ascii_lowercase().contains("steam"))
}

fn detect_locked_apps_for_results(
    running_apps: &[String],
    results: &[CleanItemResult],
) -> Vec<String> {
    if running_apps.is_empty() || results.is_empty() {
        return Vec::new();
    }
    let problem_paths: String = results
        .iter()
        .filter(|r| matches!(r.status.as_str(), "skipped_locked" | "partial" | "failed"))
        .map(|r| r.path.to_ascii_lowercase().replace('/', "\\"))
        .collect::<Vec<_>>()
        .join("\n");
    if problem_paths.is_empty() {
        return Vec::new();
    }
    let running_lower: Vec<String> = running_apps
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let hints: &[(&[&str], &str, &[&str])] = &[
        (&["chrome", "google chrome"], "Chrome", &["chrome"]),
        (&["msedge", "edge", "microsoft edge"], "Edge", &["\\edge\\"]),
        (&["firefox"], "Firefox", &["firefox"]),
        (&["code", "vs code", "vscode"], "VS Code", &["\\code\\"]),
        (&["steam"], "Steam", &["steam"]),
    ];
    let mut locked = Vec::new();
    for (aliases, label, path_hints) in hints {
        let is_running = running_lower
            .iter()
            .any(|p| aliases.iter().any(|a| p == a || p.contains(a)));
        if is_running && path_hints.iter().any(|h| problem_paths.contains(h)) {
            locked.push((*label).to_string());
        }
    }
    locked
}

fn compute_drive_deltas(before: &[DriveInfo], after: &[DriveInfo]) -> Vec<DriveDelta> {
    let after_map: HashMap<&str, &DriveInfo> = after
        .iter()
        .map(|d| (d.mount_point.as_str(), d))
        .collect();
    before
        .iter()
        .filter_map(|b| {
            let a = after_map.get(b.mount_point.as_str())?;
            Some(DriveDelta {
                mount_point: b.mount_point.clone(),
                label: b.label.clone(),
                before_available_bytes: b.available_bytes,
                after_available_bytes: a.available_bytes,
                reclaimed_bytes: a.available_bytes.saturating_sub(b.available_bytes),
            })
        })
        .collect()
}

pub fn run_execute_plan(
    adapter: &dyn PlatformAdapter,
    cfg: &EngineConfig,
    req: &ExecutePlanRequest,
    on_progress: &(dyn Fn(CleanProgressEvent) + Send + Sync),
) -> Result<CleanReport, String> {
    let start = Instant::now();
    let drives_before = adapter.list_drives();
    let (caps, running_apps) = build_capabilities(adapter);
    let token_ctx = adapter.build_token_context(cfg.app_self_dir.as_deref());
    let steam_running = is_steam_running(&running_apps);

    let mut journal: Option<UndoJournal> = None;
    let mut session_id: Option<String> = None;
    if !req.dry_run && !req.items.is_empty() {
        let undo_dir = cfg.undo_dir();
        let _ = UndoJournal::prune_old_sessions(&undo_dir, MAX_UNDO_SESSIONS_TO_KEEP);
        let sid = generate_session_id();
        let created = utc_now_iso8601();
        match UndoJournal::start_session(&undo_dir, &sid, &cfg.app_version, &created) {
            Ok(j) => {
                session_id = Some(sid);
                journal = Some(j);
            }
            Err(err) => {
                return Err(format!("failed to initialize undo journal: {}", err));
            }
        }
    }

    let total = req.items.len();
    let mut results = Vec::with_capacity(total);
    let mut total_freed_bytes: u64 = 0;
    let mut cleaned_count: usize = 0;
    let mut partial_count: usize = 0;
    let mut skipped_count: usize = 0;
    let mut failed_count: usize = 0;
    let mut undoable_count: usize = 0;

    for (idx, item) in req.items.iter().enumerate() {
        on_progress(CleanProgressEvent {
            completed: idx,
            total,
            current_item: format!("{} - {}", item.app, item.desc),
            current_path: item.path.clone(),
            freed_bytes: total_freed_bytes,
            dry_run: req.dry_run,
        });

        let item_result = if item.action == CleanAction::None {
            skipped_count += 1;
            CleanItemResult {
                id: item.id.clone(),
                app: item.app.clone(),
                desc: item.desc.clone(),
                path: item.path.clone(),
                action: item.action,
                status: "skipped".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                failed_files: 0,
                undoable: false,
                message: Some("Informational item only.".to_string()),
            }
        } else if !caps.has_permission_for(item) {
            skipped_count += 1;
            CleanItemResult {
                id: item.id.clone(),
                app: item.app.clone(),
                desc: item.desc.clone(),
                path: item.path.clone(),
                action: item.action,
                status: "skipped_permission".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                failed_files: 0,
                undoable: false,
                message: Some("Requires elevation or Full Disk Access.".to_string()),
            }
        } else if matches!(item.group_key.as_str(), "win_steam_dl" | "steam-dl") && steam_running {
            skipped_count += 1;
            CleanItemResult {
                id: item.id.clone(),
                app: item.app.clone(),
                desc: item.desc.clone(),
                path: item.path.clone(),
                action: item.action,
                status: "skipped_locked".to_string(),
                freed_bytes: 0,
                deleted_files: 0,
                failed_files: 0,
                undoable: false,
                message: Some("Skipped while Steam is running to avoid corrupting downloads.".to_string()),
            }
        } else {
            match item.action {
                CleanAction::Clear
                | CleanAction::Filtered
                | CleanAction::WholeDir
                | CleanAction::Aged => {
                    let cutoff = if item.action == CleanAction::Aged && item.old_days > 0 {
                        SystemTime::now().checked_sub(Duration::from_secs(item.old_days as u64 * 86_400))
                    } else {
                        None
                    };
                    let keep_root = !item.whole_dir && item.action != CleanAction::WholeDir;
                    let remove_dirs =
                        matches!(item.action, CleanAction::Clear | CleanAction::WholeDir);
                    let opts = TreeOpOptions {
                        cutoff,
                        filter: item.filter.clone(),
                        top_only: item.top_only,
                        delete: !req.dry_run,
                        keep_root,
                        remove_dirs,
                    };
                    let tr = tree_operation(Path::new(&item.path), &opts, Some(&token_ctx));

                    if req.dry_run {
                        total_freed_bytes = total_freed_bytes.saturating_add(tr.bytes);
                        cleaned_count += 1;
                        CleanItemResult {
                            id: item.id.clone(),
                            app: item.app.clone(),
                            desc: item.desc.clone(),
                            path: item.path.clone(),
                            action: item.action,
                            status: "simulated".to_string(),
                            freed_bytes: tr.bytes,
                            deleted_files: tr.files,
                            failed_files: tr.failed,
                            undoable: false,
                            message: None,
                        }
                    } else {
                        if tr.deleted > 0 || tr.links_removed > 0 {
                            if let Some(ref mut j) = journal {
                                let _ = j.record_entry(UndoEntry {
                                    kind: "deleted".to_string(),
                                    original_path: item.path.clone(),
                                    backup_file: None,
                                    timestamp_utc: utc_now_iso8601(),
                                    bytes: tr.freed,
                                    undoable: false,
                                    ..UndoEntry::default()
                                });
                            }
                        }
                        total_freed_bytes = total_freed_bytes.saturating_add(tr.freed);
                        let (status, msg) = if tr.deleted > 0 && tr.failed == 0 {
                            cleaned_count += 1;
                            ("cleaned".to_string(), None)
                        } else if tr.deleted > 0 && tr.failed > 0 {
                            partial_count += 1;
                            (
                                "partial".to_string(),
                                Some(format!("{} files locked or inaccessible.", tr.failed)),
                            )
                        } else if tr.failed > 0 {
                            if !tr.found {
                                skipped_count += 1;
                                ("skipped".to_string(), Some("Path not found.".to_string()))
                            } else {
                                skipped_count += 1;
                                (
                                    "skipped_locked".to_string(),
                                    Some(format!("{} locked/protected entries skipped.", tr.failed)),
                                )
                            }
                        } else if tr.links_removed > 0 {
                            cleaned_count += 1;
                            ("cleaned".to_string(), None)
                        } else {
                            skipped_count += 1;
                            ("skipped".to_string(), Some("Nothing to remove.".to_string()))
                        };
                        CleanItemResult {
                            id: item.id.clone(),
                            app: item.app.clone(),
                            desc: item.desc.clone(),
                            path: item.path.clone(),
                            action: item.action,
                            status,
                            freed_bytes: tr.freed,
                            deleted_files: tr.deleted,
                            failed_files: tr.failed,
                            undoable: false,
                            message: msg,
                        }
                    }
                }
                CleanAction::Folder
                | CleanAction::File
                | CleanAction::RegKey
                | CleanAction::RegValue
                | CleanAction::Service
                | CleanAction::Task => {
                    if req.dry_run {
                        let guard_err = validate_reversible_dry_run(item, &token_ctx);
                        if let Some(err) = guard_err {
                            failed_count += 1;
                            CleanItemResult {
                                id: item.id.clone(),
                                app: item.app.clone(),
                                desc: item.desc.clone(),
                                path: item.path.clone(),
                                action: item.action,
                                status: "failed".to_string(),
                                freed_bytes: 0,
                                deleted_files: 0,
                                failed_files: 1,
                                undoable: false,
                                message: Some(err),
                            }
                        } else {
                            total_freed_bytes = total_freed_bytes.saturating_add(item.bytes);
                            cleaned_count += 1;
                            CleanItemResult {
                                id: item.id.clone(),
                                app: item.app.clone(),
                                desc: item.desc.clone(),
                                path: item.path.clone(),
                                action: item.action,
                                status: "simulated".to_string(),
                                freed_bytes: item.bytes,
                                deleted_files: item.files.max(1),
                                failed_files: 0,
                                undoable: true,
                                message: None,
                            }
                        }
                    } else {
                        let j = journal.as_mut().expect("journal initialized for execute");
                        match adapter.backup_and_remove_item(item, j) {
                            Ok(freed) => {
                                total_freed_bytes = total_freed_bytes.saturating_add(freed);
                                cleaned_count += 1;
                                undoable_count += 1;
                                CleanItemResult {
                                    id: item.id.clone(),
                                    app: item.app.clone(),
                                    desc: item.desc.clone(),
                                    path: item.path.clone(),
                                    action: item.action,
                                    status: "cleaned".to_string(),
                                    freed_bytes: freed,
                                    deleted_files: item.files.max(1),
                                    failed_files: 0,
                                    undoable: true,
                                    message: None,
                                }
                            }
                            Err(err) => {
                                failed_count += 1;
                                CleanItemResult {
                                    id: item.id.clone(),
                                    app: item.app.clone(),
                                    desc: item.desc.clone(),
                                    path: item.path.clone(),
                                    action: item.action,
                                    status: "failed".to_string(),
                                    freed_bytes: 0,
                                    deleted_files: 0,
                                    failed_files: 1,
                                    undoable: false,
                                    message: Some(err),
                                }
                            }
                        }
                    }
                }
                CleanAction::RecycleBin
                | CleanAction::DeliveryOpt
                | CleanAction::WinSxS
                | CleanAction::TmSnapshots => {
                    if req.dry_run {
                        total_freed_bytes = total_freed_bytes.saturating_add(item.bytes);
                        cleaned_count += 1;
                        CleanItemResult {
                            id: item.id.clone(),
                            app: item.app.clone(),
                            desc: item.desc.clone(),
                            path: item.path.clone(),
                            action: item.action,
                            status: "simulated".to_string(),
                            freed_bytes: item.bytes,
                            deleted_files: item.files,
                            failed_files: 0,
                            undoable: false,
                            message: None,
                        }
                    } else {
                        let j = journal.as_mut().expect("journal initialized for execute");
                        match adapter.backup_and_remove_item(item, j) {
                            Ok(freed) => {
                                let _ = j.record_entry(UndoEntry {
                                    kind: "deleted".to_string(),
                                    original_path: if item.path.is_empty() {
                                        format!("{}: {}", item.app, item.desc)
                                    } else {
                                        item.path.clone()
                                    },
                                    backup_file: None,
                                    timestamp_utc: utc_now_iso8601(),
                                    bytes: freed,
                                    undoable: false,
                                    ..UndoEntry::default()
                                });
                                total_freed_bytes = total_freed_bytes.saturating_add(freed);
                                cleaned_count += 1;
                                CleanItemResult {
                                    id: item.id.clone(),
                                    app: item.app.clone(),
                                    desc: item.desc.clone(),
                                    path: item.path.clone(),
                                    action: item.action,
                                    status: "cleaned".to_string(),
                                    freed_bytes: freed,
                                    deleted_files: item.files,
                                    failed_files: 0,
                                    undoable: false,
                                    message: None,
                                }
                            }
                            Err(err) => {
                                failed_count += 1;
                                CleanItemResult {
                                    id: item.id.clone(),
                                    app: item.app.clone(),
                                    desc: item.desc.clone(),
                                    path: item.path.clone(),
                                    action: item.action,
                                    status: "failed".to_string(),
                                    freed_bytes: 0,
                                    deleted_files: 0,
                                    failed_files: 1,
                                    undoable: false,
                                    message: Some(err),
                                }
                            }
                        }
                    }
                }
                CleanAction::None => unreachable!(),
            }
        };

        results.push(item_result);
    }

    on_progress(CleanProgressEvent {
        completed: total,
        total,
        current_item: String::new(),
        current_path: String::new(),
        freed_bytes: total_freed_bytes,
        dry_run: req.dry_run,
    });

    let locked_apps = detect_locked_apps_for_results(&running_apps, &results);
    let drive_deltas = if req.dry_run {
        Vec::new()
    } else {
        let drives_after = adapter.list_drives();
        compute_drive_deltas(&drives_before, &drives_after)
    };

    Ok(CleanReport {
        dry_run: req.dry_run,
        session_id,
        total_freed_bytes,
        cleaned_count,
        partial_count,
        skipped_count,
        failed_count,
        undoable_count,
        locked_apps,
        drive_deltas,
        results,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn validate_reversible_dry_run(item: &ScanItem, ctx: &cleaner_core::TokenContext) -> Option<String> {
    match item.action {
        CleanAction::Folder | CleanAction::File => {
            let p = Path::new(&item.path);
            if is_kernel_protected(p) || !is_path_guard_safe(p, Some(ctx)) {
                return Some(format!("Path blocked by safety guard: {}", item.path));
            }
            None
        }
        CleanAction::RegKey => {
            let reg_full = item.reg_full_name.as_deref().unwrap_or(&item.path);
            if !is_reg_key_guard_safe(reg_full) {
                return Some(format!("Registry key blocked by safety guard: {}", reg_full));
            }
            None
        }
        CleanAction::RegValue => {
            let reg_full = item.reg_full_name.as_deref().unwrap_or("");
            let val_name = item.value_name.as_deref().unwrap_or("");
            if !is_reg_value_guard_safe(reg_full, val_name) {
                return Some(format!(
                    "Registry value blocked by safety guard: {}\\{}",
                    reg_full, val_name
                ));
            }
            None
        }
        _ => None,
    }
}

pub fn get_policy(cfg: &EngineConfig) -> PolicySettings {
    PolicySettings::load_from_file_or_default(&cfg.policy_path())
}

pub fn ignore_scan_item(cfg: &EngineConfig, req: &IgnoreItemRequest) -> Result<bool, String> {
    let mut policy = PolicySettings::load_from_file_or_default(&cfg.policy_path());
    let mode = req.mode.as_deref().unwrap_or("");

    // Safety invariant: residue folders are ALWAYS tracked by fingerprint, never never_clean_groups.
    if req.item.engine == ScanEngine::Residue && req.item.action == CleanAction::Folder {
        policy.ignore_folder(&req.item);
    } else if mode == "fingerprint" {
        policy.ignore_folder(&req.item);
    } else if mode != "path" && !req.item.group_key.trim().is_empty() {
        policy
            .never_clean_groups
            .insert(req.item.group_key.trim().to_string());
    } else if !req.item.path.trim().is_empty() {
        let norm = normalize_lexical_path(&req.item.path);
        if !policy.is_ignored_path(&norm) {
            policy.ignore_paths.push(norm);
        }
    } else if !req.item.group_key.trim().is_empty() {
        policy
            .never_clean_groups
            .insert(req.item.group_key.trim().to_string());
    } else {
        return Ok(false);
    }

    policy
        .save_to_file(&cfg.policy_path())
        .map_err(|e| format!("failed to save policy settings: {}", e))?;
    Ok(true)
}

pub fn mutate_policy(
    cfg: &EngineConfig,
    req: &PolicyMutationRequest,
) -> Result<PolicySettings, String> {
    let mut policy = PolicySettings::load_from_file_or_default(&cfg.policy_path());
    match req.action.as_str() {
        "remove_never_group" => {
            if let Some(ref k) = req.key {
                policy.never_clean_groups.remove(k);
            }
        }
        "remove_always_group" => {
            if let Some(ref k) = req.key {
                policy.always_clean_groups.remove(k);
            }
        }
        "add_always_group" => {
            if let Some(ref k) = req.key {
                let trimmed = k.trim();
                if !trimmed.is_empty() {
                    policy.never_clean_groups.remove(trimmed);
                    policy.always_clean_groups.insert(trimmed.to_string());
                }
            }
        }
        "remove_ignored_folder" => {
            if let Some(ref p) = req.path {
                policy.ignored_folders.remove(p);
                let norm = normalize_lexical_path(p).to_lowercase();
                policy.ignored_folders.remove(&norm);
            }
        }
        "remove_ignore_path" => {
            if let Some(ref p) = req.path {
                let target = normalize_lexical_path(p).to_lowercase();
                policy
                    .ignore_paths
                    .retain(|existing| normalize_lexical_path(existing).to_lowercase() != target);
            }
        }
        "reset_all" => {
            policy = PolicySettings::default();
        }
        other => {
            return Err(format!("unknown policy action: {}", other));
        }
    }

    policy
        .save_to_file(&cfg.policy_path())
        .map_err(|e| format!("failed to save policy settings: {}", e))?;
    Ok(policy)
}

pub fn list_undo_sessions(cfg: &EngineConfig) -> Result<Vec<UndoSession>, String> {
    UndoJournal::list_sessions(&cfg.undo_dir())
        .map_err(|e| format!("failed to list undo sessions: {}", e))
}

fn is_valid_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn restore_undo_session(
    adapter: &dyn PlatformAdapter,
    cfg: &EngineConfig,
    session_id: &str,
) -> Result<UndoReport, String> {
    if !is_valid_session_id(session_id) {
        return Err("invalid session id".to_string());
    }
    let session_dir = cfg.undo_dir().join(format!("undo_{}", session_id));
    if !matches!(is_symlink_or_reparse(&session_dir), Ok(false)) || !session_dir.is_dir() {
        return Err(format!("undo session '{}' not found", session_id));
    }
    adapter.restore_undo_session(&session_dir)
}

pub fn run_list_installed_apps(adapter: &dyn PlatformAdapter) -> InstalledAppsResponse {
    let start = Instant::now();
    let apps = adapter.list_installed_apps();
    InstalledAppsResponse {
        apps,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

pub fn run_scan_app_artifacts(
    adapter: &dyn PlatformAdapter,
    req: &ScanAppArtifactsRequest,
) -> AppArtifactScanResult {
    adapter.scan_app_artifacts(&req.app, req.include_bundled, &req.selected_bundled_ids)
}

pub fn run_launch_app_uninstaller(
    adapter: &dyn PlatformAdapter,
    req: &LaunchUninstallerRequest,
) -> Result<LaunchUninstallerResponse, String> {
    let message = adapter.launch_official_uninstaller(&req.app)?;
    Ok(LaunchUninstallerResponse {
        launched: true,
        message,
    })
}

pub fn run_stop_app_processes(
    adapter: &dyn PlatformAdapter,
    req: &StopAppProcessesRequest,
) -> Result<StopAppProcessesReport, String> {
    adapter.stop_app_processes(&req.app, &req.bundled_apps)
}

pub fn validate_reveal_target(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("empty path cannot be revealed".to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("HKEY_")
        || upper.starts_with("HKLM\\")
        || upper.starts_with("HKCU\\")
        || upper.starts_with("HKU\\")
        || upper.starts_with("HKCR\\")
    {
        return Err("registry paths cannot be opened in the file manager".to_string());
    }

    let mut candidate = PathBuf::from(trimmed);
    if candidate.exists() {
        return Ok(candidate);
    }
    while let Some(parent) = candidate.parent() {
        if parent.as_os_str().is_empty() {
            break;
        }
        if parent.exists() {
            return Ok(parent.to_path_buf());
        }
        candidate = parent.to_path_buf();
    }
    Err(format!("path does not exist: {}", trimmed))
}

pub fn reveal_in_file_manager(raw_path: &str) -> Result<(), String> {
    let target = validate_reveal_target(raw_path)?;
    #[cfg(target_os = "windows")]
    {
        let status = if target.is_file() {
            std::process::Command::new("explorer.exe")
                .arg(format!("/select,{}", target.to_string_lossy()))
                .spawn()
        } else {
            std::process::Command::new("explorer.exe")
                .arg(&target)
                .spawn()
        };
        status
            .map(|_| ())
            .map_err(|e| format!("failed to launch explorer.exe: {}", e))
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .args(["-R", &target.to_string_lossy()])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to launch Finder: {}", e))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = target;
        Err("file manager reveal is not supported on this OS".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cleaner_core::{EvidenceKind, InstalledApp, PermissionStatus, SystemActionKind, SystemActionResult, TokenContext};
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "clearspace_tauri_test_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockPlatformAdapter {
        elevated: bool,
        fda: bool,
        drives: Vec<DriveInfo>,
        running_apps: Vec<String>,
        deep_items: Vec<ScanItem>,
        residue_items: Vec<ScanItem>,
        token_ctx: TokenContext,
        trashed_paths: Mutex<Vec<String>>,
        restored_paths: Mutex<Vec<String>>,
    }

    impl MockPlatformAdapter {
        fn new(root: &Path) -> Self {
            let local = root.join("Local");
            let roaming = root.join("Roaming");
            let profile = root.join("Profile");
            let lib_caches = root.join("Library").join("Caches");
            let lib_logs = root.join("Library").join("Logs");
            let lib_app_support = root.join("Library").join("Application Support");
            let lib_prefs = root.join("Library").join("Preferences");
            let _ = fs::create_dir_all(&local);
            let _ = fs::create_dir_all(&roaming);
            let _ = fs::create_dir_all(&profile);
            let _ = fs::create_dir_all(&lib_caches);
            let _ = fs::create_dir_all(&lib_logs);
            let _ = fs::create_dir_all(&lib_app_support);
            let _ = fs::create_dir_all(&lib_prefs);
            Self {
                elevated: false,
                fda: true,
                drives: vec![DriveInfo {
                    mount_point: "C:\\".to_string(),
                    label: "System".to_string(),
                    file_system: "NTFS".to_string(),
                    total_bytes: 500_000_000_000,
                    available_bytes: 200_000_000_000,
                    is_fixed: true,
                    is_system: true,
                }],
                running_apps: Vec::new(),
                deep_items: Vec::new(),
                residue_items: Vec::new(),
                token_ctx: TokenContext {
                    local: Some(local.to_string_lossy().to_string()),
                    roaming: Some(roaming.to_string_lossy().to_string()),
                    profile: Some(profile.to_string_lossy().to_string()),
                    home: Some(profile.to_string_lossy().to_string()),
                    lib_caches: Some(lib_caches.to_string_lossy().to_string()),
                    lib_logs: Some(lib_logs.to_string_lossy().to_string()),
                    lib_app_support: Some(lib_app_support.to_string_lossy().to_string()),
                    lib_prefs: Some(lib_prefs.to_string_lossy().to_string()),
                    ..TokenContext::default()
                },
                trashed_paths: Mutex::new(Vec::new()),
                restored_paths: Mutex::new(Vec::new()),
            }
        }
    }

    impl PlatformAdapter for MockPlatformAdapter {
        fn is_elevated(&self) -> bool {
            self.elevated
        }
        fn has_full_disk_access(&self) -> bool {
            self.fda
        }
        fn permission_status(&self) -> PermissionStatus {
            PermissionStatus {
                os: "windows".to_string(),
                is_elevated: self.elevated,
                has_full_disk_access: self.fda,
                current_user: Some("tester".to_string()),
                current_sid: Some("S-1-5-21-1000".to_string()),
                target_user_sid: None,
                target_profile: self.token_ctx.profile.as_ref().map(PathBuf::from),
            }
        }
        fn open_permission_settings(&self) -> Result<(), String> {
            Ok(())
        }
        fn build_token_context(&self, _app_self_dir: Option<&Path>) -> TokenContext {
            self.token_ctx.clone()
        }
        fn list_drives(&self) -> Vec<DriveInfo> {
            self.drives.clone()
        }
        fn drive_free_bytes(&self, _path: &Path) -> u64 {
            200_000_000_000
        }
        fn move_to_trash(&self, path: &Path) -> Result<(), String> {
            self.trashed_paths
                .lock()
                .unwrap()
                .push(path.to_string_lossy().to_string());
            let _ = fs::remove_dir_all(path);
            Ok(())
        }
        fn restore_from_trash(&self, original_path: &Path) -> Result<(), String> {
            self.restored_paths
                .lock()
                .unwrap()
                .push(original_path.to_string_lossy().to_string());
            Ok(())
        }
        fn recycle_bin_size(&self) -> u64 {
            0
        }
        fn clear_recycle_bin(&self) -> Result<u64, String> {
            Ok(0)
        }
        fn running_app_names(&self) -> Vec<String> {
            self.running_apps.clone()
        }
        fn running_process_paths(&self) -> Vec<PathBuf> {
            Vec::new()
        }
        fn list_installed_apps(&self) -> Vec<InstalledApp> {
            Vec::new()
        }
        fn scan_residue(&self, _opts: &ResidueScanOptions) -> Vec<ScanItem> {
            self.residue_items.clone()
        }
        fn scan_system_deep_items(&self) -> Vec<ScanItem> {
            self.deep_items.clone()
        }
        fn run_system_action(&self, _action: SystemActionKind) -> Result<SystemActionResult, String> {
            Err("unsupported in mock".to_string())
        }
        fn backup_and_remove_item(
            &self,
            item: &ScanItem,
            journal: &mut UndoJournal,
        ) -> Result<u64, String> {
            self.move_to_trash(Path::new(&item.path))?;
            journal
                .record_entry(UndoEntry {
                    kind: "recycled".to_string(),
                    original_path: item.path.clone(),
                    backup_file: None,
                    timestamp_utc: utc_now_iso8601(),
                    bytes: item.bytes,
                    undoable: true,
                    ..UndoEntry::default()
                })
                .map_err(|e| e.to_string())?;
            Ok(item.bytes)
        }
        fn restore_undo_entry(&self, entry: &UndoEntry, _session_dir: &Path) -> Result<(), String> {
            self.restore_from_trash(Path::new(&entry.original_path))
        }
    }

    fn test_config(root: &Path, target_os: TargetOs) -> EngineConfig {
        EngineConfig {
            data_dir: root.join("data"),
            rules_dir: None,
            app_self_dir: None,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            target_os,
        }
    }

    #[test]
    fn embedded_rules_load_for_windows_and_macos() {
        let win_cfg = test_config(&make_temp_dir("emb_win"), TargetOs::Windows);
        let (win_rs, src) = load_active_rule_set(&win_cfg).unwrap();
        assert_eq!(src, "embedded");
        assert!(win_rs.rules.len() >= 20);

        let mac_cfg = test_config(&make_temp_dir("emb_mac"), TargetOs::Macos);
        let (mac_rs, _) = load_active_rule_set(&mac_cfg).unwrap();
        assert!(mac_rs.rules.len() >= 15);
    }

    #[test]
    fn parse_target_user_args_extracts_sid_and_profile() {
        let args = [
            "clearspace.exe",
            "--target-sid",
            "S-1-5-21-1234",
            "--target-profile",
            r"C:\Users\alice",
        ];
        let (sid, profile) = parse_target_user_args(args);
        assert_eq!(sid.as_deref(), Some("S-1-5-21-1234"));
        assert_eq!(profile, Some(PathBuf::from(r"C:\Users\alice")));
    }

    #[test]
    fn smart_scan_classifies_four_tiers_and_emits_progress() {
        let root = make_temp_dir("smart_scan");
        let mut adapter = MockPlatformAdapter::new(&root);
        #[cfg(target_os = "windows")]
        let (safe_cache_dir, expected_marker) = (
            PathBuf::from(adapter.token_ctx.local.as_ref().unwrap()).join("D3DSCache"),
            "D3DSCache",
        );
        #[cfg(not(target_os = "windows"))]
        let (safe_cache_dir, expected_marker) = (
            PathBuf::from(adapter.token_ctx.lib_caches.as_ref().unwrap()).join("Homebrew"),
            "Homebrew",
        );
        fs::create_dir_all(&safe_cache_dir).unwrap();
        fs::write(safe_cache_dir.join("cache.bin"), vec![1u8; 4096]).unwrap();

        let tiny_residue = root.join("OldTinyApp");
        fs::create_dir_all(&tiny_residue).unwrap();
        fs::write(tiny_residue.join("a.tmp"), vec![0u8; 100]).unwrap();

        adapter.deep_items.push(ScanItem {
            id: "rb_1".to_string(),
            app: "Recycle Bin".to_string(),
            category: "Deep".to_string(),
            group_key: "recycle-bin".to_string(),
            desc: "Empty Recycle Bin".to_string(),
            bytes: 5 * 1024 * 1024,
            evidence_kind: EvidenceKind::DeepAction,
            action: CleanAction::RecycleBin,
            engine: ScanEngine::Junk,
            ..ScanItem::default()
        });
        adapter.residue_items.push(ScanItem {
            id: "res_tiny".to_string(),
            app: "TinyApp".to_string(),
            category: "Folder".to_string(),
            desc: "Tiny leftover".to_string(),
            path: tiny_residue.to_string_lossy().to_string(),
            bytes: 100,
            evidence_kind: EvidenceKind::NameOnly,
            action: CleanAction::Folder,
            engine: ScanEngine::Residue,
            ..ScanItem::default()
        });

        let events: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let resp = run_smart_scan(
            &adapter,
            &test_config(&root, active_target_os()),
            &ScanSmartRequest::default(),
            &|e| events.lock().unwrap().push(e.phase),
        )
        .unwrap();

        assert!(resp
            .plan
            .auto_safe
            .iter()
            .any(|i| i.path.contains(expected_marker)));
        assert_eq!(resp.plan.prompt_cards.len(), 1);
        assert_eq!(resp.plan.prompt_cards[0].kind, "recycle_bin");
        assert_eq!(resp.hidden_noise_items.len(), 1);
        assert_eq!(resp.hidden_noise_items[0].id, "res_tiny");
        let phases = events.into_inner().unwrap();
        assert!(phases.contains(&"rules".to_string()));
        assert!(phases.contains(&"done".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dry_run_and_execute_have_exact_byte_parity_and_record_undo() {
        let root = make_temp_dir("parity");
        let adapter = MockPlatformAdapter::new(&root);
        let cfg = test_config(&root, TargetOs::Windows);

        let cache_dir = root.join("cache_safe");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("a.bin"), vec![7u8; 2048]).unwrap();
        fs::write(cache_dir.join("b.bin"), vec![8u8; 1024]).unwrap();

        let residue_dir = root.join("residue_app");
        fs::create_dir_all(&residue_dir).unwrap();
        fs::write(residue_dir.join("old.dat"), vec![9u8; 512]).unwrap();

        let items = vec![
            ScanItem {
                id: "c1".to_string(),
                app: "App".to_string(),
                desc: "Cache".to_string(),
                path: cache_dir.to_string_lossy().to_string(),
                bytes: 3072,
                files: 2,
                action: CleanAction::Clear,
                engine: ScanEngine::Junk,
                ..ScanItem::default()
            },
            ScanItem {
                id: "r1".to_string(),
                app: "OldApp".to_string(),
                desc: "Residue".to_string(),
                path: residue_dir.to_string_lossy().to_string(),
                bytes: 512,
                files: 1,
                action: CleanAction::Folder,
                engine: ScanEngine::Residue,
                ..ScanItem::default()
            },
        ];

        let dry = run_execute_plan(
            &adapter,
            &cfg,
            &ExecutePlanRequest {
                items: items.clone(),
                dry_run: true,
            },
            &|_| {},
        )
        .unwrap();
        assert!(dry.dry_run);
        assert!(dry.session_id.is_none());
        assert_eq!(dry.total_freed_bytes, 3584);
        assert!(cache_dir.join("a.bin").exists());
        assert!(residue_dir.exists());

        let exec = run_execute_plan(
            &adapter,
            &cfg,
            &ExecutePlanRequest {
                items,
                dry_run: false,
            },
            &|_| {},
        )
        .unwrap();
        assert!(!exec.dry_run);
        assert_eq!(exec.total_freed_bytes, dry.total_freed_bytes);
        assert_eq!(exec.undoable_count, 1);
        assert!(!cache_dir.join("a.bin").exists());
        assert!(!residue_dir.exists());
        let sid = exec.session_id.expect("session id created");

        let sessions = list_undo_sessions(&cfg).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, sid);

        let report = restore_undo_session(&adapter, &cfg, &sid).unwrap();
        assert_eq!(report.restored, 1);
        assert_eq!(report.manual_items.len(), 1);
        assert_eq!(adapter.restored_paths.lock().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn steam_running_skips_incomplete_downloads() {
        let root = make_temp_dir("steam_lock");
        let mut adapter = MockPlatformAdapter::new(&root);
        adapter.running_apps.push("steam".to_string());
        let cfg = test_config(&root, TargetOs::Windows);
        let item = ScanItem {
            id: "s1".to_string(),
            app: "Steam".to_string(),
            group_key: "win_steam_dl".to_string(),
            desc: "Incomplete downloads".to_string(),
            path: root.join("steam_dl").to_string_lossy().to_string(),
            bytes: 1024,
            action: CleanAction::Clear,
            engine: ScanEngine::Junk,
            ..ScanItem::default()
        };
        let report = run_execute_plan(
            &adapter,
            &cfg,
            &ExecutePlanRequest {
                items: vec![item],
                dry_run: false,
            },
            &|_| {},
        )
        .unwrap();
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.results[0].status, "skipped_locked");
        assert!(report.locked_apps.contains(&"Steam".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignore_residue_folder_saves_fingerprint_not_never_group() {
        let root = make_temp_dir("ignore_fp");
        let cfg = test_config(&root, TargetOs::Windows);
        let item = ScanItem {
            id: "rf1".to_string(),
            app: "GhostApp".to_string(),
            group_key: "ghost".to_string(),
            path: root.join("GhostApp").to_string_lossy().to_string(),
            bytes: 50_000_000,
            last_write_ticks: 123456,
            action: CleanAction::Folder,
            engine: ScanEngine::Residue,
            ..ScanItem::default()
        };
        let ok = ignore_scan_item(&cfg, &IgnoreItemRequest { item: item.clone(), mode: None }).unwrap();
        assert!(ok);
        let p = get_policy(&cfg);
        assert!(!p.never_clean_groups.contains("ghost"));
        assert!(p.is_folder_fingerprint_unchanged(&item));

        let mut changed = item.clone();
        changed.bytes += 1;
        assert!(!p.is_folder_fingerprint_unchanged(&changed));

        let key = p.ignored_folders.keys().next().cloned().unwrap();
        let after = mutate_policy(
            &cfg,
            &PolicyMutationRequest {
                action: "remove_ignored_folder".to_string(),
                key: None,
                path: Some(key),
            },
        )
        .unwrap();
        assert!(after.ignored_folders.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_session_rejects_path_traversal() {
        let root = make_temp_dir("undo_trav");
        let adapter = MockPlatformAdapter::new(&root);
        let cfg = test_config(&root, TargetOs::Windows);
        assert!(restore_undo_session(&adapter, &cfg, "../evil").is_err());
        assert!(restore_undo_session(&adapter, &cfg, "a/b").is_err());
        assert!(restore_undo_session(&adapter, &cfg, "").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_reveal_target_rejects_registry_and_resolves_parent() {
        assert!(validate_reveal_target(r"HKEY_LOCAL_MACHINE\SOFTWARE\Foo").is_err());
        assert!(validate_reveal_target("").is_err());
        let root = make_temp_dir("reveal");
        let missing = root.join("deleted_child").join("file.tmp");
        let resolved = validate_reveal_target(&missing.to_string_lossy()).unwrap();
        assert_eq!(resolved, root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn policy_reset_clears_all_entries() {
        let root = make_temp_dir("policy_reset");
        let cfg = test_config(&root, TargetOs::Windows);
        mutate_policy(
            &cfg,
            &PolicyMutationRequest {
                action: "add_always_group".to_string(),
                key: Some("dev_cargo".to_string()),
                path: None,
            },
        )
        .unwrap();
        let p1 = get_policy(&cfg);
        assert!(p1.always_clean_groups.contains("dev_cargo"));
        let p2 = mutate_policy(
            &cfg,
            &PolicyMutationRequest {
                action: "reset_all".to_string(),
                key: None,
                path: None,
            },
        )
        .unwrap();
        assert!(p2.always_clean_groups.is_empty());
        assert!(p2.never_clean_groups.is_empty());
        assert!(p2.ignored_folders.is_empty());
        assert!(p2.ignore_paths.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore]
    #[cfg(target_os = "windows")]
    fn real_machine_m4_qa_and_benchmark() {
        use cleaner_platform::NativeAdapter;

        let adapter = NativeAdapter::new();
        let perms = adapter.permission_status();
        println!("=== A. PERMISSION & UAC PARAM REDIRECTION ===");
        println!(
            "os={} elevated={} user={:?} sid={:?} profile={:?}",
            perms.os, perms.is_elevated, perms.current_user, perms.current_sid, perms.target_profile
        );

        let (arg_sid, arg_prof) = parse_target_user_args([
            "clearspace.exe",
            "--target-sid",
            "S-1-5-21-999999999-1001",
            "--target-profile",
            r"C:\Users\qa_standard_user",
        ]);
        let redirected = NativeAdapter::with_target_user(arg_sid.clone(), arg_prof.clone());
        let redir_ctx = redirected.build_token_context(None);
        assert_eq!(redir_ctx.profile.as_deref(), Some(r"C:\Users\qa_standard_user"));
        assert_eq!(
            redir_ctx.local.as_deref(),
            Some(r"C:\Users\qa_standard_user\AppData\Local")
        );
        assert_eq!(
            redir_ctx.roaming.as_deref(),
            Some(r"C:\Users\qa_standard_user\AppData\Roaming")
        );
        assert_eq!(
            redir_ctx.temp.as_deref(),
            Some(r"C:\Users\qa_standard_user\AppData\Local\Temp")
        );
        assert_eq!(redir_ctx.home.as_deref(), Some(r"C:\Users\qa_standard_user"));
        println!("PASS: --target-sid & --target-profile redirect all user tokens cleanly");

        let qa_root = make_temp_dir("m4_qa");
        let cfg = EngineConfig {
            data_dir: qa_root.join("data"),
            rules_dir: None,
            app_self_dir: None,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            target_os: TargetOs::Windows,
        };

        println!("=== B. REAL-MACHINE SCAN BENCHMARKS ===");
        for (label, req) in [
            (
                "Quick Smart Scan (cold)",
                ScanSmartRequest {
                    include_deep: true,
                    include_residue: false,
                    residue_deep: false,
                },
            ),
            (
                "Quick Smart Scan (warm)",
                ScanSmartRequest {
                    include_deep: true,
                    include_residue: false,
                    residue_deep: false,
                },
            ),
            (
                "Full Smart Scan (+residue)",
                ScanSmartRequest {
                    include_deep: true,
                    include_residue: true,
                    residue_deep: false,
                },
            ),
        ] {
            let t0 = Instant::now();
            let resp = run_smart_scan(&adapter, &cfg, &req, &|_| {}).unwrap();
            let elapsed = t0.elapsed().as_millis();
            println!(
                "{}: {} ms (engine {} ms) | targets={} | auto_safe={} ({:.1} MB) | cards={} | admin_locked={} | noise={} | residue_items={}",
                label,
                elapsed,
                resp.duration_ms,
                resp.scanned_targets,
                resp.plan.auto_safe.len(),
                resp.plan.auto_safe_bytes as f64 / (1024.0 * 1024.0),
                resp.plan.prompt_cards.len(),
                resp.plan.admin_locked.len(),
                resp.hidden_noise_items.len(),
                resp.residue_items.len()
            );
            for card in &resp.plan.prompt_cards {
                println!(
                    "  card [{}] {} | {:.1} MB | undoable={} | warn={}",
                    card.kind,
                    card.title,
                    card.bytes as f64 / (1024.0 * 1024.0),
                    card.undoable,
                    card.warning.is_some()
                );
            }
            if label.contains("Quick Smart Scan (warm)") {
                assert!(
                    resp.duration_ms < 1500,
                    "Quick Smart Scan warm exceeded 1500 ms target: {} ms",
                    resp.duration_ms
                );
            }
        }

        // Per-target breakdown for diagnosing any slow rule directories
        let (rs, _) = load_active_rule_set(&cfg).unwrap();
        let ctx = adapter.build_token_context(None);
        let targets = expand_rule_targets(&rs.rules, &ctx, TargetOs::Windows);
        let mut timings: Vec<(u128, u64, u64, String)> = Vec::new();
        for t in &targets {
            let t0 = Instant::now();
            let opts = TreeOpOptions {
                cutoff: if t.old_days > 0 {
                    SystemTime::now().checked_sub(Duration::from_secs(t.old_days as u64 * 86_400))
                } else {
                    None
                },
                filter: t.filter.clone(),
                top_only: t.top_only,
                delete: false,
                keep_root: true,
                remove_dirs: false,
            };
            let tr = tree_operation(&t.path, &opts, Some(&ctx));
            let ms = t0.elapsed().as_millis();
            if ms >= 10 || tr.bytes >= 10 * 1024 * 1024 {
                timings.push((ms, tr.files, tr.bytes, t.path.to_string_lossy().to_string()));
            }
        }
        timings.sort_by(|a, b| b.0.cmp(&a.0));
        println!("=== TOP SLOW / LARGE RULE TARGETS (single-thread) ===");
        for (ms, files, bytes, path) in timings.iter().take(12) {
            println!(
                "  {:5} ms | {:7} files | {:8.1} MB | {}",
                ms,
                files,
                *bytes as f64 / (1024.0 * 1024.0),
                path
            );
        }

        println!("=== C. SANDBOX DRY-RUN PARITY, JUNCTION SAFETY & REAL RECYCLE BIN UNDO ===");
        let sandbox = qa_root.join("sandbox");
        let cache_dir = sandbox.join("cache_dir");
        let canary_dir = sandbox.join("external_canary");
        let residue_dir = sandbox.join("orphan_residue_app");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&canary_dir).unwrap();
        fs::create_dir_all(&residue_dir).unwrap();

        fs::write(cache_dir.join("a.tmp"), vec![1u8; 4096]).unwrap();
        fs::write(cache_dir.join("b.tmp"), vec![2u8; 2048]).unwrap();
        let canary_file = canary_dir.join("precious.docx");
        fs::write(&canary_file, b"DO_NOT_DELETE_CANARY").unwrap();
        let junction_path = cache_dir.join("linked_canary");
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.to_string_lossy(),
                &canary_dir.to_string_lossy(),
            ])
            .output()
            .expect("create NTFS junction");
        assert!(mk.status.success(), "mklink /J failed");

        let residue_payload = b"CLEARSPACE_QA_RESIDUE_RESTORE_PAYLOAD_2026";
        let residue_file = residue_dir.join("settings.dat");
        fs::write(&residue_file, residue_payload).unwrap();

        let items = vec![
            ScanItem {
                id: "qa_cache".to_string(),
                app: "QACache".to_string(),
                desc: "Sandbox cache".to_string(),
                path: cache_dir.to_string_lossy().to_string(),
                bytes: 6144,
                files: 2,
                action: CleanAction::Clear,
                engine: ScanEngine::Junk,
                ..ScanItem::default()
            },
            ScanItem {
                id: "qa_residue".to_string(),
                app: "QAResidue".to_string(),
                desc: "Sandbox residue folder".to_string(),
                path: residue_dir.to_string_lossy().to_string(),
                bytes: residue_payload.len() as u64,
                files: 1,
                action: CleanAction::Folder,
                engine: ScanEngine::Residue,
                ..ScanItem::default()
            },
        ];

        let dry = run_execute_plan(
            &adapter,
            &cfg,
            &ExecutePlanRequest {
                items: items.clone(),
                dry_run: true,
            },
            &|_| {},
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.total_freed_bytes, 6144 + residue_payload.len() as u64);
        assert!(cache_dir.join("a.tmp").exists());
        assert!(residue_file.exists());
        assert!(canary_file.exists());

        let exec = run_execute_plan(
            &adapter,
            &cfg,
            &ExecutePlanRequest {
                items,
                dry_run: false,
            },
            &|_| {},
        )
        .unwrap();
        assert!(!exec.dry_run);
        assert_eq!(
            exec.total_freed_bytes, dry.total_freed_bytes,
            "Dry-Run and Execute freed bytes MUST match exactly"
        );
        assert_eq!(exec.undoable_count, 1);
        assert!(!cache_dir.join("a.tmp").exists());
        assert!(junction_path.symlink_metadata().is_err(), "junction entry must be removed");
        assert!(canary_file.exists(), "external canary MUST survive");
        assert_eq!(fs::read(&canary_file).unwrap(), b"DO_NOT_DELETE_CANARY");
        assert!(!residue_dir.exists(), "residue folder must be moved to Recycle Bin");

        let sid = exec.session_id.expect("undo session id must be created");
        let undo_report = restore_undo_session(&adapter, &cfg, &sid).unwrap();
        assert_eq!(undo_report.restored, 1, "expected 1 restored item: {:?}", undo_report);
        assert_eq!(undo_report.failed, 0, "expected 0 undo failures: {:?}", undo_report);
        assert!(residue_file.exists(), "restored residue file must exist");
        assert_eq!(fs::read(&residue_file).unwrap(), residue_payload);
        println!(
            "PASS: Sandbox dry_bytes={} exec_bytes={} restored={} failed={} canary_intact=true",
            dry.total_freed_bytes, exec.total_freed_bytes, undo_report.restored, undo_report.failed
        );

        let _ = tree_operation(
            &qa_root,
            &TreeOpOptions {
                delete: true,
                keep_root: false,
                remove_dirs: true,
                ..TreeOpOptions::default()
            },
            None,
        );
    }

    #[test]
    fn app_uninstaller_ipc_wrappers_return_apps_and_artifacts() {
        let adapter = MockPlatformAdapter::new(&make_temp_dir("app_uninstall_ipc"));
        let listed = run_list_installed_apps(&adapter);
        assert!(listed.apps.is_empty());

        let req = ScanAppArtifactsRequest {
            app: InstalledApp {
                id: "demo".to_string(),
                name: "DemoApp".to_string(),
                ..InstalledApp::default()
            },
            include_bundled: true,
            selected_bundled_ids: Vec::new(),
        };
        let scan = run_scan_app_artifacts(&adapter, &req);
        assert_eq!(scan.app.name, "DemoApp");
        assert!(scan.items.is_empty());
    }
}

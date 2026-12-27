//! macOS platform adapter for ClearSpace (M2).
//!
//! Responsibilities:
//! - Root privilege (`geteuid() == 0`) & Full Disk Access (FDA) read-only probe
//! - System Settings Privacy & Security -> Full Disk Access deep-link helper
//! - Native Trash deletion via `NSFileManager` (`trash::macos::DeleteMethod::NsFileManager`)
//!   (never falls back to permanent deletion on failure)
//! - Non-reparse `~/.Trash` sizing and emptying
//! - `statvfs` volume space reporting (deduplicated by `f_fsid`)
//! - `.app` / `Info.plist` Bundle ID discovery & `~/Library` residue matching
//! - `tmutil` local snapshots, `xcrun simctl delete unavailable`, and Homebrew cleanup helpers

use crate::common::{
    clear_dir_contents_non_reparse, measure_dir_bytes_readonly, utc_now_iso8601,
};
use crate::mac_logic::{
    discover_installed_apps_in_dirs, filter_macos_target_pids, find_bundled_macos_apps,
    parse_brew_cleanup_dry_run, parse_simctl_unavailable_count, parse_tmutil_local_snapshots,
    scan_macos_app_artifacts, scan_macos_library_residue,
};
use cleaner_core::{
    is_abs_posix_path, is_kernel_protected, is_metadata_reparse, is_path_guard_safe,
    AppArtifactScanResult, CleanAction, CleanTier, DriveInfo, EvidenceKind, InstalledApp,
    PermissionStatus, PlatformAdapter, ResidueScanOptions, ScanEngine, ScanItem,
    StopAppProcessesReport, SystemActionKind, SystemActionResult, TokenContext, UndoEntry,
    UndoJournal,
};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::process::Command;
use trash::macos::{DeleteMethod, TrashContextExtMacos};
use trash::TrashContext;

const FDA_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

/// Native macOS implementation of `PlatformAdapter`.
#[derive(Debug, Clone)]
pub struct MacosAdapter {
    pub home_override: Option<PathBuf>,
    pub app_self_dir: Option<PathBuf>,
}

impl Default for MacosAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl MacosAdapter {
    pub fn new() -> Self {
        Self {
            home_override: None,
            app_self_dir: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf)),
        }
    }

    pub fn with_home(home: PathBuf) -> Self {
        Self {
            home_override: Some(home),
            app_self_dir: None,
        }
    }

    fn effective_home(&self) -> Option<PathBuf> {
        if let Some(ref h) = self.home_override {
            if !h.as_os_str().is_empty() {
                return Some(h.clone());
            }
        }
        std::env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }

    fn trash_dir(&self) -> Option<PathBuf> {
        self.effective_home().map(|h| h.join(".Trash"))
    }
}

fn statvfs_space(path: &Path) -> Option<(u64, u64, u64)> {
    let c_path = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let st = unsafe { stat.assume_init() };
    let block_size = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(block_size);
    let avail = (st.f_bavail as u64).saturating_mul(block_size);
    Some((total, avail, st.f_fsid as u64))
}

fn locate_brew_binary() -> Option<PathBuf> {
    for candidate in ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let p = Path::new(dir).join("brew");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn probe_path_readable(path: &Path) -> Option<bool> {
    if !path.exists() {
        return None;
    }
    if path.is_dir() {
        match fs::read_dir(path) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(false),
            Err(_) => None,
        }
    } else {
        match fs::File::open(path) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(false),
            Err(_) => None,
        }
    }
}

fn enumerate_process_comm_paths() -> Vec<PathBuf> {
    let Ok(output) = Command::new("/bin/ps").args(["-axo", "comm="]).output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(PathBuf::from(trimmed));
        }
    }
    out
}

fn enumerate_process_pid_and_paths() -> Vec<(u32, PathBuf)> {
    let Ok(output) = Command::new("/bin/ps")
        .args(["-axo", "pid=,comm="])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let trimmed = line.trim();
        let Some((pid_str, comm)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        let path_str = comm.trim();
        if !path_str.is_empty() {
            out.push((pid, PathBuf::from(path_str)));
        }
    }
    out
}

impl PlatformAdapter for MacosAdapter {
    fn is_elevated(&self) -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn has_full_disk_access(&self) -> bool {
        let mut probes: Vec<PathBuf> = Vec::new();
        if let Some(home) = self.effective_home() {
            probes.push(home.join("Library/Application Support/com.apple.TCC/TCC.db"));
            probes.push(home.join("Library/Safari/Bookmarks.plist"));
            probes.push(home.join("Library/Safari"));
        }
        probes.push(PathBuf::from(
            "/Library/Application Support/com.apple.TCC/TCC.db",
        ));

        let mut saw_denied = false;
        for probe in &probes {
            match probe_path_readable(probe) {
                Some(true) => return true,
                Some(false) => saw_denied = true,
                None => {}
            }
        }

        // If no protected probe existed or all returned PermissionDenied, report false.
        let _ = saw_denied;
        false
    }

    fn permission_status(&self) -> PermissionStatus {
        let current_user = std::env::var("USER")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let uid = unsafe { libc::geteuid().to_string() };
        PermissionStatus {
            os: "macos".to_string(),
            is_elevated: self.is_elevated(),
            has_full_disk_access: self.has_full_disk_access(),
            current_user,
            current_sid: Some(uid),
            target_user_sid: None,
            target_profile: self.effective_home(),
        }
    }

    fn open_permission_settings(&self) -> Result<(), String> {
        let status = Command::new("/usr/bin/open")
            .arg(FDA_SETTINGS_URL)
            .status()
            .map_err(|e| format!("failed to open System Settings: {}", e))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("open command exited with {}", status))
        }
    }

    fn build_token_context(&self, app_self_dir: Option<&Path>) -> TokenContext {
        let home_str = self
            .effective_home()
            .map(|p| p.to_string_lossy().trim_end_matches('/').to_string());
        let join_home = |sub: &str| home_str.as_ref().map(|h| format!("{}/{}", h, sub));
        let temp = std::env::var("TMPDIR").ok().filter(|s| !s.trim().is_empty());
        let self_dir = app_self_dir
            .map(|p| p.to_string_lossy().to_string())
            .or_else(|| {
                self.app_self_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
            });

        TokenContext {
            local: None,
            roaming: None,
            profile: None,
            win: None,
            program_data: None,
            pf: None,
            pf86: None,
            docs: join_home("Documents"),
            temp,
            lib_caches: join_home("Library/Caches"),
            lib_logs: join_home("Library/Logs"),
            lib_app_support: join_home("Library/Application Support"),
            lib_prefs: join_home("Library/Preferences"),
            home: home_str,
            app_self_dir: self_dir,
        }
    }

    fn list_drives(&self) -> Vec<DriveInfo> {
        let mut drives = Vec::new();
        let mut seen_fsids = HashSet::new();

        let root = Path::new("/");
        if let Some((total, avail, fsid)) = statvfs_space(root) {
            seen_fsids.insert(fsid);
            drives.push(DriveInfo {
                mount_point: "/".to_string(),
                label: "Macintosh HD".to_string(),
                file_system: "APFS".to_string(),
                total_bytes: total,
                available_bytes: avail,
                is_fixed: true,
                is_system: true,
            });
        }

        let volumes_dir = Path::new("/Volumes");
        if let Ok(rd) = fs::read_dir(volumes_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if is_metadata_reparse(&meta) || !meta.is_dir() {
                    continue;
                }
                if let Some((total, avail, fsid)) = statvfs_space(&p) {
                    if total == 0 || !seen_fsids.insert(fsid) {
                        continue;
                    }
                    let label = entry.file_name().to_string_lossy().to_string();
                    drives.push(DriveInfo {
                        mount_point: p.to_string_lossy().to_string(),
                        label,
                        file_system: "APFS".to_string(),
                        total_bytes: total,
                        available_bytes: avail,
                        is_fixed: true,
                        is_system: false,
                    });
                }
            }
        }

        drives
    }

    fn drive_free_bytes(&self, path: &Path) -> u64 {
        let probe = if path.exists() { path } else { Path::new("/") };
        statvfs_space(probe).map(|(_, avail, _)| avail).unwrap_or(0)
    }

    fn move_to_trash(&self, path: &Path) -> Result<(), String> {
        let raw = path.to_string_lossy().to_string();
        let trimmed = raw.trim();
        if trimmed.is_empty() || !is_abs_posix_path(trimmed) {
            return Err(format!("invalid or relative path refused: {}", trimmed));
        }

        let ctx = self.build_token_context(None);
        if is_kernel_protected(path) || !is_path_guard_safe(path, Some(&ctx)) {
            return Err(format!("path blocked by safety guard: {}", trimmed));
        }

        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("target path inaccessible: {}", e))?;
        if is_metadata_reparse(&meta) {
            return Err(format!("symlink refused for Trash: {}", trimmed));
        }

        let mut trash_ctx = TrashContext::default();
        trash_ctx.set_delete_method(DeleteMethod::NsFileManager);
        trash_ctx
            .delete(path)
            .map_err(|e| format!("NSFileManager trash failed (skipped without permanent delete): {}", e))?;

        if fs::symlink_metadata(path).is_ok() {
            return Err(format!(
                "target still present after Trash move; skipped without permanent delete: {}",
                trimmed
            ));
        }
        Ok(())
    }

    fn restore_from_trash(&self, original_path: &Path) -> Result<(), String> {
        if fs::symlink_metadata(original_path).is_ok() {
            return Ok(());
        }
        let Some(trash_dir) = self.trash_dir() else {
            return Err("unable to resolve ~/.Trash directory".to_string());
        };
        let Some(file_name) = original_path.file_name() else {
            return Err("invalid original path for Trash restore".to_string());
        };
        let candidate = trash_dir.join(file_name);
        let meta = fs::symlink_metadata(&candidate)
            .map_err(|_| format!("item not found in ~/.Trash: {}", file_name.to_string_lossy()))?;
        if is_metadata_reparse(&meta) {
            return Err("refusing to restore symlink from ~/.Trash".to_string());
        }
        if let Some(parent) = original_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to recreate parent directory: {}", e))?;
        }
        fs::rename(&candidate, original_path)
            .map_err(|e| format!("failed to restore item from ~/.Trash: {}", e))?;
        Ok(())
    }

    fn recycle_bin_size(&self) -> u64 {
        let Some(trash_dir) = self.trash_dir() else {
            return 0;
        };
        measure_dir_bytes_readonly(&trash_dir)
    }

    fn clear_recycle_bin(&self) -> Result<u64, String> {
        let Some(trash_dir) = self.trash_dir() else {
            return Err("unable to resolve ~/.Trash directory".to_string());
        };
        if !trash_dir.exists() {
            return Ok(0);
        }
        let (deleted, freed, failed) = clear_dir_contents_non_reparse(&trash_dir);
        if failed > 0 && deleted == 0 {
            return Err(format!(
                "failed to empty ~/.Trash ({} errors; grant Full Disk Access if blocked)",
                failed
            ));
        }
        Ok(freed)
    }

    fn running_app_names(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        for path in enumerate_process_comm_paths() {
            if let Some(file_name) = path.file_name() {
                let s = file_name.to_string_lossy().to_string();
                let lower = s.to_ascii_lowercase();
                if !s.is_empty() && seen.insert(lower) {
                    names.push(s);
                }
            }
        }
        names.sort_by_key(|a| a.to_ascii_lowercase());
        names
    }

    fn running_process_paths(&self) -> Vec<PathBuf> {
        enumerate_process_comm_paths()
    }

    fn list_installed_apps(&self) -> Vec<InstalledApp> {
        let mut dirs = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
            PathBuf::from("/System/Applications/Utilities"),
        ];
        if let Some(home) = self.effective_home() {
            dirs.push(home.join("Applications"));
        }
        let mut apps = discover_installed_apps_in_dirs(&dirs);
        let running_paths: Vec<String> = self
            .running_process_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().to_lowercase())
            .collect();
        let self_dir_lower = self
            .app_self_dir
            .as_ref()
            .map(|p| p.to_string_lossy().to_lowercase());

        for app in &mut apps {
            if let Some(ref loc) = app.install_location {
                let loc_l = loc.to_lowercase();
                app.is_running = running_paths.iter().any(|rp| rp.starts_with(&loc_l));
                if let Some(ref sd) = self_dir_lower {
                    if sd.starts_with(&loc_l) {
                        app.is_protected = true;
                    }
                }
            }
        }
        apps
    }

    fn scan_app_artifacts(
        &self,
        app: &InstalledApp,
        include_bundled: bool,
        selected_bundled_ids: &[String],
    ) -> AppArtifactScanResult {
        let Some(home) = self.effective_home() else {
            return AppArtifactScanResult {
                app: app.clone(),
                ..AppArtifactScanResult::default()
            };
        };
        let all_apps = self.list_installed_apps();
        let bundled = find_bundled_macos_apps(app, &all_apps);
        let mut active_targets: Vec<&InstalledApp> = vec![app];
        if include_bundled {
            let selected_set: HashSet<String> = selected_bundled_ids
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            for b in &bundled {
                let bid = b.app.id.to_ascii_lowercase();
                let include = if selected_set.is_empty() {
                    b.high_confidence
                } else {
                    selected_set.contains(&bid)
                };
                if include {
                    if let Some(found) = all_apps.iter().find(|a| a.id.eq_ignore_ascii_case(&b.app.id))
                    {
                        active_targets.push(found);
                    }
                }
            }
        }
        let running_paths = self.running_process_paths();
        let ctx = self.build_token_context(None);
        scan_macos_app_artifacts(&home, app, &active_targets, &all_apps, &running_paths, &ctx)
    }

    fn launch_official_uninstaller(&self, app: &InstalledApp) -> Result<String, String> {
        Ok(format!(
            "macOS apps do not use a separate uninstaller wizard. Select the bundle for '{}' and click Clean to move it and its associated files safely to Trash.",
            app.name
        ))
    }

    fn stop_app_processes(
        &self,
        app: &InstalledApp,
        bundled_apps: &[InstalledApp],
    ) -> Result<StopAppProcessesReport, String> {
        if app.is_protected || app.is_system_component {
            return Err(format!(
                "Refusing to stop processes for protected/system app '{}'.",
                app.name
            ));
        }

        let mut target_app_paths: Vec<String> = Vec::new();
        for candidate in std::iter::once(app).chain(bundled_apps.iter()) {
            if candidate.is_protected || candidate.is_system_component {
                continue;
            }
            if let Some(ref loc) = candidate.install_location {
                if loc.ends_with(".app") {
                    target_app_paths.push(loc.clone());
                }
            }
        }
        if target_app_paths.is_empty() {
            return Ok(StopAppProcessesReport::default());
        }

        let mut report = StopAppProcessesReport::default();
        let self_pid = std::process::id();
        let targets = filter_macos_target_pids(
            &enumerate_process_pid_and_paths(),
            &target_app_paths,
            self_pid,
        );

        for (pid, name) in &targets {
            let rc = unsafe { libc::kill(*pid as libc::pid_t, libc::SIGTERM) };
            if rc == 0 {
                report.stopped_pids.push(*pid);
                if !report.stopped_names.contains(name) {
                    report.stopped_names.push(name.clone());
                }
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    report
                        .failed
                        .push(format!("{} (PID {}): {}", name, pid, err));
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(450));
        let survivors = filter_macos_target_pids(
            &enumerate_process_pid_and_paths(),
            &target_app_paths,
            self_pid,
        );
        for (pid, name) in &survivors {
            let rc = unsafe { libc::kill(*pid as libc::pid_t, libc::SIGKILL) };
            if rc == 0 && !report.stopped_pids.contains(pid) {
                report.stopped_pids.push(*pid);
                if !report.stopped_names.contains(name) {
                    report.stopped_names.push(name.clone());
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(200));
        let remaining = filter_macos_target_pids(
            &enumerate_process_pid_and_paths(),
            &target_app_paths,
            self_pid,
        );
        for (_, name) in remaining {
            if !report.still_running.contains(&name) {
                report.still_running.push(name);
            }
        }

        Ok(report)
    }

    fn scan_residue(&self, opts: &ResidueScanOptions) -> Vec<ScanItem> {
        if !opts.include_files {
            return Vec::new();
        }
        let Some(home) = self.effective_home() else {
            return Vec::new();
        };
        let mut apps = self.list_installed_apps();
        for extra in &opts.extra_installed_names {
            apps.push(InstalledApp {
                name: extra.clone(),
                source: "Extra".to_string(),
                ..InstalledApp::default()
            });
        }
        let running = self.running_app_names();
        let ctx = self.build_token_context(None);
        scan_macos_library_residue(&home, &apps, &running, &ctx)
    }

    fn scan_system_deep_items(&self) -> Vec<ScanItem> {
        let mut out = Vec::new();

        let trash_bytes = self.recycle_bin_size();
        if trash_bytes > 0 {
            out.push(ScanItem {
                id: "mac_trash".to_string(),
                app: "Trash".to_string(),
                category: "Deep".to_string(),
                group_key: "recycle-bin".to_string(),
                desc: "Empty Trash (~/.Trash)".to_string(),
                bytes: trash_bytes,
                needs_admin: false,
                evidence_kind: EvidenceKind::DeepAction,
                evidence: "Deleted items remaining in ~/.Trash.".to_string(),
                impact: "Permanently deletes items inside Trash (cannot be undone).".to_string(),
                action: CleanAction::RecycleBin,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Junk,
                ..ScanItem::default()
            });
        }

        if let Ok(output) = Command::new("/usr/bin/tmutil")
            .args(["listlocalsnapshots", "/"])
            .output()
        {
            if output.status.success() {
                let snaps = parse_tmutil_local_snapshots(&String::from_utf8_lossy(&output.stdout));
                if !snaps.is_empty() {
                    out.push(ScanItem {
                        id: "mac_tm_snapshots".to_string(),
                        app: "Time Machine".to_string(),
                        category: "Deep".to_string(),
                        group_key: "tm-snapshots".to_string(),
                        desc: format!("Time Machine local snapshots ({})", snaps.len()),
                        path: "/".to_string(),
                        files: snaps.len() as u64,
                        needs_admin: true,
                        evidence_kind: EvidenceKind::DeepAction,
                        evidence: format!("{} local APFS snapshots found on /.", snaps.len()),
                        impact: "Runs tmutil thinlocalsnapshots to reclaim purgeable space."
                            .to_string(),
                        action: CleanAction::TmSnapshots,
                        tier: CleanTier::PromptCard,
                        engine: ScanEngine::Junk,
                        ..ScanItem::default()
                    });
                }
            }
        }

        if let Ok(output) = Command::new("/usr/bin/xcrun")
            .args(["simctl", "list", "devices", "unavailable", "-j"])
            .output()
        {
            if output.status.success() {
                let count = parse_simctl_unavailable_count(&String::from_utf8_lossy(&output.stdout));
                if count > 0 {
                    out.push(ScanItem {
                        id: "mac_xcode_sim_unavailable".to_string(),
                        app: "Xcode".to_string(),
                        category: "Deep".to_string(),
                        group_key: "xcode-sim".to_string(),
                        desc: format!("Unavailable iOS Simulators ({})", count),
                        files: count as u64,
                        needs_admin: false,
                        evidence_kind: EvidenceKind::Rebuildable,
                        evidence: format!("{} unavailable simulator runtimes detected.", count),
                        impact: "Runs `xcrun simctl delete unavailable`.".to_string(),
                        action: CleanAction::None,
                        tier: CleanTier::PromptCard,
                        engine: ScanEngine::Junk,
                        ..ScanItem::default()
                    });
                }
            }
        }

        if let Some(brew) = locate_brew_binary() {
            if let Ok(output) = Command::new(&brew).args(["cleanup", "--dry-run"]).output() {
                if output.status.success() {
                    let (count, est_bytes) =
                        parse_brew_cleanup_dry_run(&String::from_utf8_lossy(&output.stdout));
                    if count > 0 {
                        out.push(ScanItem {
                            id: "mac_brew_cleanup".to_string(),
                            app: "Homebrew".to_string(),
                            category: "Cache".to_string(),
                            group_key: "homebrew-cleanup".to_string(),
                            desc: format!("Homebrew outdated cache ({} items)", count),
                            bytes: est_bytes,
                            files: count as u64,
                            needs_admin: false,
                            evidence_kind: EvidenceKind::Rebuildable,
                            evidence: format!("{} items reported by `brew cleanup --dry-run`.", count),
                            impact: "Runs `brew cleanup --prune=all`.".to_string(),
                            action: CleanAction::None,
                            tier: CleanTier::PromptCard,
                            engine: ScanEngine::Junk,
                            ..ScanItem::default()
                        });
                    }
                }
            }
        }

        out
    }

    fn run_system_action(&self, action: SystemActionKind) -> Result<SystemActionResult, String> {
        match action {
            SystemActionKind::TimeMachineSnapshots => {
                let before = self.drive_free_bytes(Path::new("/"));
                let output = Command::new("/usr/bin/tmutil")
                    .args(["thinlocalsnapshots", "/", "10000000000", "4"])
                    .output()
                    .map_err(|e| format!("failed to launch tmutil: {}", e))?;
                if !output.status.success() {
                    return Err(format!(
                        "tmutil failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let after = self.drive_free_bytes(Path::new("/"));
                Ok(SystemActionResult {
                    action,
                    success: true,
                    freed_bytes: after.saturating_sub(before),
                    message: "Time Machine local snapshots thinned".to_string(),
                })
            }
            SystemActionKind::XcodeUnavailableSimulators => {
                let before = self.drive_free_bytes(Path::new("/"));
                let output = Command::new("/usr/bin/xcrun")
                    .args(["simctl", "delete", "unavailable"])
                    .output()
                    .map_err(|e| format!("failed to run xcrun simctl: {}", e))?;
                if !output.status.success() {
                    return Err(format!(
                        "xcrun simctl failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let after = self.drive_free_bytes(Path::new("/"));
                Ok(SystemActionResult {
                    action,
                    success: true,
                    freed_bytes: after.saturating_sub(before),
                    message: "Unavailable Xcode simulators deleted".to_string(),
                })
            }
            SystemActionKind::HomebrewCleanup => {
                let brew = locate_brew_binary()
                    .ok_or_else(|| "Homebrew (`brew`) not found on this Mac".to_string())?;
                let before = self.drive_free_bytes(Path::new("/"));
                let output = Command::new(&brew)
                    .args(["cleanup", "--prune=all"])
                    .output()
                    .map_err(|e| format!("failed to run brew cleanup: {}", e))?;
                if !output.status.success() {
                    return Err(format!(
                        "brew cleanup failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let after = self.drive_free_bytes(Path::new("/"));
                Ok(SystemActionResult {
                    action,
                    success: true,
                    freed_bytes: after.saturating_sub(before),
                    message: "Homebrew cleanup completed".to_string(),
                })
            }
            other => Err(format!("system action {:?} is not supported on macOS", other)),
        }
    }

    fn backup_and_remove_item(
        &self,
        item: &ScanItem,
        journal: &mut UndoJournal,
    ) -> Result<u64, String> {
        let now = utc_now_iso8601();
        match item.action {
            CleanAction::Folder | CleanAction::File => {
                self.move_to_trash(Path::new(&item.path))?;
                journal
                    .record_entry(UndoEntry {
                        kind: "recycled".to_string(),
                        original_path: item.path.clone(),
                        backup_file: None,
                        timestamp_utc: now,
                        bytes: item.bytes,
                        undoable: true,
                        ..UndoEntry::default()
                    })
                    .map_err(|e| format!("failed to record undo entry: {}", e))?;
                Ok(item.bytes)
            }
            CleanAction::RecycleBin => self.clear_recycle_bin(),
            CleanAction::TmSnapshots => {
                let res = self.run_system_action(SystemActionKind::TimeMachineSnapshots)?;
                Ok(res.freed_bytes)
            }
            other => Err(format!(
                "action {:?} is not handled by MacosAdapter::backup_and_remove_item",
                other
            )),
        }
    }

    fn restore_undo_entry(&self, entry: &UndoEntry, _session_dir: &Path) -> Result<(), String> {
        match entry.kind.as_str() {
            "recycled" => self.restore_from_trash(Path::new(&entry.original_path)),
            other => Err(format!(
                "undo entry kind '{}' is not supported on macOS",
                other
            )),
        }
    }
}

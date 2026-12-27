//! Windows platform adapter for ClearSpace (M2).
//!
//! Responsibilities:
//! - UAC elevation detection & cross-account TargetUserSid / TargetProfile redirection
//! - Ready fixed-drive discovery (`DRIVE_FIXED` only, never probes network shares)
//! - Silent `SHFileOperationW` Recycle Bin move with strict fixed-drive + non-reparse guards
//!   (never falls back to permanent deletion on failure)
//! - Direct `$Recycle.Bin\<SID>` size measurement, `SHEmptyRecycleBinW`, and `$I*`/`$R*` restore
//! - Toolhelp32 running-process inspection
//! - `DISM /StartComponentCleanup` & Delivery Optimization cleanup
//! - 2-pass installed software & residue discovery (Uninstall / Run / Services / Tasks / Folders)
//! - Safe pre-delete `.reg` / `.xml` / typed single-value backups and one-click restore

use crate::common::{
    dir_age_days_top_level, list_top_non_reparse_dirs, measure_dir_bytes_readonly,
    unique_backup_path, utc_now_iso8601,
};
use crate::win_logic::{
    build_app_match_tokens, classify_uninstall_entry, decode_reg_json_to_bytes,
    encode_reg_bytes_to_json, expand_windows_env_vars, extract_cmd_exe_path,
    extract_windows_drive_root, filter_target_app_pids, find_bundled_windows_apps,
    infer_install_dir, is_name_protected, is_safe_dedicated_install_dir, is_systemish_name,
    join_windows_shell_args, lnk_bytes_reference_any_dir, parent_windows_dir,
    parse_recycle_bin_i_file, parse_scheduled_task_xml, parse_service_image_path,
    parse_uninstall_command, resolve_muicache_path, strip_windows_long_prefix,
    UninstallEntryRecord, UninstallStatus, WindowsResidueMatcher,
};
use cleaner_core::{
    inspect_folder_content, is_abs_windows_path, is_kernel_protected, is_metadata_reparse,
    is_path_guard_safe, is_reg_key_guard_safe, is_reg_value_guard_safe, is_symlink_or_reparse,
    is_unc_path, tree_operation, AppArtifactScanResult, CleanAction, CleanTier, DriveInfo,
    EvidenceKind, InstalledApp, PermissionStatus, PlatformAdapter, ResidueScanOptions, ScanEngine,
    ScanItem, StopAppProcessesReport, SystemActionKind, SystemActionResult, TokenContext,
    TreeOpOptions, UndoEntry, UndoJournal, DEFAULT_CONTENT_SAMPLE_LIMIT,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, E_UNEXPECTED, HANDLE, INVALID_HANDLE_VALUE, S_OK,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHFileOperationW, ShellExecuteW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION,
    FOF_NOERRORUI, FOF_SILENT, FO_DELETE, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    SHFILEOPSTRUCTW,
};
use winreg::enums::{RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

const DRIVE_FIXED: u32 = 3;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SW_SHOWNORMAL: i32 = 1;

/// Native Windows implementation of `PlatformAdapter`.
#[derive(Debug, Clone)]
pub struct WindowsAdapter {
    pub target_user_sid: Option<String>,
    pub target_profile: Option<PathBuf>,
    pub app_self_dir: Option<PathBuf>,
}

impl Default for WindowsAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsAdapter {
    /// Creates a `WindowsAdapter`, honoring optional `CLEARSPACE_TARGET_SID` /
    /// `CLEARSPACE_TARGET_PROFILE` environment variables set by an elevated relaunch.
    pub fn new() -> Self {
        let env_opt = |k: &str| std::env::var(k).ok().filter(|s| !s.trim().is_empty());
        let target_user_sid = env_opt("CLEARSPACE_TARGET_SID");
        let target_profile = env_opt("CLEARSPACE_TARGET_PROFILE").map(PathBuf::from);
        let app_self_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        Self {
            target_user_sid,
            target_profile,
            app_self_dir,
        }
    }

    /// Creates a `WindowsAdapter` targeting a specific user SID and/or profile directory.
    pub fn with_target_user(
        target_user_sid: Option<String>,
        target_profile: Option<PathBuf>,
    ) -> Self {
        Self {
            target_user_sid,
            target_profile,
            app_self_dir: None,
        }
    }

    /// Resolves the effective user SID (target user if redirected, otherwise current token SID).
    pub fn effective_sid(&self) -> Option<String> {
        self.target_user_sid
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(current_user_sid)
    }

    /// Resolves the effective user profile directory (target profile override, SID lookup, or `USERPROFILE`).
    pub fn effective_profile(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.target_profile {
            if !p.as_os_str().is_empty() {
                return Some(p.clone());
            }
        }
        if let Some(ref sid) = self.target_user_sid {
            if let Some(p) = resolve_profile_path_for_sid(sid) {
                return Some(p);
            }
        }
        std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }

    fn effective_user_hive(&self) -> Option<(RegKey, String)> {
        let cur_sid = current_user_sid();
        if let Some(ref target) = self.target_user_sid {
            if !target.trim().is_empty() && cur_sid.as_deref() != Some(target.as_str()) {
                let hku = RegKey::predef(HKEY_USERS);
                if let Ok(sub) = hku.open_subkey_with_flags(target, KEY_READ) {
                    return Some((sub, format!(r"HKEY_USERS\{}", target)));
                }
            }
        }
        Some((
            RegKey::predef(HKEY_CURRENT_USER),
            "HKEY_CURRENT_USER".to_string(),
        ))
    }

    fn expand_env(&self, raw: &str) -> String {
        let profile_override = self
            .effective_profile()
            .map(|p| p.to_string_lossy().to_string());
        expand_windows_env_vars(raw, &|var| {
            let upper = var.to_ascii_uppercase();
            if let Some(ref prof) = profile_override {
                let p = prof.trim_end_matches('\\');
                match upper.as_str() {
                    "USERPROFILE" => return Some(p.to_string()),
                    "LOCALAPPDATA" => return Some(format!(r"{}\AppData\Local", p)),
                    "APPDATA" => return Some(format!(r"{}\AppData\Roaming", p)),
                    _ => {}
                }
            }
            std::env::var(var).ok()
        })
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn to_wide_double_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain([0u16, 0u16])
        .collect()
}

fn utf16_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Returns the current process token user SID string (e.g. `S-1-5-21-...`).
fn current_user_sid() -> Option<String> {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }

        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }

        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str_ptr: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr) == 0
            || sid_str_ptr.is_null()
        {
            return None;
        }

        let mut len = 0usize;
        while *sid_str_ptr.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
        LocalFree(sid_str_ptr as _);
        Some(sid)
    }
}

/// Looks up `ProfileImagePath` for a Windows SID from `HKLM\...\ProfileList\<SID>`.
fn resolve_profile_path_for_sid(sid: &str) -> Option<PathBuf> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key_path = format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}",
        sid
    );
    let key = hklm.open_subkey_with_flags(&key_path, KEY_READ).ok()?;
    let raw: String = key.get_value("ProfileImagePath").ok()?;
    let expanded = expand_windows_env_vars(&raw, &|var| std::env::var(var).ok());
    if expanded.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(expanded))
    }
}

fn is_fixed_local_root(root: &str) -> bool {
    let w = to_wide_null(root);
    unsafe { GetDriveTypeW(w.as_ptr()) == DRIVE_FIXED }
}

fn query_disk_space(root: &str) -> Option<(u64, u64)> {
    let w = to_wide_null(root);
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok != 0 {
        Some((total_bytes, free_avail))
    } else {
        None
    }
}

fn query_volume_label_and_fs(root: &str) -> (String, String) {
    let w = to_wide_null(root);
    let mut vol_name = vec![0u16; 261];
    let mut fs_name = vec![0u16; 261];
    let mut serial: u32 = 0;
    let mut max_comp: u32 = 0;
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            vol_name.as_mut_ptr(),
            vol_name.len() as u32,
            &mut serial,
            &mut max_comp,
            &mut flags,
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok != 0 {
        (utf16_buf_to_string(&vol_name), utf16_buf_to_string(&fs_name))
    } else {
        (String::new(), String::new())
    }
}

fn split_full_reg_key(full: &str) -> Result<(RegKey, String), String> {
    let trimmed = full.trim().trim_end_matches('\\');
    let Some(idx) = trimmed.find('\\') else {
        return Err(format!("invalid registry key path: {}", full));
    };
    let hive_str = &trimmed[..idx];
    let subkey = &trimmed[idx + 1..];
    if subkey.is_empty() {
        return Err(format!("refusing empty subkey for {}", full));
    }
    let root = if hive_str.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
        RegKey::predef(HKEY_CURRENT_USER)
    } else if hive_str.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else if hive_str.eq_ignore_ascii_case("HKEY_USERS") {
        RegKey::predef(HKEY_USERS)
    } else {
        return Err(format!("unsupported registry hive: {}", hive_str));
    };
    Ok((root, subkey.to_string()))
}

fn reg_type_to_str(t: RegType) -> Result<&'static str, String> {
    match t {
        RegType::REG_SZ => Ok("REG_SZ"),
        RegType::REG_EXPAND_SZ => Ok("REG_EXPAND_SZ"),
        RegType::REG_MULTI_SZ => Ok("REG_MULTI_SZ"),
        RegType::REG_DWORD => Ok("REG_DWORD"),
        RegType::REG_QWORD => Ok("REG_QWORD"),
        RegType::REG_BINARY => Ok("REG_BINARY"),
        other => Err(format!("unsupported registry value kind: {:?}", other)),
    }
}

fn str_to_reg_type(s: &str) -> Result<RegType, String> {
    match s.trim().to_ascii_uppercase().as_str() {
        "REG_SZ" => Ok(RegType::REG_SZ),
        "REG_EXPAND_SZ" => Ok(RegType::REG_EXPAND_SZ),
        "REG_MULTI_SZ" => Ok(RegType::REG_MULTI_SZ),
        "REG_DWORD" => Ok(RegType::REG_DWORD),
        "REG_QWORD" => Ok(RegType::REG_QWORD),
        "REG_BINARY" => Ok(RegType::REG_BINARY),
        other => Err(format!("unsupported registry value kind: {}", other)),
    }
}

fn export_reg_key(full_reg_name: &str, session_dir: &Path, stem: &str) -> Result<PathBuf, String> {
    let dest = unique_backup_path(session_dir, stem, "reg");
    let output = Command::new("reg.exe")
        .args(["export", full_reg_name, &dest.to_string_lossy(), "/y"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to run reg.exe export: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "reg.exe export failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let meta = fs::metadata(&dest).map_err(|e| format!("backup file missing: {}", e))?;
    if meta.len() == 0 {
        return Err("exported .reg backup file is empty".to_string());
    }
    Ok(dest)
}

fn import_reg_file(reg_file: &Path) -> Result<(), String> {
    if !reg_file.is_file() {
        return Err(format!("backup .reg file not found: {}", reg_file.display()));
    }
    let output = Command::new("reg.exe")
        .args(["import", &reg_file.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("failed to run reg.exe import: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "reg.exe import failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn read_reg_string(key: &RegKey, name: &str) -> String {
    key.get_value::<String, _>(name).unwrap_or_default()
}

fn read_reg_u32(key: &RegKey, name: &str) -> u32 {
    key.get_value::<u32, _>(name).unwrap_or(0)
}

fn normalize_task_full_name(task_path: &str, task_name: &str) -> String {
    let p = task_path.trim();
    let n = task_name.trim().trim_start_matches('\\');
    if p.is_empty() || p == r"\" {
        format!(r"\{}", n)
    } else if p.ends_with('\\') {
        format!("{}{}", p, n)
    } else {
        format!(r"{}\{}", p, n)
    }
}

fn is_service_running(svc_name: &str) -> bool {
    let Ok(output) = Command::new("sc.exe")
        .args(["query", svc_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout).to_ascii_uppercase();
    text.contains("RUNNING")
}

fn collect_task_files(root: &Path, dir: &Path, out: &mut Vec<(String, String, PathBuf)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let at_root = dir == root;
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_metadata_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            // Skip Windows built-in `\Microsoft\` task subtree before recursing.
            if at_root && entry.file_name().to_string_lossy().eq_ignore_ascii_case("microsoft") {
                continue;
            }
            collect_task_files(root, &p, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('/', "\\");
        let task_name = entry.file_name().to_string_lossy().to_string();
        let full_rel = format!(r"\{}", rel_str);
        let parent_rel = parent_windows_dir(&full_rel).unwrap_or("");
        let task_path = if parent_rel.is_empty() {
            r"\".to_string()
        } else {
            format!(r"{}\", parent_rel)
        };
        if task_path.to_ascii_lowercase().starts_with(r"\microsoft\") {
            continue;
        }
        out.push((task_path, task_name, p));
    }
}

fn read_task_xml_file(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    // Windows Task Scheduler XML files are typically UTF-16LE with BOM, sometimes UTF-8.
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        Some(String::from_utf8_lossy(&bytes).to_string())
    }
}

fn collect_uninstall_records(adapter: &WindowsAdapter) -> Vec<UninstallEntryRecord> {
    let mut records = Vec::new();
    let mut roots: Vec<(RegKey, String)> = Vec::new();
    if let Some((user_hive, user_name)) = adapter.effective_user_hive() {
        roots.push((
            user_hive,
            format!(
                r"{}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                user_name
            ),
        ));
    }
    roots.push((
        RegKey::predef(HKEY_LOCAL_MACHINE),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_string(),
    ));
    roots.push((
        RegKey::predef(HKEY_LOCAL_MACHINE),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            .to_string(),
    ));

    for (hive, full_root) in roots {
        let Some(sub_start) = full_root.find('\\') else {
            continue;
        };
        let sub_path = &full_root[sub_start + 1..];
        let Ok(parent) = hive.open_subkey_with_flags(sub_path, KEY_READ) else {
            continue;
        };
        for key_name in parent.enum_keys().flatten() {
            let Ok(k) = parent.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let display_name = read_reg_string(&k, "DisplayName");
            if display_name.trim().is_empty() {
                continue;
            }
            let display_version = read_reg_string(&k, "DisplayVersion");
            let uninstall_string = read_reg_string(&k, "UninstallString");
            let quiet_uninstall_string = read_reg_string(&k, "QuietUninstallString");
            let install_location = read_reg_string(&k, "InstallLocation");
            let install_date = read_reg_string(&k, "InstallDate");
            let display_icon = read_reg_string(&k, "DisplayIcon");
            let publisher = read_reg_string(&k, "Publisher");
            let estimated_size_kb = read_reg_u32(&k, "EstimatedSize") as u64;
            let parent_key_name = read_reg_string(&k, "ParentKeyName");
            let parent_display_name = read_reg_string(&k, "ParentDisplayName");
            let system_component = read_reg_u32(&k, "SystemComponent") == 1;
            let is_msi = read_reg_u32(&k, "WindowsInstaller") == 1;
            records.push(UninstallEntryRecord {
                display_name,
                display_version,
                uninstall_string,
                quiet_uninstall_string,
                install_location,
                install_date,
                display_icon,
                publisher,
                estimated_size_kb,
                parent_key_name,
                parent_display_name,
                system_component,
                is_msi,
                reg_full_name: format!(r"{}\{}", full_root, key_name),
            });
        }
    }

    records
}

fn path_exists_no_unc(path: &str) -> bool {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() || is_unc_path(trimmed) || !is_abs_windows_path(trimmed) {
        return false;
    }
    Path::new(trimmed).exists()
}

fn dir_exists_no_unc(path: &str) -> bool {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() || is_unc_path(trimmed) || !is_abs_windows_path(trimmed) {
        return false;
    }
    Path::new(trimmed).is_dir()
}

fn is_drive_root_present(path: &str) -> bool {
    let Some(root) = extract_windows_drive_root(path) else {
        return false;
    };
    Path::new(&root).exists()
}

fn has_live_prefix(folder: &str, live_paths: &[String]) -> bool {
    let f = format!(r"{}\", folder.trim().trim_end_matches('\\').to_lowercase());
    live_paths.iter().any(|p| p.starts_with(&f))
}

fn enumerate_process_names_only() -> Vec<String> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return names;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let raw_name = utf16_buf_to_string(&entry.szExeFile);
                let name = raw_name
                    .strip_suffix(".exe")
                    .or_else(|| raw_name.strip_suffix(".EXE"))
                    .unwrap_or(&raw_name)
                    .to_string();
                if !name.is_empty() && seen.insert(name.to_ascii_lowercase()) {
                    names.push(name);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    names.sort_by_key(|a| a.to_ascii_lowercase());
    names
}

fn enumerate_processes_raw() -> Vec<(u32, String, Option<PathBuf>)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let raw_name = utf16_buf_to_string(&entry.szExeFile);
                let name = raw_name
                    .strip_suffix(".exe")
                    .or_else(|| raw_name.strip_suffix(".EXE"))
                    .unwrap_or(&raw_name)
                    .to_string();

                let mut full_path = None;
                let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !hproc.is_null() {
                    let mut buf = vec![0u16; 1024];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut size) != 0
                        && size > 0
                    {
                        let s = String::from_utf16_lossy(&buf[..size as usize]);
                        full_path = Some(PathBuf::from(s));
                    }
                    CloseHandle(hproc);
                }

                if !name.is_empty() {
                    out.push((pid, name, full_path));
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

impl PlatformAdapter for WindowsAdapter {
    fn is_elevated(&self) -> bool {
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut returned: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }

    fn has_full_disk_access(&self) -> bool {
        true
    }

    fn permission_status(&self) -> PermissionStatus {
        let current_user = std::env::var("USERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let current_sid = current_user_sid();
        let target_profile = self.effective_profile();
        PermissionStatus {
            os: "windows".to_string(),
            is_elevated: self.is_elevated(),
            has_full_disk_access: true,
            current_user,
            current_sid,
            target_user_sid: self.target_user_sid.clone(),
            target_profile,
        }
    }

    fn open_permission_settings(&self) -> Result<(), String> {
        // Windows uses UAC elevation rather than a Full Disk Access settings pane.
        Ok(())
    }

    fn build_token_context(&self, app_self_dir: Option<&Path>) -> TokenContext {
        let env_opt = |k: &str| std::env::var(k).ok().filter(|s| !s.trim().is_empty());
        let profile_path = self.effective_profile();
        let profile = profile_path.map(|p| p.to_string_lossy().trim_end_matches('\\').to_string());

        let (local, roaming, docs, temp) = if let Some(ref p) = profile {
            let local_val = if self.target_profile.is_some() || self.target_user_sid.is_some() {
                Some(format!(r"{}\AppData\Local", p))
            } else {
                env_opt("LOCALAPPDATA").or_else(|| Some(format!(r"{}\AppData\Local", p)))
            };
            let roaming_val = if self.target_profile.is_some() || self.target_user_sid.is_some() {
                Some(format!(r"{}\AppData\Roaming", p))
            } else {
                env_opt("APPDATA").or_else(|| Some(format!(r"{}\AppData\Roaming", p)))
            };
            let docs_val = Some(format!(r"{}\Documents", p));
            let temp_val = if self.target_profile.is_some() || self.target_user_sid.is_some() {
                Some(format!(r"{}\AppData\Local\Temp", p))
            } else {
                env_opt("TEMP")
                    .or_else(|| env_opt("TMP"))
                    .or_else(|| Some(format!(r"{}\AppData\Local\Temp", p)))
            };
            (local_val, roaming_val, docs_val, temp_val)
        } else {
            (
                env_opt("LOCALAPPDATA"),
                env_opt("APPDATA"),
                None,
                env_opt("TEMP").or_else(|| env_opt("TMP")),
            )
        };

        let pf = env_opt("ProgramFiles");
        let pf86 = env_opt("ProgramFiles(x86)").or_else(|| pf.clone());
        let win = env_opt("SystemRoot").or_else(|| env_opt("WINDIR"));
        let program_data = env_opt("ProgramData");
        let self_dir = app_self_dir
            .map(|p| p.to_string_lossy().to_string())
            .or_else(|| {
                self.app_self_dir
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
            });

        TokenContext {
            local,
            roaming,
            home: profile.clone(),
            profile,
            win,
            program_data,
            pf,
            pf86,
            docs,
            temp,
            lib_caches: None,
            lib_logs: None,
            lib_app_support: None,
            lib_prefs: None,
            app_self_dir: self_dir,
        }
    }

    fn list_drives(&self) -> Vec<DriveInfo> {
        let needed = unsafe { GetLogicalDriveStringsW(0, ptr::null_mut()) };
        if needed == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u16; needed as usize + 1];
        let written = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
        if written == 0 {
            return Vec::new();
        }

        let sys_drive = std::env::var("SystemDrive")
            .unwrap_or_else(|_| "C:".to_string())
            .to_ascii_uppercase();

        let mut drives = Vec::new();
        for slice in buf[..written as usize].split(|&c| c == 0) {
            if slice.is_empty() {
                continue;
            }
            let root = String::from_utf16_lossy(slice);
            if !is_fixed_local_root(&root) {
                continue;
            }
            let Some((total_bytes, available_bytes)) = query_disk_space(&root) else {
                continue;
            };
            let (label, file_system) = query_volume_label_and_fs(&root);
            let is_system = root
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(&sys_drive);
            drives.push(DriveInfo {
                mount_point: root,
                label,
                file_system,
                total_bytes,
                available_bytes,
                is_fixed: true,
                is_system,
            });
        }

        drives
    }

    fn drive_free_bytes(&self, path: &Path) -> u64 {
        let Some(root) = extract_windows_drive_root(&path.to_string_lossy()) else {
            return 0;
        };
        if !is_fixed_local_root(&root) {
            return 0;
        }
        query_disk_space(&root)
            .map(|(_, avail)| avail)
            .unwrap_or(0)
    }

    fn move_to_trash(&self, path: &Path) -> Result<(), String> {
        let raw = path.to_string_lossy().to_string();
        let trimmed = raw.trim().trim_matches('"');
        if trimmed.is_empty() {
            return Err("empty path refused".to_string());
        }
        if is_unc_path(trimmed) {
            return Err(format!("UNC/network path refused for Recycle Bin: {}", trimmed));
        }

        let clean_path_str = strip_windows_long_prefix(trimmed);
        if clean_path_str.is_empty() {
            return Err(format!("network/invalid path refused: {}", trimmed));
        }
        let clean_path = Path::new(&clean_path_str);

        let ctx = self.build_token_context(None);
        if is_kernel_protected(clean_path) || !is_path_guard_safe(clean_path, Some(&ctx)) {
            return Err(format!("path blocked by safety guard: {}", clean_path_str));
        }

        let Some(root) = extract_windows_drive_root(&clean_path_str) else {
            return Err(format!("not a local Windows drive path: {}", clean_path_str));
        };
        if !is_fixed_local_root(&root) {
            return Err(format!(
                "non-fixed drive refused for Recycle Bin (never silently hard-delete): {}",
                root
            ));
        }

        let meta = fs::symlink_metadata(clean_path)
            .map_err(|e| format!("target path inaccessible: {}", e))?;
        if is_metadata_reparse(&meta) {
            return Err(format!(
                "symlink/junction refused for Recycle Bin: {}",
                clean_path_str
            ));
        }

        let p_from = to_wide_double_null(&clean_path_str);
        let mut op = SHFILEOPSTRUCTW {
            hwnd: ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: p_from.as_ptr(),
            pTo: ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: ptr::null_mut(),
            lpszProgressTitle: ptr::null(),
        };

        let rc = unsafe { SHFileOperationW(&mut op) };
        if rc != 0 || op.fAnyOperationsAborted != 0 {
            return Err(format!(
                "SHFileOperationW failed (code={}, aborted={}); skipped without permanent delete",
                rc, op.fAnyOperationsAborted
            ));
        }

        if fs::symlink_metadata(clean_path).is_ok() {
            return Err(format!(
                "target still present after Recycle Bin move; skipped without permanent delete: {}",
                clean_path_str
            ));
        }

        Ok(())
    }

    fn restore_from_trash(&self, original_path: &Path) -> Result<(), String> {
        let target_str = strip_windows_long_prefix(&original_path.to_string_lossy());
        if target_str.is_empty() {
            return Err("invalid restore path".to_string());
        }
        let target = Path::new(&target_str);
        if fs::symlink_metadata(target).is_ok() {
            return Ok(());
        }

        let Some(root) = extract_windows_drive_root(&target_str) else {
            return Err(format!("not a local Windows drive path: {}", target_str));
        };
        let Some(sid) = self.effective_sid() else {
            return Err("unable to determine user SID for Recycle Bin restore".to_string());
        };

        let bin_dir = PathBuf::from(&root).join("$Recycle.Bin").join(&sid);
        if !bin_dir.is_dir() {
            return Err(format!(
                "Recycle Bin directory not found for SID {}: {}",
                sid,
                bin_dir.display()
            ));
        }

        let rd = fs::read_dir(&bin_dir)
            .map_err(|e| format!("failed to read Recycle Bin directory: {}", e))?;

        let mut best: Option<(i64, PathBuf, PathBuf)> = None;
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            let Some(suffix) = fname.strip_prefix("$I") else {
                continue;
            };
            let meta_path = entry.path();
            let Ok(bytes) = fs::read(&meta_path) else {
                continue;
            };
            let Some(rec) = parse_recycle_bin_i_file(&bytes) else {
                continue;
            };
            if rec.original_path.eq_ignore_ascii_case(&target_str) {
                let data_path = bin_dir.join(format!("$R{}", suffix));
                if fs::symlink_metadata(&data_path).is_ok() {
                    let replace = best
                        .as_ref()
                        .map(|(ft, _, _)| rec.deleted_filetime >= *ft)
                        .unwrap_or(true);
                    if replace {
                        best = Some((rec.deleted_filetime, data_path, meta_path));
                    }
                }
            }
        }

        let Some((_, data_path, meta_path)) = best else {
            return Err(format!(
                "item not found in Recycle Bin for restore: {}",
                target_str
            ));
        };

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to recreate parent directory: {}", e))?;
        }
        fs::rename(&data_path, target)
            .map_err(|e| format!("failed to move item back from Recycle Bin: {}", e))?;
        let _ = fs::remove_file(&meta_path);

        if fs::symlink_metadata(target).is_ok() {
            Ok(())
        } else {
            Err("restored item missing after move".to_string())
        }
    }

    fn recycle_bin_size(&self) -> u64 {
        let Some(sid) = self.effective_sid() else {
            return 0;
        };
        let mut total: u64 = 0;

        for drive in self.list_drives() {
            let bin_dir = PathBuf::from(&drive.mount_point)
                .join("$Recycle.Bin")
                .join(&sid);
            if !bin_dir.is_dir() {
                continue;
            }
            let Ok(rd) = fs::read_dir(&bin_dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if !fname.starts_with("$R") {
                    continue;
                }
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if is_metadata_reparse(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    total = total.saturating_add(measure_dir_bytes_readonly(&p));
                } else if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }

        total
    }

    fn clear_recycle_bin(&self) -> Result<u64, String> {
        let before = self.recycle_bin_size();
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let drives = self.list_drives();
        let mut errors = Vec::new();
        let mut cleared_any = false;

        for drive in drives {
            let root_w = to_wide_null(&drive.mount_point);
            let hr = unsafe { SHEmptyRecycleBinW(ptr::null_mut(), root_w.as_ptr(), flags) };
            // E_UNEXPECTED (0x8000FFFF) is returned by Shell32 when the Recycle Bin is already empty.
            if hr == S_OK || hr == E_UNEXPECTED {
                cleared_any = true;
            } else {
                errors.push(format!("{}: HRESULT 0x{:08X}", drive.mount_point, hr as u32));
            }
        }

        if !errors.is_empty() && !cleared_any {
            return Err(format!("failed to empty Recycle Bin: {}", errors.join("; ")));
        }
        Ok(before)
    }

    fn running_app_names(&self) -> Vec<String> {
        enumerate_process_names_only()
    }

    fn running_process_paths(&self) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut paths = Vec::new();
        for (_, _, opt_path) in enumerate_processes_raw() {
            if let Some(p) = opt_path {
                let key = p.to_string_lossy().to_lowercase();
                if seen.insert(key) {
                    paths.push(p);
                }
            }
        }
        paths
    }

    fn list_installed_apps(&self) -> Vec<InstalledApp> {
        let (apps, _) = collect_installed_apps_and_links(self);
        apps
    }

    fn launch_official_uninstaller(&self, app: &InstalledApp) -> Result<String, String> {
        let raw_cmd = app
            .uninstall_command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "No official uninstall command registered for this app.".to_string())?;

        let expanded = self.expand_env(raw_cmd);
        let (mut exe, args) = parse_uninstall_command(&expanded, &path_exists_no_unc)
            .ok_or_else(|| format!("Failed to parse uninstall command: {}", expanded))?;

        if exe.eq_ignore_ascii_case("msiexec") || exe.eq_ignore_ascii_case("msiexec.exe") {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let msi = PathBuf::from(sys_root).join("System32").join("msiexec.exe");
            if msi.is_file() {
                exe = msi.to_string_lossy().to_string();
            }
        }

        let work_dir = std::env::temp_dir();
        match Command::new(&exe)
            .args(&args)
            .current_dir(&work_dir)
            .spawn()
        {
            Ok(_) => Ok(format!("Launched official uninstaller for {}", app.name)),
            Err(err) if err.raw_os_error() == Some(740) => {
                // ERROR_ELEVATION_REQUIRED: invoke ShellExecuteW("runas") directly (no PowerShell startup lag).
                let verb_w = to_wide_null("runas");
                let exe_w = to_wide_null(&exe);
                let params_joined = join_windows_shell_args(&args);
                let params_w = if params_joined.is_empty() {
                    None
                } else {
                    Some(to_wide_null(&params_joined))
                };
                let dir_w = to_wide_null(&work_dir.to_string_lossy());
                let rc = unsafe {
                    ShellExecuteW(
                        ptr::null_mut(),
                        verb_w.as_ptr(),
                        exe_w.as_ptr(),
                        params_w.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                        dir_w.as_ptr(),
                        SW_SHOWNORMAL,
                    )
                };
                let code = rc as isize;
                if code > 32 {
                    Ok(format!(
                        "Requested elevated launch of official uninstaller for {}",
                        app.name
                    ))
                } else if code == 5 {
                    Err("Elevated launch was cancelled or access was denied (UAC).".to_string())
                } else {
                    Err(format!(
                        "ShellExecuteW failed to launch uninstaller '{}' (code {}).",
                        exe, code
                    ))
                }
            }
            Err(err) => Err(format!("Failed to launch uninstaller '{}': {}", exe, err)),
        }
    }

    fn scan_app_artifacts(
        &self,
        app: &InstalledApp,
        include_bundled: bool,
        selected_bundled_ids: &[String],
    ) -> AppArtifactScanResult {
        scan_windows_app_artifacts(self, app, include_bundled, selected_bundled_ids)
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

        let ctx = self.build_token_context(None);
        let mut install_dirs: Vec<String> = Vec::new();
        let mut seen_dirs = HashSet::new();
        for candidate in std::iter::once(app).chain(bundled_apps.iter()) {
            if candidate.is_protected || candidate.is_system_component {
                continue;
            }
            if let Some(ref loc) = candidate.install_location {
                if is_safe_dedicated_install_dir(loc, &ctx)
                    && seen_dirs.insert(loc.trim_end_matches('\\').to_ascii_lowercase())
                {
                    install_dirs.push(loc.trim_end_matches('\\').to_string());
                }
            }
        }
        if install_dirs.is_empty() {
            return Ok(StopAppProcessesReport::default());
        }

        let mut report = StopAppProcessesReport::default();
        let elevated = self.is_elevated();

        // 1. Stop any running Windows services whose ImagePath lies inside install_dirs.
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(svc_root) =
            hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
        {
            for svc_name in svc_root.enum_keys().flatten() {
                let Ok(svc_key) = svc_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                    continue;
                };
                let image_path = self.expand_env(&read_reg_string(&svc_key, "ImagePath"));
                let Some(exe) =
                    parse_service_image_path(&image_path, &sys_root, &path_exists_no_unc)
                else {
                    continue;
                };
                let exe_l = exe.to_ascii_lowercase();
                let in_target = install_dirs.iter().any(|dir| {
                    let dl = dir.to_ascii_lowercase();
                    exe_l == dl || exe_l.starts_with(&format!(r"{}\", dl))
                });
                if !in_target || !is_service_running(&svc_name) {
                    continue;
                }
                match Command::new("sc.exe")
                    .args(["stop", &svc_name])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let hint = if !elevated {
                            " (may require Administrator privileges)"
                        } else {
                            ""
                        };
                        report.failed.push(format!(
                            "Service {}: {}{}",
                            svc_name,
                            if detail.is_empty() {
                                format!("exit {}", out.status)
                            } else {
                                detail
                            },
                            hint
                        ));
                    }
                    Err(e) => {
                        report.failed.push(format!("Service {}: {}", svc_name, e));
                    }
                }
            }
        }

        // 2. Terminate verified target PIDs inside install_dirs.
        let self_pid = std::process::id();
        let targets = filter_target_app_pids(&enumerate_processes_raw(), &install_dirs, self_pid);
        for (pid, name) in targets {
            let pid_str = pid.to_string();
            match Command::new("taskkill.exe")
                .args(["/PID", &pid_str, "/T", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) if out.status.success() => {
                    report.stopped_pids.push(pid);
                    if !report.stopped_names.contains(&name) {
                        report.stopped_names.push(name);
                    }
                }
                Ok(out) if out.status.code() == Some(128) => {
                    // Process already exited before taskkill ran.
                }
                Ok(out) => {
                    let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let hint = if !elevated {
                        " (may require Administrator privileges)"
                    } else {
                        ""
                    };
                    report.failed.push(format!(
                        "{} (PID {}): {}{}",
                        name,
                        pid,
                        if detail.is_empty() {
                            format!("exit {}", out.status)
                        } else {
                            detail
                        },
                        hint
                    ));
                }
                Err(e) => {
                    report.failed.push(format!("{} (PID {}): {}", name, pid, e));
                }
            }
        }

        // 3. Give the OS a moment to release file handles, then check for survivors.
        std::thread::sleep(std::time::Duration::from_millis(450));
        let survivors = filter_target_app_pids(&enumerate_processes_raw(), &install_dirs, self_pid);
        for (_, name) in survivors {
            if !report.still_running.contains(&name) {
                report.still_running.push(name);
            }
        }

        Ok(report)
    }

    fn scan_residue(&self, opts: &ResidueScanOptions) -> Vec<ScanItem> {
        let mut items = Vec::new();
        let mut matcher = WindowsResidueMatcher::new();
        let ctx = self.build_token_context(None);

        for extra in &opts.extra_installed_names {
            matcher.add_installed_name(extra);
        }

        // Live references (running processes, services, tasks, App Paths)
        let mut live_paths: Vec<String> = Vec::new();
        for proc_path in self.running_process_paths() {
            let s = proc_path.to_string_lossy().to_string();
            live_paths.push(s.to_lowercase());
            if let Some(dir) = parent_windows_dir(&s) {
                matcher.known_dir_paths.insert(dir.to_lowercase());
                if let Some(leaf) = Path::new(dir).file_name() {
                    matcher.add_installed_name(&leaf.to_string_lossy());
                }
                if let Some(parent) = parent_windows_dir(dir) {
                    if let Some(leaf) = Path::new(parent).file_name() {
                        matcher.add_installed_name(&leaf.to_string_lossy());
                    }
                }
            }
        }

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());

        // Services (HKLM\SYSTEM\CurrentControlSet\Services)
        let mut dead_services: Vec<(String, String, String, String)> = Vec::new();
        if opts.include_services {
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            if let Ok(svc_root) =
                hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
            {
                for svc_name in svc_root.enum_keys().flatten() {
                    let Ok(svc_key) = svc_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                        continue;
                    };
                    let image_path = read_reg_string(&svc_key, "ImagePath");
                    let disp = read_reg_string(&svc_key, "DisplayName");
                    let expanded = self.expand_env(&image_path);
                    let Some(exe) =
                        parse_service_image_path(&expanded, &sys_root, &path_exists_no_unc)
                    else {
                        continue;
                    };
                    if path_exists_no_unc(&exe) {
                        live_paths.push(exe.to_lowercase());
                        matcher.add_live_name(&svc_name);
                        if !disp.is_empty() && !disp.starts_with('@') {
                            matcher.add_live_name(&disp);
                        }
                        if let Some(leaf) = Path::new(&exe).file_name() {
                            matcher.add_live_name(&leaf.to_string_lossy());
                        }
                    } else {
                        let reg_full =
                            format!(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{}", svc_name);
                        let label = if !disp.is_empty() && !disp.starts_with('@') {
                            disp
                        } else {
                            svc_name.clone()
                        };
                        dead_services.push((svc_name, label, exe, reg_full));
                    }
                }
            }
        }

        // Scheduled Tasks (read-only XML scan under %SystemRoot%\System32\Tasks)
        let mut dead_tasks: Vec<(String, String, String)> = Vec::new();
        if opts.include_tasks {
            let tasks_root = PathBuf::from(&sys_root).join("System32").join("Tasks");
            if tasks_root.is_dir() {
                let mut task_files = Vec::new();
                collect_task_files(&tasks_root, &tasks_root, &mut task_files);
                for (fallback_path, fallback_name, xml_path) in task_files {
                    let Some(xml) = read_task_xml_file(&xml_path) else {
                        continue;
                    };
                    let Some(summary) =
                        parse_scheduled_task_xml(&xml, &fallback_path, &fallback_name)
                    else {
                        continue;
                    };
                    if summary
                        .task_path
                        .to_ascii_lowercase()
                        .starts_with(r"\microsoft\")
                    {
                        continue;
                    }
                    let mut missing = String::new();
                    for cmd in &summary.commands {
                        let expanded = self.expand_env(cmd);
                        let exe = extract_cmd_exe_path(&expanded, &path_exists_no_unc);
                        if exe.is_empty() {
                            continue;
                        }
                        if is_abs_windows_path(&exe) {
                            if path_exists_no_unc(&exe) {
                                live_paths.push(exe.to_lowercase());
                                matcher.add_live_name(&summary.task_name);
                                if let Some(leaf) = Path::new(&exe).file_name() {
                                    matcher.add_live_name(&leaf.to_string_lossy());
                                }
                            } else {
                                missing = exe;
                                break;
                            }
                        }
                    }
                    if !missing.is_empty() {
                        dead_tasks.push((summary.task_path, summary.task_name, missing));
                    }
                }
            }
        }

        // App Paths (informational + live references)
        let mut app_path_roots = vec![(
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        )];
        app_path_roots.push((
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
        ));
        if let Some((user_hive, _)) = self.effective_user_hive() {
            app_path_roots.push((
                user_hive,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            ));
        }
        let mut dead_app_paths = 0usize;
        let mut dead_app_samples = Vec::new();
        for (hive, sub) in &app_path_roots {
            let Ok(root) = hive.open_subkey_with_flags(sub, KEY_READ) else {
                continue;
            };
            for key_name in root.enum_keys().flatten() {
                let Ok(k) = root.open_subkey_with_flags(&key_name, KEY_READ) else {
                    continue;
                };
                let default_val = read_reg_string(&k, "");
                let expanded = self.expand_env(&default_val);
                let cleaned = expanded.trim().trim_matches('"');
                if !is_abs_windows_path(cleaned) {
                    continue;
                }
                if path_exists_no_unc(cleaned) {
                    live_paths.push(cleaned.to_lowercase());
                } else {
                    dead_app_paths += 1;
                    if dead_app_samples.len() < 5 {
                        dead_app_samples.push(key_name);
                    }
                }
            }
        }
        if dead_app_paths > 0 {
            items.push(ScanItem {
                id: "win_res_app_paths".to_string(),
                app: "App Paths".to_string(),
                category: "Info".to_string(),
                group_key: "app-paths".to_string(),
                desc: format!("{} dead App Paths registry entries", dead_app_paths),
                evidence_kind: EvidenceKind::System,
                evidence: format!("Examples: {}", dead_app_samples.join(", ")),
                impact: "Informational only — ClearSpace does not auto-delete App Paths.".to_string(),
                action: CleanAction::None,
                tier: CleanTier::Never,
                engine: ScanEngine::Residue,
                ..ScanItem::default()
            });
        }

        // Two-pass Uninstall inventory
        let uninstall_records = collect_uninstall_records(self);
        for rec in &uninstall_records {
            let expanded_rec = UninstallEntryRecord {
                display_name: rec.display_name.clone(),
                display_version: rec.display_version.clone(),
                uninstall_string: self.expand_env(&rec.uninstall_string),
                quiet_uninstall_string: self.expand_env(&rec.quiet_uninstall_string),
                install_location: self.expand_env(&rec.install_location),
                install_date: rec.install_date.clone(),
                display_icon: self.expand_env(&rec.display_icon),
                publisher: rec.publisher.clone(),
                estimated_size_kb: rec.estimated_size_kb,
                parent_key_name: rec.parent_key_name.clone(),
                parent_display_name: rec.parent_display_name.clone(),
                system_component: rec.system_component,
                is_msi: rec.is_msi,
                reg_full_name: rec.reg_full_name.clone(),
            };
            let status = classify_uninstall_entry(
                &expanded_rec,
                &path_exists_no_unc,
                &dir_exists_no_unc,
                &|dir| has_live_prefix(dir, &live_paths),
            );
            match status {
                UninstallStatus::Alive => {
                    matcher.add_installed_name(&expanded_rec.display_name);
                    matcher.add_installed_name(&expanded_rec.publisher);
                    let il = expanded_rec.install_location.trim().trim_matches('"');
                    if is_abs_windows_path(il) && dir_exists_no_unc(il) {
                        matcher.known_dir_paths.insert(il.trim_end_matches('\\').to_lowercase());
                        if let Some(leaf) = Path::new(il).file_name() {
                            matcher.add_installed_name(&leaf.to_string_lossy());
                        }
                        if let Some(parent) = parent_windows_dir(il) {
                            if let Some(leaf) = Path::new(parent).file_name() {
                                matcher.add_installed_name(&leaf.to_string_lossy());
                            }
                        }
                    }
                    let us_exe = extract_cmd_exe_path(&expanded_rec.uninstall_string, &path_exists_no_unc);
                    if let Some(ud) = parent_windows_dir(&us_exe) {
                        if path_exists_no_unc(&us_exe) {
                            if let Some(leaf) = Path::new(ud).file_name() {
                                matcher.add_installed_name(&leaf.to_string_lossy());
                            }
                        }
                    }
                }
                UninstallStatus::Dead {
                    missing_path,
                    half_installed,
                } => {
                    if expanded_rec.system_component || is_systemish_name(&expanded_rec.display_name)
                    {
                        continue;
                    }
                    matcher.add_dead_name(&expanded_rec.display_name);
                    if is_abs_windows_path(&expanded_rec.install_location) {
                        matcher
                            .dead_linked_paths
                            .push(expanded_rec.install_location.clone());
                    }
                    let us_exe =
                        extract_cmd_exe_path(&expanded_rec.uninstall_string, &path_exists_no_unc);
                    if let Some(ud) = parent_windows_dir(&us_exe) {
                        matcher.dead_linked_paths.push(ud.to_string());
                    }
                    let di_clean = expanded_rec
                        .display_icon
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim();
                    let di_exe = extract_cmd_exe_path(di_clean, &path_exists_no_unc);
                    if let Some(dd) = parent_windows_dir(&di_exe) {
                        matcher.dead_linked_paths.push(dd.to_string());
                    }

                    let is_lm = expanded_rec
                        .reg_full_name
                        .to_ascii_uppercase()
                        .starts_with("HKEY_LOCAL_MACHINE\\");
                    let mut ev = format!("Uninstaller missing: {}", missing_path);
                    if half_installed {
                        ev.push_str(&format!(
                            "; install dir still exists: {}",
                            expanded_rec.install_location
                        ));
                    }
                    items.push(ScanItem {
                        id: format!("win_unin:{}", expanded_rec.reg_full_name),
                        app: expanded_rec.display_name.clone(),
                        category: "UninstallEntry".to_string(),
                        group_key: String::new(),
                        desc: format!("Stale uninstall entry: {}", expanded_rec.display_name),
                        path: expanded_rec.reg_full_name.clone(),
                        needs_admin: is_lm,
                        evidence_kind: EvidenceKind::DeadPath,
                        evidence: ev,
                        impact: "Exports a .reg backup before removing this stale uninstall entry."
                            .to_string(),
                        action: CleanAction::RegKey,
                        tier: CleanTier::PromptCard,
                        engine: ScanEngine::Residue,
                        drive_present: is_drive_root_present(&missing_path),
                        explicit_path: true,
                        reg_full_name: Some(expanded_rec.reg_full_name),
                        ..ScanItem::default()
                    });
                }
                UninstallStatus::Shell | UninstallStatus::Unknown => {
                    if expanded_rec.system_component || is_systemish_name(&expanded_rec.display_name)
                    {
                        continue;
                    }
                    let is_lm = expanded_rec
                        .reg_full_name
                        .to_ascii_uppercase()
                        .starts_with("HKEY_LOCAL_MACHINE\\");
                    let ev = if matches!(status, UninstallStatus::Unknown) {
                        format!(
                            "Uninstall command could not be verified: {}",
                            expanded_rec.uninstall_string
                        )
                    } else {
                        "No UninstallString or InstallLocation registered".to_string()
                    };
                    items.push(ScanItem {
                        id: format!("win_shell:{}", expanded_rec.reg_full_name),
                        app: expanded_rec.display_name.clone(),
                        category: "UninstallEntry".to_string(),
                        group_key: "shellentry".to_string(),
                        desc: format!("Unverified uninstall entry: {}", expanded_rec.display_name),
                        path: expanded_rec.reg_full_name.clone(),
                        needs_admin: is_lm,
                        evidence_kind: EvidenceKind::DeadPath,
                        evidence: ev,
                        impact: "Exports a .reg backup before removing. Confirm the app is uninstalled first."
                            .to_string(),
                        action: CleanAction::RegKey,
                        tier: CleanTier::PromptCard,
                        engine: ScanEngine::Residue,
                        drive_present: false,
                        explicit_path: false,
                        reg_full_name: Some(expanded_rec.reg_full_name),
                        ..ScanItem::default()
                    });
                }
            }
        }

        // Run / RunOnce startup entries
        let mut run_keys: Vec<(RegKey, String, String)> = Vec::new();
        if let Some((user_hive, user_name)) = self.effective_user_hive() {
            run_keys.push((
                user_hive,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
                format!(
                    r"{}\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    user_name
                ),
            ));
        }
        run_keys.push((
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        ));
        run_keys.push((
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
                .to_string(),
        ));

        for (hive, sub, full_name) in run_keys {
            let Ok(k) = hive.open_subkey_with_flags(&sub, KEY_READ) else {
                continue;
            };
            let is_lm = full_name.starts_with("HKEY_LOCAL_MACHINE");
            for (val_name, raw_val) in k.enum_values().flatten() {
                if val_name.trim().is_empty() {
                    continue;
                }
                let data_str = match raw_val.vtype {
                    RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
                        encode_reg_bytes_to_json(reg_type_to_str(raw_val.vtype).unwrap_or("REG_SZ"), &raw_val.bytes)
                            .ok()
                            .and_then(|ev| ev.value_data.as_str().map(str::to_string))
                            .unwrap_or_default()
                    }
                    _ => continue,
                };
                let expanded = self.expand_env(&data_str);
                let exe = extract_cmd_exe_path(&expanded, &path_exists_no_unc);
                if exe.is_empty() || !is_abs_windows_path(&exe) {
                    continue;
                }
                if path_exists_no_unc(&exe) {
                    matcher.add_live_name(&val_name);
                    if let Some(leaf) = Path::new(&exe).file_name() {
                        matcher.add_live_name(&leaf.to_string_lossy());
                    }
                    continue;
                }
                items.push(ScanItem {
                    id: format!("win_run:{}:{}", full_name, val_name),
                    app: val_name.clone(),
                    category: "Startup".to_string(),
                    group_key: String::new(),
                    desc: format!("Stale startup entry: {}", val_name),
                    path: data_str,
                    needs_admin: is_lm,
                    evidence_kind: EvidenceKind::DeadPath,
                    evidence: format!("Target executable missing: {}", exe),
                    impact: "Backs up the Run key and records exact single-value data before removing."
                        .to_string(),
                    action: CleanAction::RegValue,
                    tier: CleanTier::PromptCard,
                    engine: ScanEngine::Residue,
                    drive_present: is_drive_root_present(&exe),
                    explicit_path: true,
                    reg_full_name: Some(full_name.clone()),
                    value_name: Some(val_name),
                    ..ScanItem::default()
                });
            }
        }

        // Emit dead Services (always PromptCard via planner)
        for (svc_name, disp, exe, reg_full) in dead_services {
            if matcher.matches_installed(&svc_name) || matcher.matches_installed(&disp) {
                continue;
            }
            items.push(ScanItem {
                id: format!("win_svc:{}", svc_name),
                app: disp,
                category: "Service".to_string(),
                group_key: format!("svc:{}", svc_name),
                desc: format!("Orphan service/driver: {}", svc_name),
                path: exe.clone(),
                needs_admin: true,
                evidence_kind: EvidenceKind::DeadPath,
                evidence: format!("Service binary missing: {}", exe),
                impact: "Exports a .reg backup before removing the service (rolls back start on failure)."
                    .to_string(),
                action: CleanAction::Service,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                drive_present: is_drive_root_present(&exe),
                explicit_path: true,
                reg_full_name: Some(reg_full),
                service_name: Some(svc_name),
                ..ScanItem::default()
            });
        }

        // Emit dead Scheduled Tasks
        for (task_path, task_name, exe) in dead_tasks {
            if matcher.matches_installed(&task_name) {
                continue;
            }
            items.push(ScanItem {
                id: format!("win_task:{}{}", task_path, task_name),
                app: task_name.clone(),
                category: "ScheduledTask".to_string(),
                group_key: String::new(),
                desc: format!("Stale scheduled task: {}{}", task_path, task_name),
                path: exe.clone(),
                needs_admin: true,
                evidence_kind: EvidenceKind::DeadPath,
                evidence: format!("Task action target missing: {}", exe),
                impact: "Exports task XML backup before unregistering.".to_string(),
                action: CleanAction::Task,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                drive_present: is_drive_root_present(&exe),
                explicit_path: true,
                task_name: Some(task_name),
                task_path: Some(task_path),
                ..ScanItem::default()
            });
        }

        // Orphan top-level folders (filter age/linkage before walking, then measure in parallel)
        if opts.include_files {
            struct FolderCandidate {
                leaf: String,
                dir_path: PathBuf,
                full_str: String,
                needs_admin: bool,
                under_pf: bool,
                linked: bool,
                live_refs: bool,
                age_days: i32,
                last_write_ticks: i64,
                evidence: String,
            }

            let folder_roots: Vec<(Option<&str>, bool, bool)> = vec![
                (ctx.local.as_deref(), false, false),
                (ctx.roaming.as_deref(), false, false),
                (ctx.program_data.as_deref(), true, false),
                (ctx.pf.as_deref(), true, true),
                (ctx.pf86.as_deref(), true, true),
            ];
            let mut seen_bases = HashSet::new();
            let mut candidates: Vec<FolderCandidate> = Vec::new();

            for (opt_base, needs_admin, under_pf) in folder_roots {
                let Some(base_str) = opt_base else {
                    continue;
                };
                if !seen_bases.insert(base_str.to_lowercase()) {
                    continue;
                }
                let base_path = Path::new(base_str);
                for (leaf, dir_path) in list_top_non_reparse_dirs(base_path) {
                    if is_name_protected(&leaf)
                        || matcher.matches_installed(&leaf)
                        || matcher.is_alias_protected(&leaf)
                        || matcher.matches_live_name(&leaf)
                    {
                        continue;
                    }
                    let full_str = dir_path.to_string_lossy().to_string();
                    if is_kernel_protected(&dir_path)
                        || !is_path_guard_safe(&dir_path, Some(&ctx))
                        || matcher
                            .known_dir_paths
                            .contains(&full_str.trim_end_matches('\\').to_lowercase())
                    {
                        continue;
                    }

                    // Check linkage and age BEFORE walking the full directory tree.
                    let linked = matcher.is_linked_to_dead_entry(&full_str);
                    let (age_days, last_write_ticks) = dir_age_days_top_level(&dir_path);
                    if !linked && age_days >= 0 && age_days < 30 {
                        continue;
                    }

                    let live_refs = if linked {
                        has_live_prefix(&full_str, &live_paths)
                    } else {
                        false
                    };
                    let evidence = if linked {
                        "Dead uninstall entry points inside this folder".to_string()
                    } else if matcher.matches_dead_name(&leaf) {
                        "Folder name matches a dead uninstall entry".to_string()
                    } else {
                        "Folder name does not match any installed app".to_string()
                    };

                    candidates.push(FolderCandidate {
                        leaf,
                        dir_path,
                        full_str,
                        needs_admin,
                        under_pf,
                        linked,
                        live_refs,
                        age_days,
                        last_write_ticks,
                        evidence,
                    });
                }
            }

            if !candidates.is_empty() {
                let total_cand = candidates.len();
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .clamp(1, 8)
                    .min(total_cand);
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let results = std::sync::Mutex::new(Vec::<(usize, Option<ScanItem>)>::with_capacity(
                    total_cand,
                ));

                std::thread::scope(|s| {
                    for _ in 0..workers {
                        s.spawn(|| loop {
                            let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if idx >= total_cand {
                                break;
                            }
                            let cand = &candidates[idx];
                            let tr = tree_operation(
                                &cand.dir_path,
                                &TreeOpOptions::default(),
                                Some(&ctx),
                            );
                            let item = if tr.files > 0 {
                                Some(ScanItem {
                                    id: format!("win_folder:{}", cand.full_str.to_lowercase()),
                                    app: cand.leaf.clone(),
                                    category: "ResidueFolder".to_string(),
                                    group_key: format!("folder:{}", cand.leaf.to_lowercase()),
                                    desc: format!("Suspect residue folder: {}", cand.leaf),
                                    path: cand.full_str.clone(),
                                    bytes: tr.bytes,
                                    files: tr.files,
                                    age_days: cand.age_days,
                                    last_write_ticks: cand.last_write_ticks,
                                    needs_admin: cand.needs_admin,
                                    evidence_kind: if cand.linked {
                                        EvidenceKind::PathLinked
                                    } else {
                                        EvidenceKind::NameOnly
                                    },
                                    evidence: cand.evidence.clone(),
                                    impact: "Moves this folder to Recycle Bin (restorable)."
                                        .to_string(),
                                    action: CleanAction::Folder,
                                    tier: CleanTier::PromptCard,
                                    engine: ScanEngine::Residue,
                                    under_program_files: cand.under_pf,
                                    live_refs: cand.live_refs,
                                    ..ScanItem::default()
                                })
                            } else {
                                None
                            };
                            results.lock().unwrap().push((idx, item));
                        });
                    }
                });

                let mut collected = results.into_inner().unwrap();
                collected.sort_by_key(|(idx, _)| *idx);
                for (_, item) in collected {
                    if let Some(it) = item {
                        items.push(it);
                    }
                }
            }
        }

        // Informational MuiCache count
        if let Some((user_hive, _)) = self.effective_user_hive() {
            let mui_sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
            if let Ok(mk) = user_hive.open_subkey_with_flags(mui_sub, KEY_READ) {
                let mut dead_mui = 0usize;
                for (vn, _) in mk.enum_values().flatten() {
                    let exe = resolve_muicache_path(&vn);
                    if is_abs_windows_path(&exe) && !path_exists_no_unc(&exe) {
                        dead_mui += 1;
                    }
                }
                if dead_mui > 0 {
                    items.push(ScanItem {
                        id: "win_info_muicache".to_string(),
                        app: "MuiCache".to_string(),
                        category: "Info".to_string(),
                        group_key: "muicache".to_string(),
                        desc: format!("{} stale Explorer MuiCache entries", dead_mui),
                        evidence_kind: EvidenceKind::System,
                        evidence: "Cached display names for removed apps".to_string(),
                        impact: "Informational only — Explorer rebuilds this automatically."
                            .to_string(),
                        action: CleanAction::None,
                        tier: CleanTier::Never,
                        engine: ScanEngine::Residue,
                        ..ScanItem::default()
                    });
                }
            }
        }

        // Optional deep scan: report dangling HKCR\CLSID entries (read-only informational)
        if opts.deep {
            let hkcr = RegKey::predef(winreg::enums::HKEY_CLASSES_ROOT);
            if let Ok(clsid_root) = hkcr.open_subkey_with_flags("CLSID", KEY_READ) {
                let mut dead_com = 0usize;
                for clsid in clsid_root.enum_keys().flatten() {
                    let Ok(ck) = clsid_root.open_subkey_with_flags(&clsid, KEY_READ) else {
                        continue;
                    };
                    for sub in ["InprocServer32", "LocalServer32"] {
                        let Ok(sk) = ck.open_subkey_with_flags(sub, KEY_READ) else {
                            continue;
                        };
                        let raw = read_reg_string(&sk, "");
                        let expanded = self.expand_env(&raw);
                        let exe = extract_cmd_exe_path(&expanded, &path_exists_no_unc);
                        if is_abs_windows_path(&exe) && !path_exists_no_unc(&exe) {
                            dead_com += 1;
                        }
                    }
                }
                if dead_com > 0 {
                    items.push(ScanItem {
                        id: "win_info_com".to_string(),
                        app: "COM".to_string(),
                        category: "Info".to_string(),
                        group_key: "com-clsid".to_string(),
                        desc: format!("{} COM CLSID entries point to missing files", dead_com),
                        evidence_kind: EvidenceKind::System,
                        evidence: "Shared COM registrations are never auto-deleted.".to_string(),
                        impact: "Informational only.".to_string(),
                        action: CleanAction::None,
                        tier: CleanTier::Never,
                        engine: ScanEngine::Residue,
                        ..ScanItem::default()
                    });
                }
            }
        }

        items
    }

    fn scan_system_deep_items(&self) -> Vec<ScanItem> {
        let mut out = Vec::new();
        let rb_bytes = self.recycle_bin_size();
        if rb_bytes > 0 {
            out.push(ScanItem {
                id: "win_recycle_bin".to_string(),
                app: "Recycle Bin".to_string(),
                category: "Deep".to_string(),
                group_key: "recycle-bin".to_string(),
                desc: "Empty Recycle Bin".to_string(),
                bytes: rb_bytes,
                needs_admin: false,
                evidence_kind: EvidenceKind::DeepAction,
                evidence: "Deleted files remaining in Recycle Bin across ready fixed drives."
                    .to_string(),
                impact: "Permanently deletes items inside the Recycle Bin (cannot be undone)."
                    .to_string(),
                action: CleanAction::RecycleBin,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Junk,
                ..ScanItem::default()
            });
        }

        let ctx = self.build_token_context(None);
        if let Some(ref win) = ctx.win {
            let do_path = PathBuf::from(win)
                .join(r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache");
            if do_path.is_dir() {
                let tr = tree_operation(&do_path, &TreeOpOptions::default(), Some(&ctx));
                if tr.files > 0 {
                    out.push(ScanItem {
                        id: "win_delivery_opt".to_string(),
                        app: "Windows Update".to_string(),
                        category: "Cache".to_string(),
                        group_key: "delivery-opt".to_string(),
                        desc: "Delivery Optimization cache".to_string(),
                        path: do_path.to_string_lossy().to_string(),
                        bytes: tr.bytes,
                        files: tr.files,
                        needs_admin: true,
                        evidence_kind: EvidenceKind::SafeCache,
                        evidence: format!("{} cached P2P update files", tr.files),
                        impact: "Runs official Delete-DeliveryOptimizationCache.".to_string(),
                        action: CleanAction::DeliveryOpt,
                        tier: CleanTier::AutoSafe,
                        engine: ScanEngine::Junk,
                        ..ScanItem::default()
                    });
                }
            }

            let winsxs = PathBuf::from(win).join("WinSxS");
            if winsxs.is_dir() {
                out.push(ScanItem {
                    id: "win_winsxs".to_string(),
                    app: "Windows".to_string(),
                    category: "Deep".to_string(),
                    group_key: "winsxs".to_string(),
                    desc: "WinSxS component cleanup".to_string(),
                    path: winsxs.to_string_lossy().to_string(),
                    bytes: 0,
                    needs_admin: true,
                    evidence_kind: EvidenceKind::DeepAction,
                    evidence: "Uses official DISM /Online /Cleanup-Image /StartComponentCleanup."
                        .to_string(),
                    impact: "Safe but may take several minutes; actual reclaimed space depends on superseded components."
                        .to_string(),
                    action: CleanAction::WinSxS,
                    tier: CleanTier::PromptCard,
                    engine: ScanEngine::Junk,
                    ..ScanItem::default()
                });
            }
        }

        out
    }

    fn run_system_action(&self, action: SystemActionKind) -> Result<SystemActionResult, String> {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let sys_root = PathBuf::from(format!(r"{}\", sys_drive.trim_end_matches('\\')));

        match action {
            SystemActionKind::WinSxSCleanup => {
                if !self.is_elevated() {
                    return Err("WinSxS cleanup requires administrator privileges".to_string());
                }
                let before = self.drive_free_bytes(&sys_root);
                let output = Command::new("dism.exe")
                    .args(["/Online", "/Cleanup-Image", "/StartComponentCleanup"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to launch dism.exe: {}", e))?;
                if !output.status.success() {
                    return Err(format!(
                        "DISM failed (exit {}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let after = self.drive_free_bytes(&sys_root);
                Ok(SystemActionResult {
                    action,
                    success: true,
                    freed_bytes: after.saturating_sub(before),
                    message: "WinSxS component cleanup completed".to_string(),
                })
            }
            SystemActionKind::DeliveryOptimization => {
                if !self.is_elevated() {
                    return Err(
                        "Delivery Optimization cleanup requires administrator privileges"
                            .to_string(),
                    );
                }
                let before = self.drive_free_bytes(&sys_root);
                let ps_res = Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "Delete-DeliveryOptimizationCache -Force -ErrorAction Stop",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();

                if let Ok(out) = ps_res {
                    if out.status.success() {
                        let after = self.drive_free_bytes(&sys_root);
                        return Ok(SystemActionResult {
                            action,
                            success: true,
                            freed_bytes: after.saturating_sub(before),
                            message: "Delivery Optimization cache cleared".to_string(),
                        });
                    }
                }

                // Fallback: safe non-reparse deletion inside DeliveryOptimization\Cache
                let ctx = self.build_token_context(None);
                let win = ctx.win.clone().unwrap_or_else(|| r"C:\Windows".to_string());
                let do_dir = PathBuf::from(win).join(
                    r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
                );
                if !is_path_guard_safe(&do_dir, Some(&ctx))
                    || !matches!(is_symlink_or_reparse(&do_dir), Ok(false))
                {
                    return Err("Delivery Optimization fallback path refused by safety guard".to_string());
                }
                let res = tree_operation(
                    &do_dir,
                    &TreeOpOptions {
                        delete: true,
                        keep_root: true,
                        remove_dirs: true,
                        ..TreeOpOptions::default()
                    },
                    Some(&ctx),
                );
                Ok(SystemActionResult {
                    action,
                    success: res.deleted > 0 || res.failed == 0,
                    freed_bytes: res.freed,
                    message: format!("Delivery Optimization fallback cleared {} files", res.deleted),
                })
            }
            other => Err(format!("system action {:?} is not supported on Windows", other)),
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
                let target = Path::new(&item.path);
                self.move_to_trash(target)?;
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
            CleanAction::RegKey => {
                let reg_full = item
                    .reg_full_name
                    .as_deref()
                    .unwrap_or(&item.path)
                    .trim();
                if !is_reg_key_guard_safe(reg_full) {
                    return Err(format!("registry key blocked by safety guard: {}", reg_full));
                }
                let backup_path = export_reg_key(reg_full, journal.session_dir(), reg_full)?;
                let (hive, subkey) = split_full_reg_key(reg_full)?;
                hive.delete_subkey_all(&subkey)
                    .map_err(|e| format!("failed to delete registry key '{}': {}", reg_full, e))?;
                let file_name = backup_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string());
                journal
                    .record_entry(UndoEntry {
                        kind: "regkey".to_string(),
                        original_path: reg_full.to_string(),
                        backup_file: file_name,
                        timestamp_utc: now,
                        bytes: 0,
                        undoable: true,
                        reg_key: Some(reg_full.to_string()),
                        ..UndoEntry::default()
                    })
                    .map_err(|e| format!("failed to record undo entry: {}", e))?;
                Ok(0)
            }
            CleanAction::RegValue => {
                let reg_full = item.reg_full_name.as_deref().unwrap_or("").trim();
                let val_name = item.value_name.as_deref().unwrap_or("").trim();
                if !is_reg_value_guard_safe(reg_full, val_name) {
                    return Err(format!(
                        "registry value blocked by safety guard: {}\\{}",
                        reg_full, val_name
                    ));
                }
                let backup_path = export_reg_key(reg_full, journal.session_dir(), "Run_backup")?;
                let (hive, subkey) = split_full_reg_key(reg_full)?;
                let key = hive
                    .open_subkey_with_flags(&subkey, KEY_READ | KEY_WRITE)
                    .map_err(|e| format!("failed to open registry key '{}': {}", reg_full, e))?;
                let raw = key
                    .get_raw_value(val_name)
                    .map_err(|e| format!("failed to read registry value '{}': {}", val_name, e))?;
                let type_str = reg_type_to_str(raw.vtype)?;
                let encoded = encode_reg_bytes_to_json(type_str, &raw.bytes)?;

                key.delete_value(val_name)
                    .map_err(|e| format!("failed to delete registry value '{}': {}", val_name, e))?;

                let file_name = backup_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string());
                journal
                    .record_entry(UndoEntry {
                        kind: "regvalue".to_string(),
                        original_path: format!(r"{}\{}", reg_full, val_name),
                        backup_file: file_name,
                        timestamp_utc: now,
                        bytes: 0,
                        undoable: true,
                        reg_key: Some(reg_full.to_string()),
                        reg_value_name: Some(val_name.to_string()),
                        reg_value_type: Some(encoded.value_type),
                        reg_value_data: Some(encoded.value_data),
                        ..UndoEntry::default()
                    })
                    .map_err(|e| format!("failed to record undo entry: {}", e))?;
                Ok(0)
            }
            CleanAction::Service => {
                let svc_name = item.service_name.as_deref().unwrap_or("").trim();
                let reg_full = item.reg_full_name.as_deref().unwrap_or("").trim();
                if svc_name.is_empty() || !is_reg_key_guard_safe(reg_full) {
                    return Err(format!(
                        "service blocked by safety guard: '{}' ({})",
                        svc_name, reg_full
                    ));
                }
                if !self.is_elevated() {
                    return Err("removing a service requires administrator privileges".to_string());
                }
                let backup_path = export_reg_key(
                    reg_full,
                    journal.session_dir(),
                    &format!("Service_{}", svc_name),
                )?;
                let was_running = is_service_running(svc_name);
                if was_running {
                    let _ = Command::new("sc.exe")
                        .args(["stop", svc_name])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                }
                let output = Command::new("sc.exe")
                    .args(["delete", svc_name])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to run sc.exe delete: {}", e))?;
                if !output.status.success() {
                    if was_running {
                        let _ = Command::new("sc.exe")
                            .args(["start", svc_name])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                    }
                    return Err(format!(
                        "sc.exe delete failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                let file_name = backup_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string());
                journal
                    .record_entry(UndoEntry {
                        kind: "regkey".to_string(),
                        original_path: reg_full.to_string(),
                        backup_file: file_name,
                        timestamp_utc: now,
                        bytes: 0,
                        undoable: true,
                        reg_key: Some(reg_full.to_string()),
                        ..UndoEntry::default()
                    })
                    .map_err(|e| format!("failed to record undo entry: {}", e))?;
                Ok(0)
            }
            CleanAction::Task => {
                let task_name = item.task_name.as_deref().unwrap_or("").trim();
                let task_path = item.task_path.as_deref().unwrap_or(r"\").trim();
                if task_name.is_empty()
                    || task_path.to_ascii_lowercase().starts_with(r"\microsoft\")
                {
                    return Err(format!(
                        "scheduled task blocked by safety guard: {}{}",
                        task_path, task_name
                    ));
                }
                let full_tn = normalize_task_full_name(task_path, task_name);
                let query = Command::new("schtasks.exe")
                    .args(["/Query", "/TN", &full_tn, "/XML"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to query scheduled task: {}", e))?;
                if !query.status.success() || query.stdout.is_empty() {
                    return Err(format!(
                        "failed to export scheduled task XML backup for '{}'; refusing to delete",
                        full_tn
                    ));
                }
                let xml_path = unique_backup_path(
                    journal.session_dir(),
                    &format!("Task_{}", full_tn),
                    "xml",
                );
                fs::write(&xml_path, &query.stdout)
                    .map_err(|e| format!("failed to write task XML backup: {}", e))?;

                let del = Command::new("schtasks.exe")
                    .args(["/Delete", "/TN", &full_tn, "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to delete scheduled task: {}", e))?;
                if !del.status.success() {
                    return Err(format!(
                        "schtasks.exe /Delete failed ({}): {}",
                        del.status,
                        String::from_utf8_lossy(&del.stderr).trim()
                    ));
                }

                let file_name = xml_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string());
                journal
                    .record_entry(UndoEntry {
                        kind: "task".to_string(),
                        original_path: full_tn,
                        backup_file: file_name,
                        timestamp_utc: now,
                        bytes: 0,
                        undoable: true,
                        task_name: Some(task_name.to_string()),
                        task_path: Some(task_path.to_string()),
                        ..UndoEntry::default()
                    })
                    .map_err(|e| format!("failed to record undo entry: {}", e))?;
                Ok(0)
            }
            CleanAction::RecycleBin => self.clear_recycle_bin(),
            CleanAction::DeliveryOpt => {
                let res = self.run_system_action(SystemActionKind::DeliveryOptimization)?;
                Ok(res.freed_bytes)
            }
            CleanAction::WinSxS => {
                let res = self.run_system_action(SystemActionKind::WinSxSCleanup)?;
                Ok(res.freed_bytes)
            }
            other => Err(format!(
                "action {:?} is not handled by WindowsAdapter::backup_and_remove_item",
                other
            )),
        }
    }

    fn restore_undo_entry(&self, entry: &UndoEntry, session_dir: &Path) -> Result<(), String> {
        match entry.kind.as_str() {
            "recycled" => self.restore_from_trash(Path::new(&entry.original_path)),
            "regkey" => {
                let file_name = entry
                    .backup_file
                    .as_deref()
                    .ok_or_else(|| "missing .reg backup filename".to_string())?;
                import_reg_file(&session_dir.join(file_name))
            }
            "regvalue" => {
                if let (Some(reg_key), Some(val_name), Some(val_type), Some(val_data)) = (
                    entry.reg_key.as_deref(),
                    entry.reg_value_name.as_deref(),
                    entry.reg_value_type.as_deref(),
                    entry.reg_value_data.as_ref(),
                ) {
                    let (hive, subkey) = split_full_reg_key(reg_key)?;
                    let (key, _) = hive
                        .create_subkey(&subkey)
                        .map_err(|e| format!("failed to open/create '{}': {}", reg_key, e))?;
                    let vtype = str_to_reg_type(val_type)?;
                    let bytes = decode_reg_json_to_bytes(val_type, val_data)?;
                    key.set_raw_value(
                        val_name,
                        &RegValue {
                            bytes: bytes.into(),
                            vtype,
                        },
                    )
                        .map_err(|e| format!("failed to restore value '{}': {}", val_name, e))?;
                    return Ok(());
                }
                // Legacy fallback: import full Run key backup if typed value fields are absent.
                let file_name = entry
                    .backup_file
                    .as_deref()
                    .ok_or_else(|| "missing .reg backup filename for regvalue".to_string())?;
                import_reg_file(&session_dir.join(file_name))
            }
            "task" => {
                let file_name = entry
                    .backup_file
                    .as_deref()
                    .ok_or_else(|| "missing task XML backup filename".to_string())?;
                let xml_path = session_dir.join(file_name);
                if !xml_path.is_file() {
                    return Err(format!("task XML backup not found: {}", xml_path.display()));
                }
                let task_name = entry.task_name.as_deref().unwrap_or("");
                let task_path = entry.task_path.as_deref().unwrap_or(r"\");
                let full_tn = if !task_name.is_empty() {
                    normalize_task_full_name(task_path, task_name)
                } else {
                    entry.original_path.clone()
                };
                let output = Command::new("schtasks.exe")
                    .args([
                        "/Create",
                        "/TN",
                        &full_tn,
                        "/XML",
                        &xml_path.to_string_lossy(),
                        "/F",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("failed to run schtasks.exe /Create: {}", e))?;
                if !output.status.success() {
                    return Err(format!(
                        "schtasks.exe /Create failed ({}): {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                Ok(())
            }
            other => Err(format!("unsupported undo entry kind: {}", other)),
        }
    }
}

fn app_richness_score(app: &InstalledApp) -> u8 {
    let mut score = 0u8;
    if app.install_location.as_ref().is_some_and(|s| !s.is_empty()) {
        score += 4;
    }
    if app.uninstall_command.as_ref().is_some_and(|s| !s.is_empty()) {
        score += 2;
    }
    if app.version.as_ref().is_some_and(|s| !s.is_empty()) {
        score += 1;
    }
    if app.estimated_bytes > 0 {
        score += 1;
    }
    score
}

fn is_windows_protected_app(
    rec: &UninstallEntryRecord,
    install_location: Option<&str>,
    ctx: &TokenContext,
) -> bool {
    let lower_name = rec.display_name.to_ascii_lowercase();
    if lower_name == "clearspace" {
        return true;
    }
    if let Some(loc) = install_location {
        let p = Path::new(loc);
        if is_kernel_protected(p) || !is_path_guard_safe(p, Some(ctx)) {
            return true;
        }
        if let Some(ref self_dir) = ctx.app_self_dir {
            let loc_l = loc.trim_end_matches('\\').to_ascii_lowercase();
            let self_l = self_dir.trim_end_matches('\\').to_ascii_lowercase();
            if !self_l.is_empty()
                && (self_l == loc_l || self_l.starts_with(&format!(r"{}\", loc_l)))
            {
                return true;
            }
        }
    }
    false
}

fn collect_installed_apps_and_links(
    adapter: &WindowsAdapter,
) -> (Vec<InstalledApp>, Vec<(String, String, String)>) {
    let ctx = adapter.build_token_context(None);
    let raw_records = collect_uninstall_records(adapter);
    let running_paths: Vec<String> = adapter
        .running_process_paths()
        .into_iter()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();

    let mut parent_links = Vec::new();
    let mut dedup_map: std::collections::HashMap<String, InstalledApp> =
        std::collections::HashMap::new();

    for rec in raw_records {
        let expanded_rec = UninstallEntryRecord {
            display_name: rec.display_name.clone(),
            display_version: rec.display_version.clone(),
            uninstall_string: adapter.expand_env(&rec.uninstall_string),
            quiet_uninstall_string: adapter.expand_env(&rec.quiet_uninstall_string),
            install_location: adapter.expand_env(&rec.install_location),
            install_date: rec.install_date.clone(),
            display_icon: adapter.expand_env(&rec.display_icon),
            publisher: rec.publisher.clone(),
            estimated_size_kb: rec.estimated_size_kb,
            parent_key_name: rec.parent_key_name.clone(),
            parent_display_name: rec.parent_display_name.clone(),
            system_component: rec.system_component,
            is_msi: rec.is_msi,
            reg_full_name: rec.reg_full_name.clone(),
        };

        let install_location = infer_install_dir(
            &expanded_rec,
            &path_exists_no_unc,
            &dir_exists_no_unc,
            &ctx,
        );
        let is_running = install_location
            .as_deref()
            .is_some_and(|dir| has_live_prefix(dir, &running_paths));
        let is_sys = expanded_rec.system_component
            || is_systemish_name(&expanded_rec.display_name)
                && expanded_rec
                    .publisher
                    .to_ascii_lowercase()
                    .contains("microsoft");
        let is_protected =
            is_windows_protected_app(&expanded_rec, install_location.as_deref(), &ctx);

        let app = InstalledApp {
            id: expanded_rec.reg_full_name.clone(),
            name: expanded_rec.display_name.clone(),
            identifier: None,
            publisher: if expanded_rec.publisher.trim().is_empty() {
                None
            } else {
                Some(expanded_rec.publisher.trim().to_string())
            },
            version: if expanded_rec.display_version.trim().is_empty() {
                None
            } else {
                Some(expanded_rec.display_version.trim().to_string())
            },
            install_location: install_location.clone(),
            uninstall_command: if expanded_rec.uninstall_string.trim().is_empty() {
                None
            } else {
                Some(expanded_rec.uninstall_string.trim().to_string())
            },
            quiet_uninstall_command: if expanded_rec.quiet_uninstall_string.trim().is_empty() {
                None
            } else {
                Some(expanded_rec.quiet_uninstall_string.trim().to_string())
            },
            install_date: if expanded_rec.install_date.trim().is_empty() {
                None
            } else {
                Some(expanded_rec.install_date.trim().to_string())
            },
            estimated_bytes: expanded_rec.estimated_size_kb.saturating_mul(1024),
            registry_key: Some(expanded_rec.reg_full_name.clone()),
            is_system_component: is_sys,
            is_protected,
            is_running,
            source: "UninstallRegistry".to_string(),
        };

        if !expanded_rec.parent_key_name.trim().is_empty()
            || !expanded_rec.parent_display_name.trim().is_empty()
        {
            parent_links.push((
                app.id.clone(),
                expanded_rec.parent_key_name.clone(),
                expanded_rec.parent_display_name.clone(),
            ));
        }

        let dedup_key = format!(
            "{}|{}",
            app.name.trim().to_ascii_lowercase(),
            app.install_location
                .as_deref()
                .unwrap_or("")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        );
        match dedup_map.get(&dedup_key) {
            Some(existing) if app_richness_score(existing) >= app_richness_score(&app) => {}
            _ => {
                dedup_map.insert(dedup_key, app);
            }
        }
    }

    let mut apps: Vec<InstalledApp> = dedup_map.into_values().collect();
    apps.sort_by_key(|a| a.name.to_ascii_lowercase());
    (apps, parent_links)
}

fn collect_shortcut_entries(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    profile: &crate::win_logic::AppMatchProfile,
    ctx: &TokenContext,
    seen_paths: &mut HashSet<String>,
    blocked_items: &mut Vec<String>,
    out: &mut Vec<(PathBuf, bool, u64, String)>,
) {
    if depth > max_depth || !matches!(is_symlink_or_reparse(dir), Ok(false)) || !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_metadata_reparse(&meta) {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if meta.is_dir() {
            let full_str = p.to_string_lossy().to_string();
            if depth >= 1 && profile.matches_exact_name(&fname) {
                if is_kernel_protected(&p) || !is_path_guard_safe(&p, Some(ctx)) {
                    blocked_items.push(full_str);
                } else if seen_paths.insert(full_str.to_ascii_lowercase()) {
                    let tr = tree_operation(&p, &TreeOpOptions::default(), Some(ctx));
                    out.push((
                        p,
                        true,
                        tr.bytes,
                        format!("Start Menu folder matches app name: {}", fname),
                    ));
                }
                continue;
            }
            collect_shortcut_entries(
                &p,
                depth + 1,
                max_depth,
                profile,
                ctx,
                seen_paths,
                blocked_items,
                out,
            );
            continue;
        }
        if !meta.is_file() || !fname.to_ascii_lowercase().ends_with(".lnk") {
            continue;
        }
        let stem = fname[..fname.len() - 4].to_string();
        let target_hit = fs::read(&p)
            .ok()
            .is_some_and(|bytes| lnk_bytes_reference_any_dir(&bytes, &profile.install_dirs_lower));
        let name_hit = profile.matches_exact_name(&stem);
        if !target_hit && !name_hit {
            continue;
        }
        let full_str = p.to_string_lossy().to_string();
        if is_kernel_protected(&p) || !is_path_guard_safe(&p, Some(ctx)) {
            blocked_items.push(full_str);
            continue;
        }
        if seen_paths.insert(full_str.to_ascii_lowercase()) {
            let ev = if target_hit {
                "Shortcut target points inside app install directory".to_string()
            } else {
                format!("Shortcut name matches app: {}", stem)
            };
            out.push((p, false, meta.len(), ev));
        }
    }
}

fn action_sort_rank(action: CleanAction) -> u8 {
    match action {
        CleanAction::Service => 0,
        CleanAction::Task => 1,
        CleanAction::RegValue => 2,
        CleanAction::RegKey => 3,
        CleanAction::File => 4,
        CleanAction::Folder => 5,
        _ => 6,
    }
}

fn scan_windows_app_artifacts(
    adapter: &WindowsAdapter,
    target: &InstalledApp,
    include_bundled: bool,
    selected_bundled_ids: &[String],
) -> AppArtifactScanResult {
    let start = std::time::Instant::now();
    let ctx = adapter.build_token_context(None);
    let (all_apps, parent_links) = collect_installed_apps_and_links(adapter);

    // Prefer the richest live record when target comes from UI cache.
    let resolved_target = all_apps
        .iter()
        .find(|a| !target.id.is_empty() && a.id.eq_ignore_ascii_case(&target.id))
        .unwrap_or(target);

    let bundled_apps = find_bundled_windows_apps(resolved_target, &all_apps, &parent_links);

    let mut active_targets: Vec<&InstalledApp> = vec![resolved_target];
    if include_bundled {
        let sel_set: HashSet<String> = selected_bundled_ids
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        for b in &bundled_apps {
            let pick = if sel_set.is_empty() {
                b.high_confidence
            } else {
                sel_set.contains(&b.app.id.to_ascii_lowercase())
            };
            if pick {
                if let Some(found) = all_apps
                    .iter()
                    .find(|a| a.id.eq_ignore_ascii_case(&b.app.id))
                {
                    active_targets.push(found);
                }
            }
        }
    }

    let active_ids: HashSet<String> = active_targets
        .iter()
        .map(|a| a.id.to_ascii_lowercase())
        .collect();
    let unrelated_apps: Vec<&InstalledApp> = all_apps
        .iter()
        .filter(|a| !active_ids.contains(&a.id.to_ascii_lowercase()))
        .collect();
    let profile = build_app_match_tokens(&active_targets, &unrelated_apps);

    // Detect running processes belonging to the target app(s).
    let mut running_processes = Vec::new();
    for proc_path in adapter.running_process_paths() {
        let p_str = proc_path.to_string_lossy().to_string();
        let dir_hit = profile.path_under_install_dirs(&p_str);
        let stem_hit = proc_path
            .file_stem()
            .is_some_and(|s| profile.exe_stems.contains(&s.to_string_lossy().to_ascii_lowercase()));
        if dir_hit || stem_hit {
            if let Some(name) = proc_path.file_name() {
                let n = name.to_string_lossy().to_string();
                if !running_processes.contains(&n) {
                    running_processes.push(n);
                }
            }
        }
    }

    let mut items: Vec<ScanItem> = Vec::new();
    let mut recommended_ids: Vec<String> = Vec::new();
    let mut blocked_items: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut seen_reg_keys: HashSet<String> = HashSet::new();

    let target_is_protected = active_targets
        .iter()
        .any(|a| a.is_protected || a.is_system_component);

    // Helper closure for recommending actionable high-confidence non-protected items
    let maybe_recommend = |id: &str,
                           ev_kind: EvidenceKind,
                           rec_ids: &mut Vec<String>| {
        if !target_is_protected
            && matches!(ev_kind, EvidenceKind::PathLinked | EvidenceKind::DeadPath)
        {
            rec_ids.push(id.to_string());
        }
    };

    // 1. Install directories
    for app in &active_targets {
        let Some(ref loc) = app.install_location else {
            continue;
        };
        let p = Path::new(loc);
        if !p.exists() || !matches!(is_symlink_or_reparse(p), Ok(false)) {
            continue;
        }
        if is_kernel_protected(p) || !is_path_guard_safe(p, Some(&ctx)) {
            blocked_items.push(loc.clone());
            continue;
        }
        if !seen_paths.insert(loc.to_ascii_lowercase()) {
            continue;
        }
        let tr = tree_operation(p, &TreeOpOptions::default(), Some(&ctx));
        let (age_days, last_write_ticks) = dir_age_days_top_level(p);
        let loc_lower = loc.to_ascii_lowercase();
        let needs_admin = loc_lower.contains(r"\program files")
            || loc_lower.contains(r"\programdata\");
        let id = format!("app_dir:{}", loc_lower);
        maybe_recommend(&id, EvidenceKind::PathLinked, &mut recommended_ids);
        items.push(ScanItem {
            id,
            app: app.name.clone(),
            category: "InstallDir".to_string(),
            group_key: format!("app:{}", app.id),
            desc: format!("Install directory: {}", app.name),
            path: loc.clone(),
            bytes: tr.bytes,
            files: tr.files,
            age_days,
            last_write_ticks,
            needs_admin,
            evidence_kind: EvidenceKind::PathLinked,
            evidence: "Registered installation directory".to_string(),
            impact: "Moves the installation folder to Recycle Bin (restorable).".to_string(),
            action: CleanAction::Folder,
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Residue,
            under_program_files: loc_lower.contains(r"\program files"),
            live_refs: !running_processes.is_empty(),
            ..ScanItem::default()
        });
    }

    // 2. AppData / ProgramData / Programs / Temp (1-level and 2-level Vendor\Product)
    let appdata_roots: Vec<(Option<&str>, bool)> = vec![
        (ctx.local.as_deref(), false),
        (ctx.roaming.as_deref(), false),
        (ctx.program_data.as_deref(), true),
        (ctx.temp.as_deref(), false),
    ];
    let mut scan_roots: Vec<(PathBuf, bool)> = Vec::new();
    let mut seen_roots = HashSet::new();
    for (opt, admin) in appdata_roots {
        if let Some(s) = opt {
            if seen_roots.insert(s.to_ascii_lowercase()) {
                scan_roots.push((PathBuf::from(s), admin));
            }
        }
    }
    if let Some(ref local) = ctx.local {
        let progs = PathBuf::from(local).join("Programs");
        let key = progs.to_string_lossy().to_ascii_lowercase();
        if progs.is_dir() && seen_roots.insert(key) {
            scan_roots.push((progs, false));
        }
    }

    let mut matched_data_dirs: Vec<(PathBuf, bool, String)> = Vec::new();
    for (root, needs_admin) in scan_roots {
        for (leaf, dir_path) in list_top_non_reparse_dirs(&root) {
            let full_str = dir_path.to_string_lossy().to_string();
            let full_l = full_str.to_ascii_lowercase();
            if seen_paths.contains(&full_l) {
                continue;
            }
            if profile.matches_exact_name(&leaf) {
                if is_kernel_protected(&dir_path) || !is_path_guard_safe(&dir_path, Some(&ctx)) {
                    blocked_items.push(full_str);
                    continue;
                }
                if seen_paths.insert(full_l) {
                    matched_data_dirs.push((
                        dir_path,
                        needs_admin,
                        format!("Folder name matches target app: {}", leaf),
                    ));
                }
                continue;
            }
            // Check 2-level Vendor\Product folders without recursing into protected chat roots
            if is_kernel_protected(&dir_path) || is_name_protected(&leaf) {
                continue;
            }
            for (child_leaf, child_path) in list_top_non_reparse_dirs(&dir_path) {
                if !profile.matches_vendor_product(&leaf, &child_leaf) {
                    continue;
                }
                let c_str = child_path.to_string_lossy().to_string();
                let c_l = c_str.to_ascii_lowercase();
                if seen_paths.contains(&c_l) {
                    continue;
                }
                if is_kernel_protected(&child_path) || !is_path_guard_safe(&child_path, Some(&ctx))
                {
                    blocked_items.push(c_str);
                    continue;
                }
                if seen_paths.insert(c_l) {
                    matched_data_dirs.push((
                        child_path,
                        needs_admin,
                        format!("Subfolder matches target app: {}\\{}", leaf, child_leaf),
                    ));
                }
            }
        }
    }

    for (dir_path, needs_admin, mut evidence) in matched_data_dirs {
        let tr = tree_operation(&dir_path, &TreeOpOptions::default(), Some(&ctx));
        if tr.files == 0 && tr.bytes == 0 {
            continue;
        }
        let (age_days, last_write_ticks) = dir_age_days_top_level(&dir_path);
        let content = inspect_folder_content(&dir_path, DEFAULT_CONTENT_SAMPLE_LIMIT);
        let mut ev_kind = EvidenceKind::NameOnly;
        if content.has_user_data {
            ev_kind = EvidenceKind::UserData;
            evidence.push_str(&format!(
                " [Content Alert: user files detected, e.g. {}]",
                content.first_user_ext
            ));
        }
        let full_str = dir_path.to_string_lossy().to_string();
        let leaf = dir_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| full_str.clone());
        let id = format!("app_data:{}", full_str.to_ascii_lowercase());
        // NameOnly AppData folders and UserData folders stay unchecked unless user opts in.
        items.push(ScanItem {
            id,
            app: resolved_target.name.clone(),
            category: "AppData".to_string(),
            group_key: format!("app:{}", resolved_target.id),
            desc: format!("App data/cache folder: {}", leaf),
            path: full_str,
            bytes: tr.bytes,
            files: tr.files,
            age_days,
            last_write_ticks,
            needs_admin,
            evidence_kind: ev_kind,
            evidence,
            impact: "Moves this data/cache folder to Recycle Bin (restorable).".to_string(),
            action: CleanAction::Folder,
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Residue,
            ..ScanItem::default()
        });
    }

    // 3. Shortcuts (User/Public Desktop & Start Menu Programs)
    let mut shortcut_roots = Vec::new();
    if let Some(ref prof) = ctx.profile {
        shortcut_roots.push((PathBuf::from(prof).join("Desktop"), false));
    }
    if let Some(ref roaming) = ctx.roaming {
        shortcut_roots.push((
            PathBuf::from(roaming).join(r"Microsoft\Windows\Start Menu\Programs"),
            false,
        ));
    }
    if let Ok(pub_dir) = std::env::var("PUBLIC") {
        shortcut_roots.push((PathBuf::from(pub_dir).join("Desktop"), true));
    }
    if let Some(ref pd) = ctx.program_data {
        shortcut_roots.push((
            PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"),
            true,
        ));
    }

    let mut shortcut_hits = Vec::new();
    for (root, needs_admin) in shortcut_roots {
        let mut local_hits = Vec::new();
        collect_shortcut_entries(
            &root,
            0,
            3,
            &profile,
            &ctx,
            &mut seen_paths,
            &mut blocked_items,
            &mut local_hits,
        );
        for (p, is_dir, bytes, ev) in local_hits {
            shortcut_hits.push((p, is_dir, bytes, needs_admin, ev));
        }
    }
    for (p, is_dir, bytes, needs_admin, ev) in shortcut_hits {
        let full_str = p.to_string_lossy().to_string();
        let leaf = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| full_str.clone());
        let ev_kind = if ev.contains("install directory") {
            EvidenceKind::PathLinked
        } else {
            EvidenceKind::NameOnly
        };
        let id = format!("app_lnk:{}", full_str.to_ascii_lowercase());
        maybe_recommend(&id, ev_kind, &mut recommended_ids);
        items.push(ScanItem {
            id,
            app: resolved_target.name.clone(),
            category: "Shortcut".to_string(),
            group_key: format!("app:{}", resolved_target.id),
            desc: format!("Shortcut: {}", leaf),
            path: full_str,
            bytes,
            files: 1,
            needs_admin,
            evidence_kind: ev_kind,
            evidence: ev,
            impact: "Moves this shortcut to Recycle Bin (restorable).".to_string(),
            action: if is_dir {
                CleanAction::Folder
            } else {
                CleanAction::File
            },
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Residue,
            ..ScanItem::default()
        });
    }

    // 4a. Uninstall registry entries for active targets
    for app in &active_targets {
        let Some(ref reg_full) = app.registry_key else {
            continue;
        };
        if !seen_reg_keys.insert(reg_full.to_ascii_lowercase()) {
            continue;
        }
        if !is_reg_key_guard_safe(reg_full) {
            blocked_items.push(reg_full.clone());
            continue;
        }
        let is_lm = reg_full
            .to_ascii_uppercase()
            .starts_with("HKEY_LOCAL_MACHINE\\");
        let id = format!("app_unin:{}", reg_full.to_ascii_lowercase());
        maybe_recommend(&id, EvidenceKind::PathLinked, &mut recommended_ids);
        items.push(ScanItem {
            id,
            app: app.name.clone(),
            category: "UninstallEntry".to_string(),
            group_key: format!("app:{}", app.id),
            desc: format!("Uninstall registry key: {}", app.name),
            path: reg_full.clone(),
            needs_admin: is_lm,
            evidence_kind: EvidenceKind::PathLinked,
            evidence: "App registration entry in Windows Uninstall list".to_string(),
            impact: "Exports a .reg backup before removing this uninstall entry.".to_string(),
            action: CleanAction::RegKey,
            tier: CleanTier::PromptCard,
            engine: ScanEngine::Residue,
            reg_full_name: Some(reg_full.clone()),
            ..ScanItem::default()
        });
    }

    // 4b. App Paths registry keys pointing inside target install dirs
    let mut app_path_roots: Vec<(RegKey, String, String, bool)> = vec![
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_string(),
            true,
        ),
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"
                .to_string(),
            true,
        ),
    ];
    if let Some((user_hive, user_name)) = adapter.effective_user_hive() {
        app_path_roots.push((
            user_hive,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths".to_string(),
            format!(
                r"{}\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                user_name
            ),
            false,
        ));
    }
    for (hive, sub, full_root, needs_admin) in app_path_roots {
        let Ok(root) = hive.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        for key_name in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let val = adapter.expand_env(&read_reg_string(&k, ""));
            let cleaned = val.trim().trim_matches('"');
            if !is_abs_windows_path(cleaned) || !profile.path_under_install_dirs(cleaned) {
                continue;
            }
            let full_key = format!(r"{}\{}", full_root, key_name);
            if !seen_reg_keys.insert(full_key.to_ascii_lowercase()) {
                continue;
            }
            if !is_reg_key_guard_safe(&full_key) {
                blocked_items.push(full_key);
                continue;
            }
            let id = format!("app_regpath:{}", full_key.to_ascii_lowercase());
            maybe_recommend(&id, EvidenceKind::PathLinked, &mut recommended_ids);
            items.push(ScanItem {
                id,
                app: resolved_target.name.clone(),
                category: "Registry".to_string(),
                group_key: format!("app:{}", resolved_target.id),
                desc: format!("App Paths registration: {}", key_name),
                path: full_key.clone(),
                needs_admin,
                evidence_kind: EvidenceKind::PathLinked,
                evidence: format!("Points to {}", cleaned),
                impact: "Exports a .reg backup before removing.".to_string(),
                action: CleanAction::RegKey,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                reg_full_name: Some(full_key),
                ..ScanItem::default()
            });
        }
    }

    // 4c. Software registry keys (4+-segment safe deletion; 3-segment exact keys informational only)
    let mut sw_roots: Vec<(RegKey, String, String, bool)> = vec![
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            "SOFTWARE".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE".to_string(),
            true,
        ),
        (
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\WOW6432Node".to_string(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node".to_string(),
            true,
        ),
    ];
    if let Some((user_hive, user_name)) = adapter.effective_user_hive() {
        sw_roots.push((
            user_hive,
            "SOFTWARE".to_string(),
            format!(r"{}\SOFTWARE", user_name),
            false,
        ));
    }
    for (hive, sub, full_root, needs_admin) in sw_roots {
        let Ok(root) = hive.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        for vendor in root.enum_keys().flatten() {
            let v_lower = vendor.to_ascii_lowercase();
            if matches!(
                v_lower.as_str(),
                "microsoft" | "windows" | "classes" | "policies" | "wow6432node" | "clients"
            ) {
                continue;
            }
            let full_vendor = format!(r"{}\{}", full_root, vendor);
            if profile.matches_exact_name(&vendor) {
                let mut found_child = false;
                if let Ok(vk) = root.open_subkey_with_flags(&vendor, KEY_READ) {
                    for child in vk.enum_keys().flatten() {
                        found_child = true;
                        let full_child = format!(r"{}\{}", full_vendor, child);
                        if !seen_reg_keys.insert(full_child.to_ascii_lowercase()) {
                            continue;
                        }
                        if is_reg_key_guard_safe(&full_child) {
                            items.push(ScanItem {
                                id: format!("app_reg:{}", full_child.to_ascii_lowercase()),
                                app: resolved_target.name.clone(),
                                category: "Registry".to_string(),
                                group_key: format!("app:{}", resolved_target.id),
                                desc: format!(r"Software key: {}\{}", vendor, child),
                                path: full_child.clone(),
                                needs_admin,
                                evidence_kind: EvidenceKind::NameOnly,
                                evidence: format!(
                                    "Subkey under matching vendor/app key '{}'",
                                    vendor
                                ),
                                impact: "Exports a .reg backup before removing.".to_string(),
                                action: CleanAction::RegKey,
                                tier: CleanTier::PromptCard,
                                engine: ScanEngine::Residue,
                                reg_full_name: Some(full_child),
                                ..ScanItem::default()
                            });
                        }
                    }
                }
                if is_reg_key_guard_safe(&full_vendor) {
                    if seen_reg_keys.insert(full_vendor.to_ascii_lowercase()) {
                        items.push(ScanItem {
                            id: format!("app_reg:{}", full_vendor.to_ascii_lowercase()),
                            app: resolved_target.name.clone(),
                            category: "Registry".to_string(),
                            group_key: format!("app:{}", resolved_target.id),
                            desc: format!("Software key: {}", vendor),
                            path: full_vendor.clone(),
                            needs_admin,
                            evidence_kind: EvidenceKind::NameOnly,
                            evidence: "Matches target app name".to_string(),
                            impact: "Exports a .reg backup before removing.".to_string(),
                            action: CleanAction::RegKey,
                            tier: CleanTier::PromptCard,
                            engine: ScanEngine::Residue,
                            reg_full_name: Some(full_vendor),
                            ..ScanItem::default()
                        });
                    }
                } else if !found_child && seen_reg_keys.insert(full_vendor.to_ascii_lowercase()) {
                    // 3-segment trunk protection: report info-only so user knows it exists
                    items.push(ScanItem {
                        id: format!("app_reg_info:{}", full_vendor.to_ascii_lowercase()),
                        app: resolved_target.name.clone(),
                        category: "Registry".to_string(),
                        group_key: format!("app:{}", resolved_target.id),
                        desc: format!("Protected shallow key: {}", vendor),
                        path: full_vendor,
                        needs_admin,
                        evidence_kind: EvidenceKind::System,
                        evidence: "3-segment Software key kept read-only by kernel trunk guard."
                            .to_string(),
                        impact: "Informational only — ClearSpace requires >= 4 segments for registry deletion.".to_string(),
                        action: CleanAction::None,
                        tier: CleanTier::Never,
                        engine: ScanEngine::Residue,
                        ..ScanItem::default()
                    });
                }
                continue;
            }
            // Check 2nd level (Vendor\Product)
            if let Ok(vk) = root.open_subkey_with_flags(&vendor, KEY_READ) {
                for product in vk.enum_keys().flatten() {
                    if !profile.matches_vendor_product(&vendor, &product) {
                        continue;
                    }
                    let full_prod = format!(r"{}\{}", full_vendor, product);
                    if !seen_reg_keys.insert(full_prod.to_ascii_lowercase()) {
                        continue;
                    }
                    if is_reg_key_guard_safe(&full_prod) {
                        items.push(ScanItem {
                            id: format!("app_reg:{}", full_prod.to_ascii_lowercase()),
                            app: resolved_target.name.clone(),
                            category: "Registry".to_string(),
                            group_key: format!("app:{}", resolved_target.id),
                            desc: format!(r"Software key: {}\{}", vendor, product),
                            path: full_prod.clone(),
                            needs_admin,
                            evidence_kind: EvidenceKind::NameOnly,
                            evidence: format!("Product key matches target app: {}", product),
                            impact: "Exports a .reg backup before removing.".to_string(),
                            action: CleanAction::RegKey,
                            tier: CleanTier::PromptCard,
                            engine: ScanEngine::Residue,
                            reg_full_name: Some(full_prod),
                            ..ScanItem::default()
                        });
                    }
                }
            }
        }
    }

    // 5. Startup Run / RunOnce values
    let mut run_keys: Vec<(RegKey, String, String)> = Vec::new();
    for leaf in ["Run", "RunOnce"] {
        if let Some((user_hive, user_name)) = adapter.effective_user_hive() {
            run_keys.push((
                user_hive,
                format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\{}", leaf),
                format!(r"{}\SOFTWARE\Microsoft\Windows\CurrentVersion\{}", user_name, leaf),
            ));
        }
    }
    for leaf in ["Run", "RunOnce"] {
        run_keys.push((
            RegKey::predef(HKEY_LOCAL_MACHINE),
            format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\{}", leaf),
            format!(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\{}", leaf),
        ));
        run_keys.push((
            RegKey::predef(HKEY_LOCAL_MACHINE),
            format!(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\{}", leaf),
            format!(
                r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\{}",
                leaf
            ),
        ));
    }
    for (hive, sub, full_name) in run_keys {
        let Ok(k) = hive.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        let is_lm = full_name.starts_with("HKEY_LOCAL_MACHINE");
        for (val_name, raw_val) in k.enum_values().flatten() {
            if val_name.trim().is_empty() {
                continue;
            }
            let data_str = match raw_val.vtype {
                RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
                    encode_reg_bytes_to_json(
                        reg_type_to_str(raw_val.vtype).unwrap_or("REG_SZ"),
                        &raw_val.bytes,
                    )
                    .ok()
                    .and_then(|ev| ev.value_data.as_str().map(str::to_string))
                    .unwrap_or_default()
                }
                _ => continue,
            };
            let expanded = adapter.expand_env(&data_str);
            let exe = extract_cmd_exe_path(&expanded, &path_exists_no_unc);
            let path_hit = !exe.is_empty() && profile.path_under_install_dirs(&exe);
            let name_hit = profile.matches_exact_name(&val_name);
            if !path_hit && !name_hit {
                continue;
            }
            if !is_reg_value_guard_safe(&full_name, &val_name) {
                blocked_items.push(format!(r"{}\{}", full_name, val_name));
                continue;
            }
            let ev_kind = if path_hit {
                EvidenceKind::PathLinked
            } else {
                EvidenceKind::NameOnly
            };
            let id = format!("app_run:{}:{}", full_name, val_name);
            maybe_recommend(&id, ev_kind, &mut recommended_ids);
            items.push(ScanItem {
                id,
                app: resolved_target.name.clone(),
                category: "Startup".to_string(),
                group_key: format!("app:{}", resolved_target.id),
                desc: format!("Startup entry: {}", val_name),
                path: data_str,
                needs_admin: is_lm,
                evidence_kind: ev_kind,
                evidence: if path_hit {
                    format!("Points inside install directory: {}", exe)
                } else {
                    format!("Startup value name matches app: {}", val_name)
                },
                impact: "Backs up the Run key and records typed value data before removing."
                    .to_string(),
                action: CleanAction::RegValue,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                reg_full_name: Some(full_name.clone()),
                value_name: Some(val_name),
                ..ScanItem::default()
            });
        }
    }

    // 6. Services pointing inside target install dirs
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(svc_root) =
        hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
    {
        for svc_name in svc_root.enum_keys().flatten() {
            let Ok(svc_key) = svc_root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                continue;
            };
            let image_path = adapter.expand_env(&read_reg_string(&svc_key, "ImagePath"));
            let Some(exe) = parse_service_image_path(&image_path, &sys_root, &path_exists_no_unc)
            else {
                continue;
            };
            if !profile.path_under_install_dirs(&exe) {
                continue;
            }
            let reg_full =
                format!(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{}", svc_name);
            if !is_reg_key_guard_safe(&reg_full) {
                blocked_items.push(reg_full);
                continue;
            }
            let disp = read_reg_string(&svc_key, "DisplayName");
            let label = if !disp.is_empty() && !disp.starts_with('@') {
                disp
            } else {
                svc_name.clone()
            };
            let id = format!("app_svc:{}", svc_name);
            maybe_recommend(&id, EvidenceKind::PathLinked, &mut recommended_ids);
            items.push(ScanItem {
                id,
                app: resolved_target.name.clone(),
                category: "Service".to_string(),
                group_key: format!("app:{}", resolved_target.id),
                desc: format!("Service: {}", label),
                path: exe,
                needs_admin: true,
                evidence_kind: EvidenceKind::PathLinked,
                evidence: "Service binary resides inside app install directory".to_string(),
                impact: "Exports a .reg backup before stopping and removing the service."
                    .to_string(),
                action: CleanAction::Service,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                reg_full_name: Some(reg_full),
                service_name: Some(svc_name),
                ..ScanItem::default()
            });
        }
    }

    // 7. Scheduled Tasks (excluding \Microsoft\*)
    let tasks_root = PathBuf::from(&sys_root).join("System32").join("Tasks");
    if tasks_root.is_dir() {
        let mut task_files = Vec::new();
        collect_task_files(&tasks_root, &tasks_root, &mut task_files);
        for (fallback_path, fallback_name, xml_path) in task_files {
            let Some(xml) = read_task_xml_file(&xml_path) else {
                continue;
            };
            let Some(summary) = parse_scheduled_task_xml(&xml, &fallback_path, &fallback_name)
            else {
                continue;
            };
            if summary
                .task_path
                .to_ascii_lowercase()
                .starts_with(r"\microsoft\")
            {
                continue;
            }
            let mut matched_cmd = String::new();
            for cmd in &summary.commands {
                let expanded = adapter.expand_env(cmd);
                let exe = extract_cmd_exe_path(&expanded, &path_exists_no_unc);
                if !exe.is_empty() && profile.path_under_install_dirs(&exe) {
                    matched_cmd = exe;
                    break;
                }
            }
            let name_hit = profile.matches_exact_name(&summary.task_name);
            if matched_cmd.is_empty() && !name_hit {
                continue;
            }
            let ev_kind = if !matched_cmd.is_empty() {
                EvidenceKind::PathLinked
            } else {
                EvidenceKind::NameOnly
            };
            let id = format!("app_task:{}{}", summary.task_path, summary.task_name);
            maybe_recommend(&id, ev_kind, &mut recommended_ids);
            items.push(ScanItem {
                id,
                app: resolved_target.name.clone(),
                category: "ScheduledTask".to_string(),
                group_key: format!("app:{}", resolved_target.id),
                desc: format!("Scheduled task: {}{}", summary.task_path, summary.task_name),
                path: if matched_cmd.is_empty() {
                    format!("{}{}", summary.task_path, summary.task_name)
                } else {
                    matched_cmd
                },
                needs_admin: true,
                evidence_kind: ev_kind,
                evidence: if ev_kind == EvidenceKind::PathLinked {
                    "Task action points inside app install directory".to_string()
                } else {
                    format!("Task name matches app: {}", summary.task_name)
                },
                impact: "Exports task XML backup before unregistering.".to_string(),
                action: CleanAction::Task,
                tier: CleanTier::PromptCard,
                engine: ScanEngine::Residue,
                task_name: Some(summary.task_name),
                task_path: Some(summary.task_path),
                ..ScanItem::default()
            });
        }
    }

    // Order safely: Service -> Task -> RegValue -> RegKey -> File -> Folder -> Info
    items.sort_by(|a, b| {
        action_sort_rank(a.action)
            .cmp(&action_sort_rank(b.action))
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.desc.to_lowercase().cmp(&b.desc.to_lowercase()))
    });

    let total_bytes = items
        .iter()
        .filter(|i| i.action != CleanAction::None)
        .map(|i| i.bytes)
        .sum();

    AppArtifactScanResult {
        app: resolved_target.clone(),
        running_processes,
        bundled_apps,
        items,
        recommended_ids,
        blocked_items,
        total_bytes,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

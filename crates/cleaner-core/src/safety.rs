//! Layers 2 & 3 safety kernel:
//! - Hardcoded unoverrideable denylist (system roots, chat apps, browser credentials, registry trunks)
//! - Cross-platform lexical path normalization & traversal escape blocking
//! - Symlink / Windows ReparsePoint detection without following links

use crate::rules::TokenContext;
use std::fs::{self, Metadata};
use std::io;
use std::path::Path;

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

/// Chat application directory names protected under user AppData / Library roots.
/// Matched as exact path segments so prefix-similar names (e.g. `QQMusic`) are not false-positived.
pub const CHAT_APP_DIR_NAMES: &[&str] = &[
    "qq",
    "qqex",
    "wechat",
    "weixin",
    "xwechat",
    "wemeetapp",
    "wxwork",
    "wxdrive",
    "tencent",
    "telegram desktop",
    "whatsapp",
];

/// Browser credential/session segments that must NEVER be cleaned (normalized lowercase with `\`).
pub const BROWSER_PROTECTED_SEGMENTS: &[&str] = &[
    "cookies",
    "login data",
    "bookmarks",
    "local storage",
    r"service worker\cachestorage",
];

/// Windows registry trunk keys: these keys and their parents may NEVER be deleted.
pub const REG_TRUNK_KEYS: &[&str] = &[
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_CURRENT_USER\Software\Classes",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\App Paths",
    r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
    r"HKEY_LOCAL_MACHINE\Software\Classes",
    r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion",
    r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services",
];

/// Windows critical directories rejected under any drive letter (`C:\...`, `D:\...`, etc.).
const WINDOWS_CRITICAL_DIRS: &[&str] = &[
    "windows",
    r"windows\system32",
    r"windows\syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    r"users\public",
];

/// POSIX / macOS critical directories rejected as exact targets.
const POSIX_CRITICAL_DIRS: &[&str] = &[
    "/",
    "/system",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/library",
    "/applications",
    "/users",
    "/volumes",
];

/// Windows FILE_ATTRIBUTE_REPARSE_POINT flag.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Returns `true` if the path looks like a Windows registry key string rather than a filesystem path.
pub fn is_registry_key_string(raw: &str) -> bool {
    let upper = raw.trim().trim_matches('"').to_ascii_uppercase();
    upper.starts_with("HKEY_CURRENT_USER\\")
        || upper.starts_with("HKEY_LOCAL_MACHINE\\")
        || upper.starts_with("HKEY_CLASSES_ROOT\\")
        || upper.starts_with("HKEY_USERS\\")
        || upper.starts_with("HKEY_CURRENT_CONFIG\\")
}

/// Returns `true` if `raw` is a UNC path (e.g. `\\server\share` or `//server/share`).
pub fn is_unc_path(raw: &str) -> bool {
    let s = raw.trim().trim_matches('"');
    if s.starts_with(r"\\?\UNC\") || s.starts_with(r"\\?\unc\") {
        return true;
    }
    if s.starts_with(r"\\?\") {
        return false;
    }
    (s.starts_with(r"\\") && !s.starts_with(r"\\\"))
        || (s.starts_with("//") && !s.starts_with("///"))
}

/// Returns `true` if `raw` is an absolute Windows drive path (`C:\...` or `C:/...`).
pub fn is_abs_windows_path(raw: &str) -> bool {
    let s = strip_long_prefix(raw.trim().trim_matches('"'));
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Returns `true` if `raw` is an absolute POSIX path (`/...`, excluding UNC `//...`).
pub fn is_abs_posix_path(raw: &str) -> bool {
    let s = raw.trim().trim_matches('"');
    s.starts_with('/') && !is_unc_path(s)
}

fn strip_long_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return rest;
    }
    if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
        return rest;
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return rest;
    }
    s
}

/// Cross-platform lexical path normalization (resolves `.` and `..`, trims trailing separators).
///
/// Always works identically regardless of host OS so Windows and macOS paths can both be
/// validated and unit-tested on any platform.
pub fn normalize_lexical_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }

    if is_unc_path(trimmed) {
        let body = trimmed
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
            .unwrap_or(trimmed);
        let replaced = body.replace('/', "\\");
        let stripped = replaced.trim_start_matches('\\');
        let parts = resolve_dot_segments(stripped.split('\\'), false);
        if parts.is_empty() {
            return String::from(r"\\");
        }
        return format!(r"\\{}", parts.join("\\"));
    }

    let s = strip_long_prefix(trimmed);

    if is_abs_windows_path(s) {
        let replaced = s.replace('/', "\\");
        let drive = replaced[..2].to_ascii_uppercase();
        let rest = &replaced[2..];
        let parts = resolve_dot_segments(rest.split('\\'), false);
        if parts.is_empty() {
            return format!(r"{}\", drive);
        }
        return format!(r"{}\{}", drive, parts.join("\\"));
    }

    if is_abs_posix_path(s) {
        let replaced = s.replace('\\', "/");
        let parts = resolve_dot_segments(replaced.split('/'), false);
        if parts.is_empty() {
            return String::from("/");
        }
        return format!("/{}", parts.join("/"));
    }

    // Relative path: keep relative structure but still collapse separators/dots
    let use_backslash = s.contains('\\') && !s.contains('/');
    let sep = if use_backslash { '\\' } else { '/' };
    let replaced = if use_backslash {
        s.replace('/', "\\")
    } else {
        s.replace('\\', "/")
    };
    let parts = resolve_dot_segments(replaced.split(sep), true);
    parts.join(&sep.to_string())
}

fn resolve_dot_segments<'a>(iter: impl Iterator<Item = &'a str>, keep_leading_parent: bool) -> Vec<&'a str> {
    let mut stack: Vec<&'a str> = Vec::new();
    for seg in iter {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last() {
                if last != ".." {
                    stack.pop();
                } else if keep_leading_parent {
                    stack.push(seg);
                }
            } else if keep_leading_parent {
                stack.push(seg);
            }
        } else {
            stack.push(seg);
        }
    }
    stack
}

fn contains_segment_seq(lower_bs: &str, needle: &str) -> bool {
    let token = format!(r"\{}\", needle);
    let suffix = format!(r"\{}", needle);
    lower_bs.contains(&token) || lower_bs.ends_with(&suffix)
}

/// Checks whether a normalized path hits the unoverrideable kernel denylist.
pub fn is_kernel_protected(path: &Path) -> bool {
    is_kernel_protected_str(&path.to_string_lossy())
}

/// String-based kernel denylist check (cross-platform lexical normalization).
pub fn is_kernel_protected_str(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    // Registry key strings are validated by `is_reg_key_guard_safe` / `is_reg_value_guard_safe`.
    if is_registry_key_string(trimmed) {
        return false;
    }

    let norm = normalize_lexical_path(trimmed);
    let lower_bs = norm.to_lowercase().replace('/', "\\");

    // 1. Global hardcoded protected segments (WeChat, xwechat_files, Tencent Files, Telegram, WhatsApp, etc.)
    if KERNEL_PROTECTED_SEGMENTS
        .iter()
        .any(|seg| contains_segment_seq(&lower_bs, seg))
    {
        return true;
    }

    // 2. Browser credential & offline storage segments
    if BROWSER_PROTECTED_SEGMENTS
        .iter()
        .any(|seg| contains_segment_seq(&lower_bs, seg))
    {
        return true;
    }

    // 3. Chat app directories directly under user AppData / Library roots
    let user_roots = [
        r"\appdata\local\",
        r"\appdata\roaming\",
        r"\library\application support\",
        r"\library\caches\",
    ];
    for root in user_roots {
        if let Some(idx) = lower_bs.find(root) {
            let after = &lower_bs[idx + root.len()..];
            let first_seg = after.split('\\').next().unwrap_or("");
            if CHAT_APP_DIR_NAMES.contains(&first_seg) {
                return true;
            }
        }
    }

    false
}

/// Checks whether a filesystem path is safe to operate on as a cleanup target.
///
/// Rejects empty, relative, UNC, bare drive, drive/FS roots, critical OS/user roots,
/// paths inside `ctx.app_self_dir`, and anything matching `is_kernel_protected_str`.
pub fn is_path_guard_safe(path: &Path, ctx: Option<&TokenContext>) -> bool {
    is_path_guard_safe_str(&path.to_string_lossy(), ctx)
}

/// String-based path guard check (cross-platform lexical normalization).
pub fn is_path_guard_safe_str(raw: &str, ctx: Option<&TokenContext>) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() || is_registry_key_string(trimmed) || is_unc_path(trimmed) {
        return false;
    }

    let is_win = is_abs_windows_path(trimmed);
    let is_posix = is_abs_posix_path(trimmed);
    if !is_win && !is_posix {
        return false;
    }

    let norm = normalize_lexical_path(trimmed);
    if norm.is_empty() {
        return false;
    }

    let lower = norm.to_lowercase();

    if is_win {
        // Drive root like `C:\`
        if lower.len() <= 3 && lower.ends_with('\\') {
            return false;
        }
        // Strip `c:\` prefix to check OS critical directories on any drive
        if let Some(rel) = lower.get(3..) {
            if WINDOWS_CRITICAL_DIRS.contains(&rel) {
                return false;
            }
        }
    } else if POSIX_CRITICAL_DIRS.contains(&lower.as_str()) {
        return false;
    }

    if let Some(c) = ctx {
        // Reject exact matches against configured OS/user roots
        let root_candidates = [
            c.win.as_deref(),
            c.program_data.as_deref(),
            c.pf.as_deref(),
            c.pf86.as_deref(),
            c.profile.as_deref(),
            c.local.as_deref(),
            c.roaming.as_deref(),
            c.docs.as_deref(),
            c.home.as_deref(),
            c.lib_caches.as_deref(),
            c.lib_logs.as_deref(),
            c.lib_app_support.as_deref(),
            c.lib_prefs.as_deref(),
        ];

        for opt in root_candidates.into_iter().flatten() {
            let rn = normalize_lexical_path(opt).to_lowercase();
            if !rn.is_empty() && lower == rn {
                return false;
            }
        }

        // Parent of profile (e.g. `D:\Users` on non-C profile drives)
        if let Some(profile) = c.profile.as_deref() {
            if let Some(parent) = lexical_parent(&normalize_lexical_path(profile)) {
                if lower == parent.to_lowercase() {
                    return false;
                }
            }
        }

        // Common macOS / Unix user roots under `{HOME}`
        if let Some(home) = c.home.as_deref() {
            let hn = normalize_lexical_path(home).to_lowercase();
            if !hn.is_empty() {
                for sub in ["library", "documents", "desktop", "downloads"] {
                    let combined = if hn.ends_with('/') {
                        format!("{}{}", hn, sub)
                    } else {
                        format!("{}/{}", hn, sub)
                    };
                    if lower == combined {
                        return false;
                    }
                }
                if let Some(parent) = lexical_parent(&hn) {
                    if lower == parent {
                        return false;
                    }
                }
            }
        }

        // Self-protection: never touch ClearSpace's own directory or anything inside it
        if let Some(self_dir) = c.app_self_dir.as_deref() {
            let sn = normalize_lexical_path(self_dir).to_lowercase();
            if !sn.is_empty() {
                let sep = if sn.contains('\\') { '\\' } else { '/' };
                let prefix = if sn.ends_with(sep) {
                    sn.clone()
                } else {
                    format!("{}{}", sn, sep)
                };
                if lower == sn || lower.starts_with(&prefix) {
                    return false;
                }
            }
        }
    }

    if is_kernel_protected_str(&norm) {
        return false;
    }

    true
}

fn lexical_parent(norm: &str) -> Option<String> {
    if is_abs_windows_path(norm) {
        if norm.len() <= 3 {
            return None;
        }
        let idx = norm.rfind('\\')?;
        if idx <= 2 {
            return Some(format!(r"{}\", &norm[..2]));
        }
        return Some(norm[..idx].to_string());
    }
    if is_abs_posix_path(norm) {
        if norm == "/" {
            return None;
        }
        let idx = norm.rfind('/')?;
        if idx == 0 {
            return Some(String::from("/"));
        }
        return Some(norm[..idx].to_string());
    }
    None
}

/// Validates whether a Windows registry key may be safely deleted.
///
/// Requires full `HKEY_CURRENT_USER\...` or `HKEY_LOCAL_MACHINE\...` path with at least
/// 4 `\`-separated segments, and refuses any trunk key or parent of a trunk key.
pub fn is_reg_key_guard_safe(full_reg_name: &str) -> bool {
    let n = full_reg_name.trim().trim_end_matches('\\');
    if n.is_empty() {
        return false;
    }
    let upper = n.to_ascii_uppercase();
    if !upper.starts_with("HKEY_CURRENT_USER\\") && !upper.starts_with("HKEY_LOCAL_MACHINE\\") {
        return false;
    }
    let segments: Vec<&str> = n.split('\\').collect();
    if segments.len() < 4 || segments.iter().any(|s| s.is_empty()) {
        return false;
    }
    let n_lower = n.to_lowercase();
    let n_prefix = format!(r"{}\", n_lower);
    for trunk in REG_TRUNK_KEYS {
        let t_lower = trunk.to_lowercase();
        if n_lower == t_lower || t_lower.starts_with(&n_prefix) {
            return false;
        }
    }
    true
}

/// Validates whether a Windows registry value may be safely deleted.
///
/// Only non-empty values directly under `Run` or `RunOnce` keys in HKCU/HKLM (>= 4 segments)
/// are permitted.
pub fn is_reg_value_guard_safe(full_reg_name: &str, value_name: &str) -> bool {
    if value_name.trim().is_empty() {
        return false;
    }
    let n = full_reg_name.trim().trim_end_matches('\\');
    if n.is_empty() {
        return false;
    }
    let upper = n.to_ascii_uppercase();
    if !upper.starts_with("HKEY_CURRENT_USER\\") && !upper.starts_with("HKEY_LOCAL_MACHINE\\") {
        return false;
    }
    let segments: Vec<&str> = n.split('\\').collect();
    if segments.len() < 4 || segments.iter().any(|s| s.is_empty()) {
        return false;
    }
    let leaf = segments.last().copied().unwrap_or("").to_ascii_lowercase();
    leaf == "run" || leaf == "runonce"
}

/// Layer 2 check: returns `true` if `meta` represents a symlink, Windows junction, or reparse point.
pub fn is_metadata_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Layer 2 check: inspects `path` without following symlinks/junctions.
pub fn is_symlink_or_reparse(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    Ok(is_metadata_reparse(&meta))
}

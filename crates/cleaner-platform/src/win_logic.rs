//! Pure cross-platform Windows parsing, registry encoding, and residue matching logic.
//!
//! Kept outside `#[cfg(target_os = "windows")]` so every boundary rule, binary `$I*`
//! parser, command-line extractor, XML task parser, and typed registry round-trip can be
//! unit-tested on both Windows and macOS CI.

use crate::common::normalize_match_name;
use cleaner_core::{
    is_abs_windows_path, is_path_guard_safe_str, is_unc_path, BundledAppMatch, InstalledApp,
    TokenContext,
};
use serde_json::Value;
use std::collections::HashSet;

/// Parsed contents of a Windows `$Recycle.Bin` `$I*` metadata file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinRecord {
    pub original_path: String,
    pub original_size: i64,
    pub deleted_filetime: i64,
}

/// Parses a Windows `$Recycle.Bin` `$I*` binary file.
///
/// Supports:
/// - Version 2 (Windows 10+): `u64` version=2, `i64` size, `i64` FILETIME, `u32` path char count, UTF-16LE path
/// - Version 1 (Vista/7/8): `u64` version=1, `i64` size, `i64` FILETIME, fixed 260-char UTF-16LE path at offset 24
pub fn parse_recycle_bin_i_file(bytes: &[u8]) -> Option<RecycleBinRecord> {
    if bytes.len() < 28 {
        return None;
    }
    let version = i64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let original_size = i64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let deleted_filetime = i64::from_le_bytes(bytes[16..24].try_into().ok()?);

    let utf16_slice: &[u8] = if version == 2 {
        let char_count = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
        if char_count == 0 {
            return None;
        }
        let max_bytes = bytes.len().saturating_sub(28);
        let byte_len = char_count.checked_mul(2)?.min(max_bytes);
        let even_len = byte_len & !1;
        &bytes[28..28 + even_len]
    } else if version == 1 {
        let even_len = (bytes.len() - 24) & !1;
        &bytes[24..24 + even_len]
    } else {
        return None;
    };

    let mut units = Vec::with_capacity(utf16_slice.len() / 2);
    for chunk in utf16_slice.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }

    if units.is_empty() {
        return None;
    }
    let original_path = String::from_utf16(&units).ok()?;
    if original_path.trim().is_empty() {
        return None;
    }

    Some(RecycleBinRecord {
        original_path,
        original_size,
        deleted_filetime,
    })
}

/// Strips the Windows extended-length prefix `\\?\` for APIs like `SHFileOperationW`.
/// Returns an empty string for `\\?\UNC\` or UNC network paths so callers refuse them.
pub fn strip_windows_long_prefix(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    if is_unc_path(trimmed) {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Extracts a normalized Windows drive root (`"C:\"`) from a local absolute drive path.
/// Returns `None` for UNC paths, relative paths, empty strings, or bare `"C:"`.
pub fn extract_windows_drive_root(path: &str) -> Option<String> {
    let stripped = strip_windows_long_prefix(path);
    if !is_abs_windows_path(&stripped) {
        return None;
    }
    let bytes = stripped.as_bytes();
    let letter = (bytes[0] as char).to_ascii_uppercase();
    Some(format!(r"{}:\", letter))
}

/// Expands `%VAR%` Windows environment variable references using `lookup`.
pub fn expand_windows_env_vars(raw: &str, lookup: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let var_name: String = chars[i + 1..end].iter().collect();
                if !var_name.is_empty() {
                    if let Some(val) = lookup(&var_name) {
                        out.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
                // Unknown var or empty `%%`: keep literal opening `%` and advance
                out.push('%');
                i += 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    out
}

fn has_windows_exe_ext(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".exe", ".com", ".bat", ".cmd", ".sys", ".dll", ".scr"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Extracts the executable path from a Windows Uninstall/Run command string.
/// Handles quoted paths, unquoted paths containing spaces, and flags after the binary path.
pub fn extract_cmd_exe_path(cmd: &str, file_exists: &dyn Fn(&str) -> bool) -> String {
    let c = cmd.trim();
    if c.is_empty() {
        return String::new();
    }
    if let Some(after_quote) = c.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            return after_quote[..end].trim().to_string();
        }
        return after_quote.trim().to_string();
    }

    let parts: Vec<&str> = c.split_whitespace().collect();
    if parts.is_empty() {
        return String::new();
    }

    let mut abs_candidate = String::new();
    let mut exe_candidate = String::new();

    for i in (1..=parts.len()).rev() {
        let cand = parts[..i].join(" ");
        if is_abs_windows_path(&cand) {
            if abs_candidate.is_empty() {
                abs_candidate = cand.clone();
            }
            if file_exists(&cand) {
                return cand;
            }
            if exe_candidate.is_empty() && has_windows_exe_ext(&cand) {
                exe_candidate = cand;
            }
        }
    }

    if !exe_candidate.is_empty() {
        return exe_candidate;
    }
    if !abs_candidate.is_empty() {
        return abs_candidate;
    }
    parts[0].to_string()
}

/// Normalizes a Windows service/driver `ImagePath` into an absolute filesystem path.
/// Returns `None` for `\Device\...`, unresolvable kernel paths, or bare executable names.
pub fn parse_service_image_path(
    path_name: &str,
    system_root: &str,
    file_exists: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut pn = path_name.trim().to_string();
    if pn.is_empty() {
        return None;
    }

    if let Some(rest) = pn.strip_prefix(r"\??\") {
        pn = rest.to_string();
    } else if pn
        .get(..12)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\SystemRoot\"))
    {
        let sr = system_root.trim_end_matches(['\\', '/']);
        pn = format!(r"{}\{}", sr, &pn[12..]);
    } else if pn.to_ascii_lowercase().starts_with(r"\device\") || pn.starts_with('\\') {
        if !is_unc_path(&pn) {
            return None;
        }
        return None;
    }

    let exe = extract_cmd_exe_path(&pn, file_exists);
    let cleaned = exe.trim().trim_matches('"').trim_end_matches('\\');
    if !is_abs_windows_path(cleaned) {
        return None;
    }
    Some(cleaned.to_string())
}

/// Extracts the executable path from a Shell `MuiCache` value name.
pub fn resolve_muicache_path(value_name: &str) -> String {
    let s = value_name.trim().trim_matches('"');
    let stripped = if let Some(rest) = s
        .len()
        .checked_sub(".FriendlyAppName".len())
        .and_then(|i| {
            if s.get(i..)
                .is_some_and(|suf| suf.eq_ignore_ascii_case(".FriendlyAppName"))
            {
                Some(&s[..i])
            } else {
                None
            }
        }) {
        rest
    } else if let Some(rest) = s
        .len()
        .checked_sub(".ApplicationCompany".len())
        .and_then(|i| {
            if s.get(i..)
                .is_some_and(|suf| suf.eq_ignore_ascii_case(".ApplicationCompany"))
            {
                Some(&s[..i])
            } else {
                None
            }
        }) {
        rest
    } else {
        s
    };

    let no_comma = stripped.split(',').next().unwrap_or(stripped);
    no_comma.trim().trim_matches('"').to_string()
}

/// Minimal parsed representation of a Windows Scheduled Task XML file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTaskSummary {
    pub task_path: String,
    pub task_name: String,
    pub commands: Vec<String>,
}

fn unescape_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let mut values = Vec::new();
    let mut rest = xml;

    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        let raw_val = after_open[..end].trim();
        if !raw_val.is_empty() {
            values.push(unescape_xml_entities(raw_val));
        }
        rest = &after_open[end + close.len()..];
    }

    values
}

/// Parses a Scheduled Task XML document to extract `<URI>` and `<Exec><Command>` values.
/// Locale-independent alternative to parsing localized `schtasks.exe /Query` table output.
pub fn parse_scheduled_task_xml(
    xml: &str,
    fallback_path: &str,
    fallback_name: &str,
) -> Option<ScheduledTaskSummary> {
    // Strip UTF-8 BOM if present
    let clean = xml.trim_start_matches('\u{FEFF}');
    if !clean.contains("<Task") {
        return None;
    }

    let (task_path, task_name) = if let Some(uri) = extract_xml_tag_values(clean, "URI").into_iter().next() {
        let trimmed = uri.trim();
        if let Some(idx) = trimmed.rfind('\\') {
            let parent = if idx == 0 {
                r"\".to_string()
            } else {
                format!(r"{}\", &trimmed[..idx])
            };
            let leaf = trimmed[idx + 1..].to_string();
            (parent, leaf)
        } else {
            (fallback_path.to_string(), trimmed.to_string())
        }
    } else {
        (fallback_path.to_string(), fallback_name.to_string())
    };

    // Extract commands strictly inside <Exec>...</Exec> blocks
    let mut commands = Vec::new();
    let mut rest = clean;
    while let Some(exec_start) = rest.find("<Exec") {
        let after = &rest[exec_start..];
        let Some(exec_end) = after.find("</Exec>") else {
            break;
        };
        let block = &after[..exec_end];
        for cmd in extract_xml_tag_values(block, "Command") {
            commands.push(cmd);
        }
        rest = &after[exec_end + "</Exec>".len()..];
    }

    Some(ScheduledTaskSummary {
        task_path,
        task_name,
        commands,
    })
}

/// Typed registry value encoded for exact single-value Undo Journal storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedRegValue {
    pub value_type: String,
    pub value_data: Value,
}

fn decode_utf16le_trim_nul(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn encode_utf16le_with_nul(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

/// Encodes raw Win32 registry value bytes into a JSON-safe typed representation.
pub fn encode_reg_bytes_to_json(reg_type: &str, bytes: &[u8]) -> Result<EncodedRegValue, String> {
    let ty = reg_type.trim().to_ascii_uppercase();
    match ty.as_str() {
        "REG_SZ" | "REG_EXPAND_SZ" => Ok(EncodedRegValue {
            value_type: ty,
            value_data: Value::String(decode_utf16le_trim_nul(bytes)),
        }),
        "REG_MULTI_SZ" => {
            let mut items = Vec::new();
            let mut cur = Vec::new();
            for chunk in bytes.chunks_exact(2) {
                let u = u16::from_le_bytes([chunk[0], chunk[1]]);
                if u == 0 {
                    if cur.is_empty() {
                        break;
                    }
                    items.push(Value::String(String::from_utf16_lossy(&cur)));
                    cur.clear();
                } else {
                    cur.push(u);
                }
            }
            if !cur.is_empty() {
                items.push(Value::String(String::from_utf16_lossy(&cur)));
            }
            Ok(EncodedRegValue {
                value_type: ty,
                value_data: Value::Array(items),
            })
        }
        "REG_DWORD" => {
            if bytes.len() < 4 {
                return Err("REG_DWORD buffer shorter than 4 bytes".to_string());
            }
            let v = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            Ok(EncodedRegValue {
                value_type: ty,
                value_data: Value::from(v),
            })
        }
        "REG_QWORD" => {
            if bytes.len() < 8 {
                return Err("REG_QWORD buffer shorter than 8 bytes".to_string());
            }
            let v = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            Ok(EncodedRegValue {
                value_type: ty,
                value_data: Value::from(v),
            })
        }
        "REG_BINARY" => {
            let arr = bytes.iter().map(|&b| Value::from(b)).collect();
            Ok(EncodedRegValue {
                value_type: ty,
                value_data: Value::Array(arr),
            })
        }
        other => Err(format!("unsupported registry value type: {}", other)),
    }
}

/// Decodes a JSON-stored typed registry value back into exact raw Win32 registry bytes.
pub fn decode_reg_json_to_bytes(reg_type: &str, data: &Value) -> Result<Vec<u8>, String> {
    let ty = reg_type.trim().to_ascii_uppercase();
    match ty.as_str() {
        "REG_SZ" | "REG_EXPAND_SZ" => {
            let s = data
                .as_str()
                .ok_or_else(|| format!("expected string for {}", ty))?;
            Ok(encode_utf16le_with_nul(s))
        }
        "REG_MULTI_SZ" => {
            let arr = data
                .as_array()
                .ok_or_else(|| "expected string array for REG_MULTI_SZ".to_string())?;
            let mut bytes = Vec::new();
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "non-string element in REG_MULTI_SZ".to_string())?;
                for u in s.encode_utf16() {
                    bytes.extend_from_slice(&u.to_le_bytes());
                }
                bytes.extend_from_slice(&0u16.to_le_bytes());
            }
            // Terminating double-NUL
            bytes.extend_from_slice(&0u16.to_le_bytes());
            Ok(bytes)
        }
        "REG_DWORD" => {
            let v = data
                .as_u64()
                .ok_or_else(|| "expected integer for REG_DWORD".to_string())?;
            let v32 = u32::try_from(v).map_err(|_| "REG_DWORD out of range".to_string())?;
            Ok(v32.to_le_bytes().to_vec())
        }
        "REG_QWORD" => {
            let v = data
                .as_u64()
                .ok_or_else(|| "expected integer for REG_QWORD".to_string())?;
            Ok(v.to_le_bytes().to_vec())
        }
        "REG_BINARY" => {
            let arr = data
                .as_array()
                .ok_or_else(|| "expected byte array for REG_BINARY".to_string())?;
            let mut bytes = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item
                    .as_u64()
                    .ok_or_else(|| "non-integer byte in REG_BINARY".to_string())?;
                let b = u8::try_from(n).map_err(|_| "byte out of range in REG_BINARY".to_string())?;
                bytes.push(b);
            }
            Ok(bytes)
        }
        other => Err(format!("unsupported registry value type: {}", other)),
    }
}

/// Generic stopwords excluded from tokenized fuzzy residue matching.
pub const TOKEN_STOPWORDS: &[&str] = &[
    "service", "services", "update", "updater", "updated", "manager", "software", "system",
    "microsoft", "app", "apps", "tools", "tool", "driver", "drivers", "uninstall", "setup",
    "install", "installer", "helper", "agent", "client", "server", "suite", "center", "centre",
    "pack", "plus", "pro", "free", "data", "cache", "temp", "files", "file", "common", "framework",
    "runtime", "platform", "support", "module", "modules", "component", "components", "extension",
    "extensions", "plugin", "plugins", "word", "web", "live", "one", "cloud", "sync", "store",
    "user", "users", "selfreparing", "selfrepair",
];

/// System-level folder names (already normalized) that are never flagged as orphan residue.
pub const FOLDER_PROTECT: &[&str] = &[
    "microsoft", "windows", "commonfiles", "intel", "nvidia", "amd", "realtek", "windowsapps",
    "internetexplorer", "windowsdefender", "referenceassemblies", "microsoftshared",
    "windowspowershell", "modifiablewindowsapps", "dam", "packages", "temp", "tmp", "crashdumps",
    "d3dscache", "squirreltemp", "comms", "packagecache", "usoshared", "usoprivate", "low",
    "connecteddevicesplatform", "desktop", "templates", "startmenu", "onlineservices",
    "driverstore", "windowsmedia", "microsoftgames", "windowsjournal", "appdata", "programdata",
    "users", "system32", "syswow64", "winsxs", "fonts", "applemobiledevicesupport", "bonjour",
    "assembly", "toastnotificationmanagercompat", "boostinterprocess", "muicache", "webcache",
    "publishers", "virtualstore", "backup", "placeholdertilelogofolder",
    "wsl", "docker", "dockerdesktop",
];

/// Ecosystem alias groups: while any host keyword is installed, aliases are protected.
pub const ALIAS_GROUPS: &[(&[&str], &[&str])] = &[
    (&["node"], &["npm", "npmcache", "pnpm", "yarn", "nvm", "fnm", "corepack", "volta", "bun", "deno"]),
    (&["tencent", "qq", "wechat", "weixin", "腾讯"], &["tencent", "qqpcmgr"]),
    (&["baidu", "百度"], &["baiduyun", "baidunetdisk"]),
    (&["wps", "kingsoft", "金山"], &["wps", "kingsoft", "kso"]),
    (&["jianying", "剪映", "capcut"], &["jianying", "capcut"]),
    (&["酷狗", "kugou"], &["kugou"]),
    (&["有道", "youdao", "网易"], &["youdao", "yodao"]),
    (&["python", "pip"], &["pypa"]),
    (&["asus", "armoury", "华硕"], &["identityservice", "identitynexus", "acsdkinslog", "acsdk"]),
    (&["net", "visualstudio"], &["dotnet", "msbuild", "aspnetcore", "vstools"]),
];

/// Returns `true` if `name` looks like a Windows system component or runtime redistributable.
pub fn is_systemish_name(name: &str) -> bool {
    let n = normalize_match_name(name);
    n.starts_with("microsoft")
        || n.starts_with("windows")
        || n.starts_with("kb")
        || n.contains("visualc")
        || n.contains("redistributable")
        || n.contains("directx")
}

/// Returns `true` if `name` matches the protected system-level folder allowlist.
pub fn is_name_protected(name: &str) -> bool {
    let n = normalize_match_name(name);
    n.is_empty() || FOLDER_PROTECT.contains(&n.as_str())
}

/// Uninstall registry record used for 2-pass residue classification and app uninstallation.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntryRecord {
    pub display_name: String,
    pub display_version: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub install_location: String,
    pub install_date: String,
    pub display_icon: String,
    pub publisher: String,
    pub estimated_size_kb: u64,
    pub parent_key_name: String,
    pub parent_display_name: String,
    pub system_component: bool,
    pub is_msi: bool,
    pub reg_full_name: String,
}

/// Classification outcome for an uninstall registry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallStatus {
    Alive,
    Dead { missing_path: String, half_installed: bool },
    Shell,
    Unknown,
}

/// Two-pass Windows residue name matcher mirroring `Residue.ps1`.
#[derive(Debug, Default)]
pub struct WindowsResidueMatcher {
    pub installed_names: HashSet<String>,
    pub dead_names: HashSet<String>,
    pub live_names: HashSet<String>,
    pub known_dir_paths: HashSet<String>,
    pub dead_linked_paths: Vec<String>,
}

impl WindowsResidueMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_installed_name(&mut self, name: &str) {
        let n = normalize_match_name(name);
        if n.chars().count() >= 2 {
            self.installed_names.insert(n);
        }
    }

    pub fn add_dead_name(&mut self, name: &str) {
        let n = normalize_match_name(name);
        if n.chars().count() >= 2 {
            self.dead_names.insert(n);
        }
    }

    pub fn add_live_name(&mut self, name: &str) {
        let n = normalize_match_name(name);
        if n.chars().count() >= 4 && !TOKEN_STOPWORDS.contains(&n.as_str()) {
            self.live_names.insert(n);
        }
    }

    pub fn is_alias_protected(&self, name: &str) -> bool {
        let n = normalize_match_name(name);
        if n.is_empty() {
            return false;
        }
        for (hosts, aliases) in ALIAS_GROUPS {
            let alias_hit = aliases
                .iter()
                .any(|a| n == *a || (a.len() >= 4 && n.contains(a)));
            if !alias_hit {
                continue;
            }
            for h in *hosts {
                let hn = normalize_match_name(h);
                if !hn.is_empty() && self.installed_names.iter().any(|ins| ins.contains(&hn)) {
                    return true;
                }
            }
        }
        false
    }

    pub fn matches_installed(&self, name: &str) -> bool {
        let n = normalize_match_name(name);
        if n.is_empty() {
            return true;
        }
        if self.installed_names.contains(&n) {
            return true;
        }
        let n_len = n.chars().count();
        if n_len >= 4 {
            for ins in &self.installed_names {
                if ins.chars().count() >= 4 && (ins.contains(&n) || n.contains(ins.as_str())) {
                    return true;
                }
            }
        }
        for tok in name
            .to_lowercase()
            .split(|c: char| matches!(c, ' ' | '_' | '-' | '.' | '(' | ')' | '[' | ']'))
        {
            if tok.chars().count() >= 4 && !TOKEN_STOPWORDS.contains(&tok) {
                if self.installed_names.iter().any(|ins| ins.contains(tok)) {
                    return true;
                }
            }
        }
        false
    }

    pub fn matches_live_name(&self, name: &str) -> bool {
        let n = normalize_match_name(name);
        let n_len = n.chars().count();
        if n_len < 4 {
            return false;
        }
        for l in &self.live_names {
            let l_len = l.chars().count();
            if l_len < 4 {
                continue;
            }
            if l == &n {
                return true;
            }
            if n_len >= 6 && l_len >= 6 && (l.contains(&n) || n.contains(l.as_str())) {
                return true;
            }
        }
        false
    }

    pub fn matches_dead_name(&self, name: &str) -> bool {
        let n = normalize_match_name(name);
        if n.is_empty() {
            return false;
        }
        let n_len = n.chars().count();
        self.dead_names.iter().any(|d| {
            d == &n
                || (n_len >= 4
                    && d.chars().count() >= 4
                    && (d.contains(&n) || n.contains(d.as_str())))
        })
    }

    pub fn is_linked_to_dead_entry(&self, folder_path: &str) -> bool {
        let f = folder_path.trim().trim_end_matches('\\').to_lowercase();
        let f_prefix = format!(r"{}\", f);
        self.dead_linked_paths.iter().any(|p| {
            let pp = p.trim().trim_end_matches('\\').to_lowercase();
            pp == f || pp.starts_with(&f_prefix)
        })
    }
}

/// Classifies a single uninstall entry using the same conservative rules as `Residue.ps1`.
/// MSI products and winget-managed entries are always treated as `Alive`.
pub fn classify_uninstall_entry(
    entry: &UninstallEntryRecord,
    file_exists: &dyn Fn(&str) -> bool,
    dir_exists: &dyn Fn(&str) -> bool,
    has_live_ref_in_dir: &dyn Fn(&str) -> bool,
) -> UninstallStatus {
    let us_lower = entry.uninstall_string.trim().to_ascii_lowercase();
    let is_winget = us_lower.starts_with("winget ")
        || us_lower.starts_with("winget.exe ")
        || us_lower.starts_with("\"winget\"")
        || us_lower.starts_with("\"winget.exe\"");
    if entry.is_msi || us_lower.contains("msiexec") || is_winget {
        return UninstallStatus::Alive;
    }

    let us_exe = extract_cmd_exe_path(&entry.uninstall_string, file_exists);
    let il_dir = entry
        .install_location
        .trim()
        .trim_matches('"')
        .trim_end_matches('\\');
    let il_is_path = is_abs_windows_path(il_dir);

    if is_abs_windows_path(&us_exe) {
        if file_exists(&us_exe) {
            return UninstallStatus::Alive;
        }
        let us_dir = parent_windows_dir(&us_exe).unwrap_or("");
        if il_is_path && dir_exists(il_dir) {
            if has_live_ref_in_dir(il_dir) || (!us_dir.is_empty() && has_live_ref_in_dir(us_dir)) {
                return UninstallStatus::Alive;
            }
            return UninstallStatus::Dead {
                missing_path: us_exe,
                half_installed: true,
            };
        }
        return UninstallStatus::Dead {
            missing_path: us_exe,
            half_installed: false,
        };
    }

    if !us_exe.is_empty() {
        if il_is_path {
            let joined = format!(r"{}\{}", il_dir, us_exe);
            if file_exists(&joined) {
                return UninstallStatus::Alive;
            }
        }
        return UninstallStatus::Unknown;
    }

    if il_is_path {
        if dir_exists(il_dir) {
            UninstallStatus::Alive
        } else {
            UninstallStatus::Dead {
                missing_path: il_dir.to_string(),
                half_installed: false,
            }
        }
    } else {
        UninstallStatus::Shell
    }
}

/// Returns the parent directory of a Windows path string.
pub fn parent_windows_dir(path: &str) -> Option<&str> {
    let trimmed = path.trim().trim_end_matches('\\');
    let idx = trimmed.rfind('\\')?;
    if idx <= 2 {
        return None;
    }
    Some(&trimmed[..idx])
}

/// Giant multi-product publishers excluded from same-day/same-publisher bundle heuristics.
const GIANT_PUBLISHERS: &[&str] = &[
    "microsoft",
    "google",
    "apple",
    "adobe",
    "valve",
    "jetbrains",
    "nvidia",
    "intel",
    "amd",
    "oracle",
    "mozilla",
    "meta",
    "tencent",
    "alibaba",
    "bytedance",
    "amazon",
    "github",
    "python",
    "nodejs",
];

/// Companion / helper suffixes used for medium-confidence bundle detection.
const BUNDLE_HELPER_SUFFIXES: &[&str] = &[
    "updater",
    "update",
    "helper",
    "service",
    "agent",
    "launcher",
    "crash",
    "crashpad",
    "monitor",
    "daemon",
    "plugin",
    "assistant",
    "guard",
    "tray",
    "升级",
    "助手",
    "服务",
    "托盘",
    "守护",
];

fn normalize_win_dir(path: &str) -> String {
    let stripped = strip_windows_long_prefix(path);
    stripped.replace('/', "\\").trim_end_matches('\\').to_string()
}

/// Verifies that `path` is a safe, dedicated application install directory (never a drive root,
/// OS folder, user root, or shared container like `Program Files` / `AppData\Local\Programs`).
pub fn is_safe_dedicated_install_dir(path: &str, ctx: &TokenContext) -> bool {
    let norm = normalize_win_dir(path);
    if norm.is_empty() || is_unc_path(&norm) || !is_abs_windows_path(&norm) {
        return false;
    }
    if !is_path_guard_safe_str(&norm, Some(ctx)) {
        return false;
    }

    let lower = norm.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }

    // Reject well-known shared container roots regardless of drive letter.
    let rel = segments[1..].join("\\");
    let blocked_rels = [
        "windows",
        r"windows\system32",
        r"windows\syswow64",
        r"windows\temp",
        "program files",
        r"program files\common files",
        "program files (x86)",
        r"program files (x86)\common files",
        "programdata",
        "users",
        r"users\public",
        "downloads",
        "desktop",
        "documents",
        "temp",
        "tmp",
    ];
    if blocked_rels.contains(&rel.as_str()) {
        return false;
    }

    // Reject user-level container dirs (`...\AppData\Local`, `...\AppData\Local\Programs`, etc.)
    for suffix in [
        r"\appdata",
        r"\appdata\local",
        r"\appdata\roaming",
        r"\appdata\locallow",
        r"\appdata\local\programs",
        r"\appdata\local\temp",
        r"\desktop",
        r"\downloads",
        r"\documents",
    ] {
        if lower.ends_with(suffix) {
            return false;
        }
    }

    // Also reject exact matches against TokenContext container roots.
    for opt in [
        ctx.win.as_deref(),
        ctx.program_data.as_deref(),
        ctx.pf.as_deref(),
        ctx.pf86.as_deref(),
        ctx.profile.as_deref(),
        ctx.local.as_deref(),
        ctx.roaming.as_deref(),
        ctx.docs.as_deref(),
        ctx.temp.as_deref(),
        ctx.home.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let root_norm = normalize_win_dir(opt).to_ascii_lowercase();
        if !root_norm.is_empty() && lower == root_norm {
            return false;
        }
    }

    true
}

/// Infers a safe dedicated install directory from an uninstall registry record.
/// Checks `InstallLocation` first, then parent of `UninstallString` exe, then parent of `DisplayIcon`.
pub fn infer_install_dir(
    rec: &UninstallEntryRecord,
    file_exists: &dyn Fn(&str) -> bool,
    dir_exists: &dyn Fn(&str) -> bool,
    ctx: &TokenContext,
) -> Option<String> {
    let candidates: Vec<String> = {
        let mut cands = Vec::new();
        let il = normalize_win_dir(&rec.install_location);
        if !il.is_empty() {
            cands.push(il);
        }
        let us_exe = extract_cmd_exe_path(&rec.uninstall_string, file_exists);
        if is_abs_windows_path(&us_exe) {
            let exe_lower = us_exe.to_ascii_lowercase();
            // Never treat System32 (e.g. msiexec.exe) as the app's install directory.
            if !exe_lower.contains(r"\windows\system32\") && !exe_lower.contains(r"\windows\syswow64\")
            {
                if let Some(p) = parent_windows_dir(&us_exe) {
                    cands.push(normalize_win_dir(p));
                }
            }
        }
        let icon_clean = rec.display_icon.split(',').next().unwrap_or("").trim();
        let icon_exe = extract_cmd_exe_path(icon_clean, file_exists);
        if is_abs_windows_path(&icon_exe) {
            let icon_lower = icon_exe.to_ascii_lowercase();
            if !icon_lower.contains(r"\windows\system32\")
                && !icon_lower.contains(r"\windows\syswow64\")
            {
                if let Some(p) = parent_windows_dir(&icon_exe) {
                    cands.push(normalize_win_dir(p));
                }
            }
        }
        cands
    };

    for cand in candidates {
        if is_safe_dedicated_install_dir(&cand, ctx) && dir_exists(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Splits a raw Windows command line argument tail honoring double quotes.
fn split_windows_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;

    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

/// Parses a Windows `UninstallString` into `(executable, args)` without invoking a shell.
/// Automatically converts `msiexec /I{GUID}` (or `-I{GUID}`) into `/X{GUID}` so it triggers uninstall.
pub fn parse_uninstall_command(
    raw_cmd: &str,
    file_exists: &dyn Fn(&str) -> bool,
) -> Option<(String, Vec<String>)> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (exe, rest) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let exe_part = after_quote[..end].trim().to_string();
        let rest_part = after_quote[end + 1..].trim();
        (exe_part, rest_part)
    } else {
        let exe_part = extract_cmd_exe_path(trimmed, file_exists);
        if exe_part.is_empty() {
            return None;
        }
        let rest_part = trimmed
            .strip_prefix(&exe_part)
            .unwrap_or("")
            .trim();
        (exe_part, rest_part)
    };

    if exe.is_empty() {
        return None;
    }

    let mut args = split_windows_args(rest);
    let exe_leaf = exe
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&exe)
        .to_ascii_lowercase();

    if exe_leaf == "msiexec" || exe_leaf == "msiexec.exe" {
        let mut saw_uninstall = false;
        for arg in &mut args {
            let lower = arg.to_ascii_lowercase();
            if lower.starts_with("/x") || lower.starts_with("-x") {
                saw_uninstall = true;
            } else if lower == "/i" || lower == "-i" {
                *arg = "/X".to_string();
                saw_uninstall = true;
            } else if let Some(guid) = arg.strip_prefix("/I").or_else(|| arg.strip_prefix("/i")) {
                if guid.starts_with('{') {
                    *arg = format!("/X{}", guid);
                    saw_uninstall = true;
                }
            } else if let Some(guid) = arg.strip_prefix("-I").or_else(|| arg.strip_prefix("-i")) {
                if guid.starts_with('{') {
                    *arg = format!("/X{}", guid);
                    saw_uninstall = true;
                }
            }
        }
        let _ = saw_uninstall;
    }

    Some((exe, args))
}

fn is_path_same_or_inside(child: &str, parent: &str) -> bool {
    let c = normalize_win_dir(child).to_ascii_lowercase();
    let p = normalize_win_dir(parent).to_ascii_lowercase();
    if c.is_empty() || p.is_empty() {
        return false;
    }
    c == p || c.starts_with(&format!(r"{}\", p))
}

fn is_giant_publisher(publisher: &str) -> bool {
    let norm = normalize_match_name(publisher);
    if norm.is_empty() {
        return true;
    }
    GIANT_PUBLISHERS.iter().any(|g| norm.contains(g))
}

/// Detects companion / bundled Windows desktop applications related to `target`.
/// `parent_links` holds `(app_id, parent_key_name, parent_display_name)` triples.
pub fn find_bundled_windows_apps(
    target: &InstalledApp,
    all_apps: &[InstalledApp],
    parent_links: &[(String, String, String)],
) -> Vec<BundledAppMatch> {
    let mut matches = Vec::new();
    let mut seen_ids = HashSet::new();
    let target_id_lower = target.id.to_ascii_lowercase();
    let target_key_leaf = target
        .registry_key
        .as_deref()
        .and_then(|k| k.rsplit('\\').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    let target_name_norm = normalize_match_name(&target.name);
    let target_dir = target
        .install_location
        .as_deref()
        .map(normalize_win_dir)
        .filter(|s| !s.is_empty());
    let target_date = target
        .install_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_pub = target
        .publisher
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_pub_norm = target_pub.map(normalize_match_name).unwrap_or_default();

    for other in all_apps {
        if other.id.to_ascii_lowercase() == target_id_lower {
            continue;
        }
        if other.is_system_component || other.is_protected {
            continue;
        }
        if !seen_ids.insert(other.id.to_ascii_lowercase()) {
            continue;
        }

        // 1. High confidence: same or nested validated install directory.
        if let (Some(ref t_dir), Some(ref o_dir)) = (&target_dir, &other.install_location) {
            if is_path_same_or_inside(o_dir, t_dir) {
                matches.push(BundledAppMatch {
                    app: other.clone(),
                    reason: format!("Shares install directory: {}", t_dir),
                    high_confidence: true,
                });
                continue;
            }
        }
        // Check if other's uninstall command executable resides inside target's install directory.
        if let (Some(ref t_dir), Some(ref o_cmd)) = (&target_dir, &other.uninstall_command) {
            let exe = extract_cmd_exe_path(o_cmd, &|_| false);
            if is_abs_windows_path(&exe) && is_path_same_or_inside(&exe, t_dir) {
                matches.push(BundledAppMatch {
                    app: other.clone(),
                    reason: format!("Uninstaller resides inside: {}", t_dir),
                    high_confidence: true,
                });
                continue;
            }
        }

        // 2. High confidence: ParentKeyName / ParentDisplayName points to target.
        if let Some((_, pkey, pdisp)) = parent_links
            .iter()
            .find(|(id, _, _)| id.eq_ignore_ascii_case(&other.id))
        {
            let pkey_l = pkey.trim().to_ascii_lowercase();
            let pdisp_n = normalize_match_name(pdisp);
            let key_hit = !target_key_leaf.is_empty() && !pkey_l.is_empty() && pkey_l == target_key_leaf;
            let disp_hit = !target_name_norm.is_empty() && !pdisp_n.is_empty() && pdisp_n == target_name_norm;
            if key_hit || disp_hit {
                matches.push(BundledAppMatch {
                    app: other.clone(),
                    reason: format!("Registered child component of {}", target.name),
                    high_confidence: true,
                });
                continue;
            }
        }

        // 3. Medium confidence: companion helper name suffix.
        let other_name_lower = other.name.trim().to_lowercase();
        let other_name_norm = normalize_match_name(&other.name);
        if target_name_norm.chars().count() >= 4
            && other_name_norm.starts_with(&target_name_norm)
            && other_name_norm.len() > target_name_norm.len()
        {
            let tail_norm = &other_name_norm[target_name_norm.len()..];
            let has_suffix = BUNDLE_HELPER_SUFFIXES
                .iter()
                .any(|suf| tail_norm.contains(suf) || other_name_lower.contains(suf));
            if has_suffix {
                matches.push(BundledAppMatch {
                    app: other.clone(),
                    reason: format!("Companion helper naming match for {}", target.name),
                    high_confidence: false,
                });
                continue;
            }
        }

        // 4. Medium confidence: identical non-empty install date & non-giant publisher.
        if let (Some(t_date), Some(o_date)) = (target_date, other.install_date.as_deref()) {
            let o_date_t = o_date.trim();
            if !o_date_t.is_empty() && t_date == o_date_t && !target_pub_norm.is_empty() {
                let o_pub_norm = other
                    .publisher
                    .as_deref()
                    .map(normalize_match_name)
                    .unwrap_or_default();
                if o_pub_norm == target_pub_norm
                    && !is_giant_publisher(target_pub.unwrap_or(""))
                {
                    matches.push(BundledAppMatch {
                        app: other.clone(),
                        reason: format!(
                            "Installed on same date ({}) by {}",
                            t_date,
                            target_pub.unwrap_or("")
                        ),
                        high_confidence: false,
                    });
                }
            }
        }
    }

    matches.sort_by(|a, b| {
        b.high_confidence
            .cmp(&a.high_confidence)
            .then_with(|| a.app.name.to_lowercase().cmp(&b.app.name.to_lowercase()))
    });
    matches
}

/// Anti-collision matching profile for targeted app artifact discovery.
#[derive(Debug, Clone, Default)]
pub struct AppMatchProfile {
    pub exact_names: HashSet<String>,
    pub dir_leaves: HashSet<String>,
    pub product_tokens: HashSet<String>,
    pub install_dirs_lower: Vec<String>,
    pub exe_stems: HashSet<String>,
}

fn is_pure_version_or_number(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == 'v' || c == 'x')
}

fn extract_raw_app_tokens(app: &InstalledApp) -> (HashSet<String>, HashSet<String>, HashSet<String>) {
    let mut exact = HashSet::new();
    let mut leaves = HashSet::new();
    let mut tokens = HashSet::new();

    let norm_name = normalize_match_name(&app.name);
    if norm_name.chars().count() >= 3 && !is_name_protected(&norm_name) {
        exact.insert(norm_name.clone());
        if norm_name.chars().count() >= 4
            && !TOKEN_STOPWORDS.contains(&norm_name.as_str())
            && !is_pure_version_or_number(&norm_name)
        {
            tokens.insert(norm_name);
        }
    }

    if let Some(ref dir) = app.install_location {
        let norm_dir = normalize_win_dir(dir);
        if let Some(leaf) = norm_dir.rsplit('\\').next() {
            let nl = normalize_match_name(leaf);
            if nl.chars().count() >= 3
                && !is_name_protected(&nl)
                && !TOKEN_STOPWORDS.contains(&nl.as_str())
                && !is_pure_version_or_number(&nl)
            {
                leaves.insert(nl.clone());
                exact.insert(nl.clone());
                if nl.chars().count() >= 4 {
                    tokens.insert(nl);
                }
            }
        }
    }

    for seg in app
        .name
        .to_lowercase()
        .split(|c: char| matches!(c, ' ' | '_' | '-' | '.' | '(' | ')' | '[' | ']' | '/'))
    {
        let ns = normalize_match_name(seg);
        if ns.chars().count() >= 4
            && !is_name_protected(&ns)
            && !TOKEN_STOPWORDS.contains(&ns.as_str())
            && !is_pure_version_or_number(&ns)
        {
            tokens.insert(ns);
        }
    }

    (exact, leaves, tokens)
}

/// Builds an anti-collision `AppMatchProfile` for `targets`, removing any generic token or
/// name that also belongs to `unrelated_apps` so cleanup never spills onto another installed app.
pub fn build_app_match_tokens(
    targets: &[&InstalledApp],
    unrelated_apps: &[&InstalledApp],
) -> AppMatchProfile {
    let mut exact_names = HashSet::new();
    let mut dir_leaves = HashSet::new();
    let mut product_tokens = HashSet::new();
    let mut install_dirs_lower = Vec::new();
    let mut exe_stems = HashSet::new();

    for app in targets {
        let (ex, lf, tk) = extract_raw_app_tokens(app);
        exact_names.extend(ex);
        dir_leaves.extend(lf);
        product_tokens.extend(tk);

        if let Some(ref dir) = app.install_location {
            let norm = normalize_win_dir(dir).to_ascii_lowercase();
            if !norm.is_empty() && !install_dirs_lower.contains(&norm) {
                install_dirs_lower.push(norm);
            }
        }
        if let Some(ref cmd) = app.uninstall_command {
            let exe = extract_cmd_exe_path(cmd, &|_| false);
            if let Some(leaf) = exe.rsplit(['\\', '/']).next() {
                let stem = leaf
                    .strip_suffix(".exe")
                    .or_else(|| leaf.strip_suffix(".EXE"))
                    .unwrap_or(leaf)
                    .to_ascii_lowercase();
                if stem.len() >= 4
                    && stem != "uninstall"
                    && stem != "unins000"
                    && stem != "uninst"
                    && stem != "setup"
                    && stem != "msiexec"
                {
                    exe_stems.insert(stem);
                }
            }
        }
    }

    // Remove tokens that collide with unrelated installed apps.
    let mut unrelated_tokens = HashSet::new();
    let mut unrelated_exact = HashSet::new();
    for other in unrelated_apps {
        let (ex, lf, tk) = extract_raw_app_tokens(other);
        unrelated_exact.extend(ex);
        unrelated_exact.extend(lf);
        unrelated_tokens.extend(tk);
    }

    product_tokens.retain(|t| !unrelated_tokens.contains(t));
    // Keep exact names only if they don't literally equal an unrelated app's exact name.
    exact_names.retain(|n| !unrelated_exact.contains(n));
    dir_leaves.retain(|l| !unrelated_exact.contains(l));

    AppMatchProfile {
        exact_names,
        dir_leaves,
        product_tokens,
        install_dirs_lower,
        exe_stems,
    }
}

impl AppMatchProfile {
    pub fn matches_exact_name(&self, candidate: &str) -> bool {
        let n = normalize_match_name(candidate);
        if n.is_empty() || is_name_protected(&n) || TOKEN_STOPWORDS.contains(&n.as_str()) {
            return false;
        }
        if self.exact_names.contains(&n) || self.dir_leaves.contains(&n) {
            return true;
        }
        if n.chars().count() >= 5 && self.product_tokens.contains(&n) {
            return true;
        }
        false
    }

    pub fn matches_vendor_product(&self, vendor_dir: &str, product_dir: &str) -> bool {
        let _ = vendor_dir;
        self.matches_exact_name(product_dir)
    }

    pub fn path_under_install_dirs(&self, candidate_path: &str) -> bool {
        let norm = normalize_win_dir(candidate_path).to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        self.install_dirs_lower
            .iter()
            .any(|dir| norm == *dir || norm.starts_with(&format!(r"{}\", dir)))
    }
}

/// Pure-Rust scanner checking whether a Windows `.lnk` shortcut binary references any target
/// install directory (checks both ASCII and UTF-16LE encodings, capped at 64 KB).
pub fn lnk_bytes_reference_any_dir(bytes: &[u8], install_dirs_lower: &[String]) -> bool {
    if bytes.is_empty() || install_dirs_lower.is_empty() {
        return false;
    }
    let slice = &bytes[..bytes.len().min(65_536)];
    let needles: Vec<String> = install_dirs_lower
        .iter()
        .map(|d| normalize_win_dir(d).to_ascii_lowercase())
        .filter(|d| d.len() >= 4)
        .collect();
    if needles.is_empty() {
        return false;
    }

    // 1. ASCII / single-byte substring scan.
    let ascii_lower: String = slice
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                (b as char).to_ascii_lowercase()
            } else {
                '\0'
            }
        })
        .collect();
    let ascii_norm = ascii_lower.replace('/', "\\");
    if needles.iter().any(|n| ascii_norm.contains(n.as_str())) {
        return true;
    }

    // 2. UTF-16LE scan (check both even and odd alignments so unaligned strings inside .lnk match).
    for offset in [0usize, 1usize] {
        if slice.len() <= offset + 1 {
            continue;
        }
        let mut utf16 = String::with_capacity((slice.len() - offset) / 2);
        for chunk in slice[offset..].chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if (0x20..=0x7E).contains(&u) {
                let c = char::from_u32(u as u32).unwrap_or('\0').to_ascii_lowercase();
                utf16.push(if c == '/' { '\\' } else { c });
            } else if u >= 0x80 {
                if let Some(c) = char::from_u32(u as u32) {
                    for lc in c.to_lowercase() {
                        utf16.push(lc);
                    }
                } else {
                    utf16.push('\0');
                }
            } else {
                utf16.push('\0');
            }
        }
        if needles.iter().any(|n| utf16.contains(n.as_str())) {
            return true;
        }
    }

    false
}

/// Critical Windows OS processes (plus ClearSpace itself) that may NEVER be terminated.
const PROTECTED_WINDOWS_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "winlogon",
    "svchost",
    "dwm",
    "explorer",
    "fontdrvhost",
    "sihost",
    "taskhostw",
    "ctfmon",
    "conhost",
    "clearspace",
];

/// Returns `true` if `exe_name` matches a protected critical Windows process or ClearSpace.
pub fn is_protected_system_process(exe_name: &str) -> bool {
    let trimmed = exe_name.trim().to_ascii_lowercase();
    let stem = trimmed.strip_suffix(".exe").unwrap_or(&trimmed);
    stem.is_empty() || PROTECTED_WINDOWS_PROCESSES.contains(&stem)
}

/// Filters live processes strictly to PIDs whose verified executable path resides inside
/// one of `target_install_dirs`, refusing PID <= 4, `self_pid`, and protected OS processes.
pub fn filter_target_app_pids(
    processes: &[(u32, String, Option<std::path::PathBuf>)],
    target_install_dirs: &[String],
    self_pid: u32,
) -> Vec<(u32, String)> {
    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    let dirs: Vec<String> = target_install_dirs
        .iter()
        .map(|d| normalize_win_dir(d))
        .filter(|d| !d.is_empty())
        .collect();
    if dirs.is_empty() {
        return out;
    }

    for (pid, name, opt_path) in processes {
        if *pid <= 4 || *pid == self_pid || is_protected_system_process(name) {
            continue;
        }
        let Some(ref path) = opt_path else {
            continue;
        };
        let path_str = path.to_string_lossy();
        let file_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{}.exe", name));
        if is_protected_system_process(&file_name) {
            continue;
        }
        if dirs.iter().any(|d| is_path_same_or_inside(&path_str, d)) && seen_pids.insert(*pid) {
            out.push((*pid, file_name));
        }
    }

    out.sort_by_key(|(pid, _)| *pid);
    out
}

/// Joins CLI arguments into a single Win32 command-line parameter string for `ShellExecuteW`,
/// quoting arguments that contain whitespace or double quotes.
pub fn join_windows_shell_args(args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len());
    for arg in args {
        if arg.is_empty() {
            parts.push("\"\"".to_string());
            continue;
        }
        let needs_quote = arg
            .chars()
            .any(|c| c.is_whitespace() || c == '"');
        if !needs_quote {
            parts.push(arg.clone());
            continue;
        }
        let mut quoted = String::with_capacity(arg.len() + 2);
        quoted.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        quoted.push('\\');
                    }
                    quoted.push('"');
                    backslashes = 0;
                }
                c => {
                    for _ in 0..backslashes {
                        quoted.push('\\');
                    }
                    backslashes = 0;
                    quoted.push(c);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            quoted.push('\\');
        }
        quoted.push('"');
        parts.push(quoted);
    }
    parts.join(" ")
}

//! Pure cross-platform Windows parsing, registry encoding, and residue matching logic.
//!
//! Kept outside `#[cfg(target_os = "windows")]` so every boundary rule, binary `$I*`
//! parser, command-line extractor, XML task parser, and typed registry round-trip can be
//! unit-tested on both Windows and macOS CI.

use crate::common::normalize_match_name;
use cleaner_core::{is_abs_windows_path, is_unc_path};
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

/// Uninstall registry record used for 2-pass residue classification.
#[derive(Debug, Clone, Default)]
pub struct UninstallEntryRecord {
    pub display_name: String,
    pub uninstall_string: String,
    pub install_location: String,
    pub display_icon: String,
    pub publisher: String,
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

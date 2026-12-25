//! Layer 1: Rule pack loader, schema validator, portable path token expander,
//! and special item-type expansion (`chromium`, `firefox`, `jetbrains`).

use crate::safety::{is_kernel_protected_str, is_metadata_reparse, is_path_guard_safe_str, is_symlink_or_reparse};
use crate::types::{EvidenceKind, RuleEntry, RulePack, TargetOs};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Valid rule schema version supported by this engine.
pub const SUPPORTED_RULE_SCHEMA_VERSION: u32 = 2;

const VALID_RULE_KINDS: &[&str] = &["SafeCache", "Rebuildable"];
const VALID_ITEM_TYPES: &[&str] = &["path", "chromium", "firefox", "jetbrains"];

const CHROMIUM_BASE_CACHES: &[&str] = &["ShaderCache", "GrShaderCache", "GraphiteDawnCache"];
const CHROMIUM_PROFILE_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Media Cache",
    // NOTE: Service Worker/CacheStorage is intentionally excluded (offline web app data).
    "Service Worker/ScriptCache",
];
const FIREFOX_PROFILE_CACHES: &[&str] = &["cache2", "startupCache", "shader-cache"];

/// Portable token values resolved at runtime for the active OS and target user account.
#[derive(Debug, Clone, Default)]
pub struct TokenContext {
    // Windows tokens
    pub local: Option<String>,
    pub roaming: Option<String>,
    pub profile: Option<String>,
    pub win: Option<String>,
    pub program_data: Option<String>,
    pub pf: Option<String>,
    pub pf86: Option<String>,
    pub docs: Option<String>,
    pub temp: Option<String>,
    // macOS / POSIX tokens
    pub home: Option<String>,
    pub lib_caches: Option<String>,
    pub lib_logs: Option<String>,
    pub lib_app_support: Option<String>,
    pub lib_prefs: Option<String>,
    // Self-protection directory
    pub app_self_dir: Option<String>,
}

impl TokenContext {
    /// Builds a `TokenContext` from current process environment variables.
    pub fn from_current_env() -> Self {
        let env_non_empty = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());

        #[cfg(windows)]
        {
            let profile = env_non_empty("USERPROFILE");
            let pf = env_non_empty("ProgramFiles");
            let pf86 = env_non_empty("ProgramFiles(x86)").or_else(|| pf.clone());
            let docs = profile.as_ref().map(|p| format!(r"{}\Documents", p.trim_end_matches('\\')));
            Self {
                local: env_non_empty("LOCALAPPDATA"),
                roaming: env_non_empty("APPDATA"),
                home: profile.clone(),
                profile,
                win: env_non_empty("SystemRoot").or_else(|| env_non_empty("WINDIR")),
                program_data: env_non_empty("ProgramData"),
                pf,
                pf86,
                docs,
                temp: env_non_empty("TEMP").or_else(|| env_non_empty("TMP")),
                lib_caches: None,
                lib_logs: None,
                lib_app_support: None,
                lib_prefs: None,
                app_self_dir: None,
            }
        }

        #[cfg(not(windows))]
        {
            let home = env_non_empty("HOME");
            let join = |sub: &str| home.as_ref().map(|h| format!("{}/{}", h.trim_end_matches('/'), sub));
            Self {
                local: None,
                roaming: None,
                profile: None,
                win: None,
                program_data: None,
                pf: None,
                pf86: None,
                docs: join("Documents"),
                temp: env_non_empty("TMPDIR"),
                lib_caches: join("Library/Caches"),
                lib_logs: join("Library/Logs"),
                lib_app_support: join("Library/Application Support"),
                lib_prefs: join("Library/Preferences"),
                home,
                app_self_dir: None,
            }
        }
    }

    fn resolve_token(&self, token: &str) -> Option<&str> {
        let val = match token {
            "{LOCAL}" => self.local.as_deref(),
            "{ROAMING}" => self.roaming.as_deref(),
            "{PROFILE}" => self.profile.as_deref(),
            "{WIN}" => self.win.as_deref(),
            "{PROGRAMDATA}" => self.program_data.as_deref(),
            "{PF}" => self.pf.as_deref(),
            "{PF86}" => self.pf86.as_deref(),
            "{DOCS}" => self.docs.as_deref(),
            "{TEMP}" => self.temp.as_deref(),
            // On Windows dev_common.json uses `{HOME}/...`; fall back to `{PROFILE}`.
            "{HOME}" => self.home.as_deref().or(self.profile.as_deref()),
            "{LIB_CACHES}" => self.lib_caches.as_deref(),
            "{LIB_LOGS}" => self.lib_logs.as_deref(),
            "{LIB_APP_SUPPORT}" => self.lib_app_support.as_deref(),
            "{LIB_PREFS}" => self.lib_prefs.as_deref(),
            _ => None,
        };
        val.map(str::trim).filter(|s| !s.is_empty())
    }
}

/// Errors produced when loading or validating rule packs.
#[derive(Debug)]
pub enum RuleError {
    Io(io::Error),
    Json(serde_json::Error),
    InvalidSchema(String),
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleError::Io(e) => write!(f, "rule IO error: {}", e),
            RuleError::Json(e) => write!(f, "rule JSON parse error: {}", e),
            RuleError::InvalidSchema(msg) => write!(f, "invalid rule schema: {}", msg),
        }
    }
}

impl std::error::Error for RuleError {}

impl From<io::Error> for RuleError {
    fn from(e: io::Error) -> Self {
        RuleError::Io(e)
    }
}

impl From<serde_json::Error> for RuleError {
    fn from(e: serde_json::Error) -> Self {
        RuleError::Json(e)
    }
}

/// Merged set of validated rules loaded for an OS target.
#[derive(Debug, Clone, Default)]
pub struct LoadedRuleSet {
    pub rules: Vec<RuleEntry>,
    pub dynamic_skip_apps: Vec<String>,
}

/// A concrete filesystem target derived from expanding a rule pack entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedTarget {
    pub rule_key: String,
    pub app: String,
    pub desc: String,
    pub evidence_kind: EvidenceKind,
    pub needs_admin: bool,
    pub impact: String,
    pub path: PathBuf,
    pub filter: Option<String>,
    pub top_only: bool,
    pub whole: bool,
}

/// Expands portable tokens in `template` using `ctx` for `target_os`.
///
/// Returns `None` if any referenced token is unset/empty or if any `{...}` placeholder remains.
pub fn expand_tokens(template: &str, ctx: &TokenContext, target_os: TargetOs) -> Option<PathBuf> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return None;
    }

    let known_tokens = [
        "{LOCAL}",
        "{ROAMING}",
        "{PROFILE}",
        "{WIN}",
        "{PROGRAMDATA}",
        "{PF}",
        "{PF86}",
        "{DOCS}",
        "{TEMP}",
        "{HOME}",
        "{LIB_CACHES}",
        "{LIB_LOGS}",
        "{LIB_APP_SUPPORT}",
        "{LIB_PREFS}",
    ];

    let mut out = trimmed.to_string();
    for tok in known_tokens {
        if out.contains(tok) {
            let val = ctx.resolve_token(tok)?;
            out = out.replace(tok, val.trim_end_matches(['\\', '/']));
        }
    }

    // Reject unknown or unresolved `{...}` placeholders
    if out.contains('{') || out.contains('}') {
        return None;
    }

    let normalized = match target_os {
        TargetOs::Windows => out.replace('/', "\\"),
        TargetOs::Macos => out.replace('\\', "/"),
        TargetOs::All => {
            if cfg!(windows) {
                out.replace('/', "\\")
            } else {
                out.replace('\\', "/")
            }
        }
    };

    Some(PathBuf::from(normalized))
}

/// Validates a parsed `RulePack` against schema v2 and kernel safety invariants.
pub fn validate_rule_pack(pack: &RulePack) -> Result<(), RuleError> {
    if pack.version != SUPPORTED_RULE_SCHEMA_VERSION {
        return Err(RuleError::InvalidSchema(format!(
            "unsupported rule version {}, expected {}",
            pack.version, SUPPORTED_RULE_SCHEMA_VERSION
        )));
    }

    let mut seen_keys = HashSet::new();
    for rule in &pack.rules {
        let key = rule.key.trim();
        if key.is_empty() {
            return Err(RuleError::InvalidSchema("rule key must not be empty".to_string()));
        }
        if !seen_keys.insert(key.to_ascii_lowercase()) {
            return Err(RuleError::InvalidSchema(format!("duplicate rule key: {}", key)));
        }
        if rule.app.trim().is_empty() {
            return Err(RuleError::InvalidSchema(format!(
                "rule '{}' has empty app name",
                key
            )));
        }
        if rule.desc.trim().is_empty() {
            return Err(RuleError::InvalidSchema(format!(
                "rule '{}' has empty desc",
                key
            )));
        }
        if !VALID_RULE_KINDS.contains(&rule.kind.as_str()) {
            return Err(RuleError::InvalidSchema(format!(
                "rule '{}' has invalid kind '{}'",
                key, rule.kind
            )));
        }
        if rule.items.is_empty() {
            return Err(RuleError::InvalidSchema(format!(
                "rule '{}' must contain at least one item",
                key
            )));
        }

        for item in &rule.items {
            let item_type = item.item_type.to_ascii_lowercase();
            if !VALID_ITEM_TYPES.contains(&item_type.as_str()) {
                return Err(RuleError::InvalidSchema(format!(
                    "rule '{}' has invalid item type '{}'",
                    key, item.item_type
                )));
            }
            if item.path.trim().is_empty() {
                return Err(RuleError::InvalidSchema(format!(
                    "rule '{}' has item with empty path",
                    key
                )));
            }
            if is_kernel_protected_str(&item.path) {
                return Err(RuleError::InvalidSchema(format!(
                    "rule '{}' targets kernel-protected path '{}'",
                    key, item.path
                )));
            }
        }
    }

    Ok(())
}

/// Parses and validates a single JSON rule pack from string content.
pub fn load_rule_pack_from_str(json: &str) -> Result<RulePack, RuleError> {
    let pack: RulePack = serde_json::from_str(json)?;
    validate_rule_pack(&pack)?;
    Ok(pack)
}

/// Reads, parses, and validates a single JSON rule pack file from disk.
pub fn load_rule_pack_from_file(path: &Path) -> Result<RulePack, RuleError> {
    let raw = fs::read_to_string(path)?;
    load_rule_pack_from_str(&raw)
}

/// Loads, validates, and merges the rule packs in `rules_dir` matching `active_os`.
///
/// Always includes `dev_common.json`. Includes `windows.json` for `Windows`/`All` and
/// `macos.json` for `Macos`/`All`.
pub fn load_rule_packs_from_dir(rules_dir: &Path, active_os: TargetOs) -> Result<LoadedRuleSet, RuleError> {
    let mut files = Vec::new();
    match active_os {
        TargetOs::Windows => files.push("windows.json"),
        TargetOs::Macos => files.push("macos.json"),
        TargetOs::All => {
            files.push("windows.json");
            files.push("macos.json");
        }
    }
    files.push("dev_common.json");

    let mut rules = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut skip_apps = Vec::new();
    let mut seen_skip = HashSet::new();

    for file_name in files {
        let path = rules_dir.join(file_name);
        let pack = load_rule_pack_from_file(&path)?;

        for app in pack.dynamic_skip_apps {
            let lower = app.trim().to_ascii_lowercase();
            if !lower.is_empty() && seen_skip.insert(lower.clone()) {
                skip_apps.push(lower);
            }
        }

        for rule in pack.rules {
            let key_lower = rule.key.trim().to_ascii_lowercase();
            if !seen_keys.insert(key_lower) {
                return Err(RuleError::InvalidSchema(format!(
                    "duplicate rule key '{}' across rule packs",
                    rule.key
                )));
            }
            rules.push(rule);
        }
    }

    Ok(LoadedRuleSet {
        rules,
        dynamic_skip_apps: skip_apps,
    })
}

fn is_chromium_profile_dir(name: &str) -> bool {
    if name == "Default" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("Profile ") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn list_non_reparse_subdirs(base: &Path) -> Vec<(String, PathBuf)> {
    let Ok(is_link) = is_symlink_or_reparse(base) else {
        return Vec::new();
    };
    if is_link {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_metadata_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        out.push((name, p));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_path_buf();
    for part in rel.split(['/', '\\']) {
        if !part.is_empty() {
            p.push(part);
        }
    }
    p
}

fn push_if_safe(
    out: &mut Vec<ExpandedTarget>,
    rule: &RuleEntry,
    evidence_kind: EvidenceKind,
    path: PathBuf,
    filter: Option<String>,
    top_only: bool,
    whole: bool,
    ctx: &TokenContext,
) {
    let s = path.to_string_lossy();
    if !is_path_guard_safe_str(&s, Some(ctx)) || is_kernel_protected_str(&s) {
        return;
    }
    out.push(ExpandedTarget {
        rule_key: rule.key.clone(),
        app: rule.app.clone(),
        desc: rule.desc.clone(),
        evidence_kind,
        needs_admin: rule.admin,
        impact: rule.impact.clone(),
        path,
        filter,
        top_only,
        whole,
    });
}

/// Expands declarative rules into concrete, safety-checked filesystem scan targets.
///
/// For `chromium`, `firefox`, and `jetbrains`, only existing non-reparse directories are
/// inspected, and browser credential directories are never emitted.
pub fn expand_rule_targets(
    rules: &[RuleEntry],
    ctx: &TokenContext,
    target_os: TargetOs,
) -> Vec<ExpandedTarget> {
    let mut out = Vec::new();

    for rule in rules {
        let evidence_kind = match rule.kind.as_str() {
            "SafeCache" => EvidenceKind::SafeCache,
            _ => EvidenceKind::Rebuildable,
        };

        for item in &rule.items {
            let Some(base_path) = expand_tokens(&item.path, ctx, target_os) else {
                continue;
            };
            let item_type = item.item_type.to_ascii_lowercase();

            match item_type.as_str() {
                "chromium" => {
                    if !matches!(is_symlink_or_reparse(&base_path), Ok(false)) || !base_path.is_dir() {
                        continue;
                    }
                    for rel in CHROMIUM_BASE_CACHES {
                        let p = join_rel(&base_path, rel);
                        push_if_safe(&mut out, rule, evidence_kind, p, None, false, false, ctx);
                    }
                    for (name, profile_dir) in list_non_reparse_subdirs(&base_path) {
                        if !is_chromium_profile_dir(&name) {
                            continue;
                        }
                        for rel in CHROMIUM_PROFILE_CACHES {
                            let p = join_rel(&profile_dir, rel);
                            push_if_safe(&mut out, rule, evidence_kind, p, None, false, false, ctx);
                        }
                    }
                }
                "firefox" => {
                    if !matches!(is_symlink_or_reparse(&base_path), Ok(false)) || !base_path.is_dir() {
                        continue;
                    }
                    for (_name, profile_dir) in list_non_reparse_subdirs(&base_path) {
                        for rel in FIREFOX_PROFILE_CACHES {
                            let p = join_rel(&profile_dir, rel);
                            push_if_safe(&mut out, rule, evidence_kind, p, None, false, false, ctx);
                        }
                    }
                }
                "jetbrains" => {
                    if !matches!(is_symlink_or_reparse(&base_path), Ok(false)) || !base_path.is_dir() {
                        continue;
                    }
                    for (_name, ide_dir) in list_non_reparse_subdirs(&base_path) {
                        let caches = ide_dir.join("caches");
                        if matches!(is_symlink_or_reparse(&caches), Ok(false)) && caches.is_dir() {
                            push_if_safe(
                                &mut out,
                                rule,
                                evidence_kind,
                                caches,
                                None,
                                false,
                                false,
                                ctx,
                            );
                        }
                    }
                }
                _ => {
                    push_if_safe(
                        &mut out,
                        rule,
                        evidence_kind,
                        base_path,
                        item.filter.clone(),
                        item.top_only,
                        item.whole,
                        ctx,
                    );
                }
            }
        }
    }

    out
}

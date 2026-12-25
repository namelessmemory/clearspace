//! Comprehensive M1 unit and safety regression tests for `cleaner-core`.
//!
//! Covers:
//! - Layer 1: Rule pack loading, schema validation, portable token expansion, Chromium/Firefox/JetBrains
//! - Layer 2: Root & child symlink / Windows junction non-traversal & link-only removal
//! - Layer 3: Hardcoded kernel denylist, OS/user root protection, traversal escape, registry guards
//! - Layer 4: 200-file Content-Aware Guard (docs, code, photos, saves, keys, archives, links)
//! - Layer 5: Traceable Undo Journal (atomic writes, typed RegValue, listing, pruning, corrupt handling)
//! - Layer 6: Concurrent read-only scanner & exact Dry-Run / Execute parity
//! - 4-Tier Smart Planner (`AutoSafe` / `AdminLocked` / `PromptCard` / `HiddenNoise`) & Fingerprint Memory

use cleaner_core::*;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("clearspace_m1_{}_{}_{}", tag, pid, seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp fixture dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Safe cleanup that never follows child junctions/symlinks.
        let opts = TreeOpOptions {
            delete: true,
            keep_root: false,
            remove_dirs: true,
            ..TreeOpOptions::default()
        };
        let _ = tree_operation(&self.path, &opts, None);
    }
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("rules")
}

fn windows_ctx() -> TokenContext {
    TokenContext {
        local: Some(r"C:\Users\demo\AppData\Local".to_string()),
        roaming: Some(r"C:\Users\demo\AppData\Roaming".to_string()),
        profile: Some(r"C:\Users\demo".to_string()),
        win: Some(r"C:\Windows".to_string()),
        program_data: Some(r"C:\ProgramData".to_string()),
        pf: Some(r"C:\Program Files".to_string()),
        pf86: Some(r"C:\Program Files (x86)".to_string()),
        docs: Some(r"C:\Users\demo\Documents".to_string()),
        temp: Some(r"C:\Users\demo\AppData\Local\Temp".to_string()),
        home: None, // exercise Windows fallback to `{PROFILE}`
        lib_caches: None,
        lib_logs: None,
        lib_app_support: None,
        lib_prefs: None,
        app_self_dir: Some(r"C:\Tools\ClearSpace".to_string()),
    }
}

fn macos_ctx() -> TokenContext {
    TokenContext {
        local: None,
        roaming: None,
        profile: None,
        win: None,
        program_data: None,
        pf: None,
        pf86: None,
        docs: Some("/Users/demo/Documents".to_string()),
        temp: Some("/tmp".to_string()),
        home: Some("/Users/demo".to_string()),
        lib_caches: Some("/Users/demo/Library/Caches".to_string()),
        lib_logs: Some("/Users/demo/Library/Logs".to_string()),
        lib_app_support: Some("/Users/demo/Library/Application Support".to_string()),
        lib_prefs: Some("/Users/demo/Library/Preferences".to_string()),
        app_self_dir: Some("/Applications/ClearSpace.app".to_string()),
    }
}

/// Creates a real OS directory link (junction on Windows, symlink on Unix).
fn create_dir_link(link: &Path, target: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).expect("create link parent");
    }
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .expect("invoke cmd mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {} {}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create dir symlink");
    }
}

fn make_item(overrides: impl FnOnce(&mut ScanItem)) -> ScanItem {
    let mut item = ScanItem::default();
    overrides(&mut item);
    item
}

const MB: u64 = 1024 * 1024;
const KB: u64 = 1024;

// ============================================================================
// 1. Rule Loader & Token Expander (13 tests)
// ============================================================================

#[test]
fn rule_pack_loads_real_windows_json() {
    let pack = load_rule_pack_from_file(&rules_dir().join("windows.json"))
        .expect("windows.json must parse and validate");
    assert_eq!(pack.version, 2);
    assert_eq!(pack.os, TargetOs::Windows);
    assert_eq!(pack.rules.len(), 23);
    assert!(!pack.dynamic_skip_apps.is_empty());
}

#[test]
fn rule_pack_loads_real_macos_json() {
    let pack = load_rule_pack_from_file(&rules_dir().join("macos.json"))
        .expect("macos.json must parse and validate");
    assert_eq!(pack.version, 2);
    assert_eq!(pack.os, TargetOs::Macos);
    assert_eq!(pack.rules.len(), 15);
    assert!(!pack.dynamic_skip_apps.is_empty());
}

#[test]
fn rule_pack_loads_real_dev_common_json() {
    let pack = load_rule_pack_from_file(&rules_dir().join("dev_common.json"))
        .expect("dev_common.json must parse and validate");
    assert_eq!(pack.version, 2);
    assert_eq!(pack.os, TargetOs::All);
    assert_eq!(pack.rules.len(), 14);
}

#[test]
fn rule_packs_merge_from_dir_windows_and_macos() {
    let win = load_rule_packs_from_dir(&rules_dir(), TargetOs::Windows)
        .expect("merge windows + dev_common");
    assert_eq!(win.rules.len(), 23 + 14);
    assert!(win.dynamic_skip_apps.contains(&"google".to_string()));

    let mac = load_rule_packs_from_dir(&rules_dir(), TargetOs::Macos)
        .expect("merge macos + dev_common");
    assert_eq!(mac.rules.len(), 15 + 14);
    assert!(mac.dynamic_skip_apps.contains(&"homebrew".to_string()));
}

#[test]
fn rule_validator_rejects_unknown_token_duplicate_item_and_bad_expired() {
    let bad_tok = r#"{
        "version": 2, "os": "windows",
        "rules": [{
            "key": "bad_tok", "app": "A", "desc": "D", "kind": "SafeCache", "impact": "I",
            "items": [{ "type": "path", "path": "{BAD_TOKEN}\\Cache" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(bad_tok),
        Err(RuleError::InvalidSchema(_))
    ));

    let dup_item = r#"{
        "version": 2, "os": "windows",
        "rules": [
            { "key": "r1", "app": "A", "desc": "D", "kind": "SafeCache", "impact": "I",
              "items": [{ "type": "path", "path": "{LOCAL}\\Same\\Cache" }] },
            { "key": "r2", "app": "B", "desc": "D", "kind": "SafeCache", "impact": "I",
              "items": [{ "type": "path", "path": "{local}/same/cache" }] }
        ]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(dup_item),
        Err(RuleError::InvalidSchema(_))
    ));

    let bad_expired = r#"{
        "version": 2, "os": "windows",
        "rules": [{
            "key": "exp0", "app": "Sys", "desc": "D", "kind": "Expired", "impact": "I",
            "items": [{ "type": "path", "path": "{TEMP}" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(bad_expired),
        Err(RuleError::InvalidSchema(_))
    ));
}

#[test]
fn all_real_rules_expand_safely_without_duplicates_or_unresolved_tokens() {
    let win_rs = load_rule_packs_from_dir(&rules_dir(), TargetOs::Windows).unwrap();
    let win_ctx = windows_ctx();
    let win_targets = expand_rule_targets(&win_rs.rules, &win_ctx, TargetOs::Windows);
    assert!(win_targets.len() >= 30);
    let mut seen_win = std::collections::HashSet::new();
    for t in &win_targets {
        let s = t.path.to_string_lossy();
        assert!(!s.contains('{') && !s.contains('}'), "unresolved token in {}", s);
        assert!(is_path_guard_safe_str(&s, Some(&win_ctx)), "unsafe target {}", s);
        assert!(!is_kernel_protected_str(&s), "kernel protected target {}", s);
        let key = (
            s.to_ascii_lowercase().replace('\\', "/"),
            t.filter.as_deref().unwrap_or("").to_ascii_lowercase(),
            t.top_only,
            t.whole,
            t.old_days,
        );
        assert!(seen_win.insert(key), "duplicate expanded windows target {}", s);
        if t.evidence_kind == EvidenceKind::Expired {
            assert!(t.old_days > 0, "expired rule '{}' must have old_days > 0", t.rule_key);
        }
    }

    let mac_rs = load_rule_packs_from_dir(&rules_dir(), TargetOs::Macos).unwrap();
    let mac_ctx = macos_ctx();
    let mac_targets = expand_rule_targets(&mac_rs.rules, &mac_ctx, TargetOs::Macos);
    assert!(mac_targets.len() >= 25);
    let mut seen_mac = std::collections::HashSet::new();
    for t in &mac_targets {
        let s = t.path.to_string_lossy();
        assert!(!s.contains('{') && !s.contains('}'), "unresolved token in {}", s);
        assert!(is_path_guard_safe_str(&s, Some(&mac_ctx)), "unsafe target {}", s);
        assert!(!is_kernel_protected_str(&s), "kernel protected target {}", s);
        let key = (
            s.to_ascii_lowercase().replace('\\', "/"),
            t.filter.as_deref().unwrap_or("").to_ascii_lowercase(),
            t.top_only,
            t.whole,
            t.old_days,
        );
        assert!(seen_mac.insert(key), "duplicate expanded macOS target {}", s);
        if t.evidence_kind == EvidenceKind::Expired {
            assert!(t.old_days > 0, "expired rule '{}' must have old_days > 0", t.rule_key);
        }
    }
}

#[test]
fn token_expander_resolves_all_windows_tokens_and_home_fallback() {
    let ctx = windows_ctx();
    assert_eq!(
        expand_tokens(r"{LOCAL}\uv\cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Users\demo\AppData\Local\uv\cache"))
    );
    assert_eq!(
        expand_tokens(r"{ROAMING}\Code\Cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Users\demo\AppData\Roaming\Code\Cache"))
    );
    assert_eq!(
        expand_tokens(r"{PROFILE}\.cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Users\demo\.cache"))
    );
    assert_eq!(
        expand_tokens(r"{WIN}\SoftwareDistribution\Download", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"))
    );
    assert_eq!(
        expand_tokens(r"{PROGRAMDATA}\Cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\ProgramData\Cache"))
    );
    assert_eq!(
        expand_tokens(r"{PF}\App\cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Program Files\App\cache"))
    );
    assert_eq!(
        expand_tokens(r"{PF86}\Steam\steamapps\downloading", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps\downloading"))
    );
    assert_eq!(
        expand_tokens(r"{DOCS}\AppCache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Users\demo\Documents\AppCache"))
    );
    // `{HOME}` falls back to `{PROFILE}` on Windows for dev_common.json
    assert_eq!(
        expand_tokens("{HOME}/.cargo/registry/cache", &ctx, TargetOs::Windows),
        Some(PathBuf::from(r"C:\Users\demo\.cargo\registry\cache"))
    );
}

#[test]
fn token_expander_resolves_all_macos_tokens() {
    let ctx = macos_ctx();
    assert_eq!(
        expand_tokens("{HOME}/.cache/uv", &ctx, TargetOs::Macos),
        Some(PathBuf::from("/Users/demo/.cache/uv"))
    );
    assert_eq!(
        expand_tokens("{LIB_CACHES}/Homebrew", &ctx, TargetOs::Macos),
        Some(PathBuf::from("/Users/demo/Library/Caches/Homebrew"))
    );
    assert_eq!(
        expand_tokens("{LIB_LOGS}/DiagnosticReports", &ctx, TargetOs::Macos),
        Some(PathBuf::from("/Users/demo/Library/Logs/DiagnosticReports"))
    );
    assert_eq!(
        expand_tokens("{LIB_APP_SUPPORT}/CrashReporter", &ctx, TargetOs::Macos),
        Some(PathBuf::from(
            "/Users/demo/Library/Application Support/CrashReporter"
        ))
    );
    assert_eq!(
        expand_tokens("{LIB_PREFS}/com.example.plist", &ctx, TargetOs::Macos),
        Some(PathBuf::from("/Users/demo/Library/Preferences/com.example.plist"))
    );
}

#[test]
fn token_expander_returns_none_for_cross_os_or_unknown_tokens() {
    let win = windows_ctx();
    let mac = macos_ctx();
    assert!(expand_tokens("{LIB_CACHES}/pip", &win, TargetOs::Windows).is_none());
    assert!(expand_tokens(r"{LOCAL}\pip\cache", &mac, TargetOs::Macos).is_none());
    assert!(expand_tokens("{UNKNOWN_TOKEN}/foo", &win, TargetOs::Windows).is_none());
    assert!(expand_tokens("{LOCAL}/partial/{BAD}", &win, TargetOs::Windows).is_none());
    assert!(expand_tokens("", &win, TargetOs::Windows).is_none());
}

#[test]
fn rule_validator_rejects_wrong_version() {
    let raw = r#"{
        "version": 1,
        "os": "windows",
        "rules": [{
            "key": "k", "app": "A", "desc": "D", "kind": "SafeCache", "impact": "I",
            "items": [{ "type": "path", "path": "{LOCAL}\\Foo" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(raw),
        Err(RuleError::InvalidSchema(_))
    ));
}

#[test]
fn rule_validator_rejects_duplicate_key() {
    let raw = r#"{
        "version": 2,
        "os": "windows",
        "rules": [
            { "key": "dup", "app": "A", "desc": "D", "kind": "SafeCache", "impact": "I",
              "items": [{ "type": "path", "path": "{LOCAL}\\A" }] },
            { "key": "DUP", "app": "B", "desc": "D", "kind": "SafeCache", "impact": "I",
              "items": [{ "type": "path", "path": "{LOCAL}\\B" }] }
        ]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(raw),
        Err(RuleError::InvalidSchema(_))
    ));
}

#[test]
fn rule_validator_rejects_invalid_kind_and_item_type() {
    let bad_kind = r#"{
        "version": 2, "os": "all",
        "rules": [{
            "key": "k1", "app": "A", "desc": "D", "kind": "Dangerous", "impact": "I",
            "items": [{ "type": "path", "path": "{LOCAL}\\A" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(bad_kind),
        Err(RuleError::InvalidSchema(_))
    ));

    let bad_type = r#"{
        "version": 2, "os": "all",
        "rules": [{
            "key": "k2", "app": "A", "desc": "D", "kind": "SafeCache", "impact": "I",
            "items": [{ "type": "shell_exec", "path": "{LOCAL}\\A" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(bad_type),
        Err(RuleError::InvalidSchema(_))
    ));
}

#[test]
fn rule_validator_rejects_kernel_protected_rule_path() {
    let raw = r#"{
        "version": 2, "os": "windows",
        "rules": [{
            "key": "bad_wechat", "app": "WeChat", "desc": "Oops", "kind": "SafeCache", "impact": "No",
            "items": [{ "type": "path", "path": "{DOCS}\\xwechat_files" }]
        }]
    }"#;
    assert!(matches!(
        load_rule_pack_from_str(raw),
        Err(RuleError::InvalidSchema(_))
    ));
}

#[test]
fn expand_chromium_skips_credentials_and_symlink_profiles() {
    let fx = TempDir::new("chromium");
    let user_data = fx.path().join("User Data");
    fs::create_dir_all(user_data.join("Default").join("Cache")).unwrap();
    fs::create_dir_all(user_data.join("Default").join("Cookies")).unwrap();
    fs::create_dir_all(user_data.join("Default").join("Login Data")).unwrap();
    fs::create_dir_all(user_data.join("Default").join("Service Worker").join("CacheStorage"))
        .unwrap();
    fs::create_dir_all(user_data.join("Profile 1").join("Code Cache")).unwrap();
    fs::create_dir_all(user_data.join("Guest Profile").join("Cache")).unwrap();

    // Linked profile must be skipped completely
    let external = fx.path().join("ExternalProfile");
    fs::create_dir_all(external.join("Cache")).unwrap();
    create_dir_link(&user_data.join("Profile 2"), &external);

    let rule = RuleEntry {
        key: "chrome_test".to_string(),
        app: "Chrome".to_string(),
        desc: "Web cache".to_string(),
        kind: "SafeCache".to_string(),
        admin: false,
        impact: "Reloads assets".to_string(),
        items: vec![RuleItem {
            item_type: "chromium".to_string(),
            path: user_data.to_string_lossy().to_string(),
            filter: None,
            top_only: false,
            whole: false,
            old_days: 0,
        }],
    };
    let ctx = TokenContext::default();
    let os = if cfg!(windows) {
        TargetOs::Windows
    } else {
        TargetOs::Macos
    };
    let targets = expand_rule_targets(&[rule], &ctx, os);
    let paths: Vec<String> = targets
        .iter()
        .map(|t| t.path.to_string_lossy().to_lowercase().replace('\\', "/"))
        .collect();

    assert!(paths.iter().any(|p| p.ends_with("/default/cache")));
    assert!(paths.iter().any(|p| p.ends_with("/profile 1/code cache")));
    assert!(paths
        .iter()
        .any(|p| p.ends_with("/default/service worker/scriptcache")));
    // Never emits credentials, CacheStorage, Guest Profile, or linked Profile 2
    assert!(!paths.iter().any(|p| p.contains("cookies")));
    assert!(!paths.iter().any(|p| p.contains("login data")));
    assert!(!paths.iter().any(|p| p.contains("bookmarks")));
    assert!(!paths.iter().any(|p| p.contains("local storage")));
    assert!(!paths.iter().any(|p| p.contains("cachestorage")));
    assert!(!paths.iter().any(|p| p.contains("guest profile")));
    assert!(!paths.iter().any(|p| p.contains("profile 2")));
}

#[test]
fn expand_firefox_and_jetbrains_skip_linked_dirs() {
    let fx = TempDir::new("ff_jb");
    let ff_root = fx.path().join("Firefox").join("Profiles");
    fs::create_dir_all(ff_root.join("abc.default-release")).unwrap();
    let ext_ff = fx.path().join("ext_ff");
    fs::create_dir_all(&ext_ff).unwrap();
    create_dir_link(&ff_root.join("linked.profile"), &ext_ff);

    let jb_root = fx.path().join("JetBrains");
    fs::create_dir_all(jb_root.join("RustRover2026").join("caches")).unwrap();
    fs::create_dir_all(jb_root.join("NoCacheIDE")).unwrap();
    let ext_jb = fx.path().join("ext_jb");
    fs::create_dir_all(ext_jb.join("caches")).unwrap();
    create_dir_link(&jb_root.join("LinkedIDE"), &ext_jb);

    let rules = vec![
        RuleEntry {
            key: "ff".to_string(),
            app: "Firefox".to_string(),
            desc: "Cache".to_string(),
            kind: "SafeCache".to_string(),
            admin: false,
            impact: "".to_string(),
            items: vec![RuleItem {
                item_type: "firefox".to_string(),
                path: ff_root.to_string_lossy().to_string(),
                filter: None,
                top_only: false,
                whole: false,
                old_days: 0,
            }],
        },
        RuleEntry {
            key: "jb".to_string(),
            app: "JetBrains".to_string(),
            desc: "IDE caches".to_string(),
            kind: "Rebuildable".to_string(),
            admin: false,
            impact: "".to_string(),
            items: vec![RuleItem {
                item_type: "jetbrains".to_string(),
                path: jb_root.to_string_lossy().to_string(),
                filter: None,
                top_only: false,
                whole: false,
                old_days: 0,
            }],
        },
    ];
    let os = if cfg!(windows) {
        TargetOs::Windows
    } else {
        TargetOs::Macos
    };
    let targets = expand_rule_targets(&rules, &TokenContext::default(), os);
    let paths: Vec<String> = targets
        .iter()
        .map(|t| t.path.to_string_lossy().to_lowercase().replace('\\', "/"))
        .collect();

    assert_eq!(
        paths.iter().filter(|p| p.contains("abc.default-release")).count(),
        3
    );
    assert!(!paths.iter().any(|p| p.contains("linked.profile")));
    assert_eq!(
        paths.iter().filter(|p| p.contains("rustrover2026/caches")).count(),
        1
    );
    assert!(!paths.iter().any(|p| p.contains("nocacheide")));
    assert!(!paths.iter().any(|p| p.contains("linkedide")));
}

// ============================================================================
// 2. Layer 2 & Layer 3 Safety Kernel (18 tests)
// ============================================================================

#[test]
fn denylist_blocks_wechat_4x_qq_tencent_telegram_whatsapp() {
    assert!(is_kernel_protected_str(r"C:\Users\demo\Documents\WeChat Files\wxid"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\Documents\xwechat_files\wxid4"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\Documents\Tencent Files\123456"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Roaming\Telegram Desktop\tdata"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Local\WhatsApp\data"));
}

#[test]
fn denylist_blocks_appdata_chat_dirs_and_library_chat_dirs() {
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Roaming\QQ\Cache\x.bin"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Roaming\QQEX\Code Cache\a.bin"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Local\WeMeetApp"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Local\WXWork\Data"));
    assert!(is_kernel_protected_str(r"C:\Users\demo\AppData\Roaming\Tencent\foo"));
    assert!(is_kernel_protected_str("/Users/demo/Library/Application Support/WeChat"));
    assert!(is_kernel_protected_str("/Users/demo/Library/Caches/QQ"));
}

#[test]
fn denylist_blocks_trash_recycle_bin_and_keychains() {
    assert!(is_kernel_protected_str(r"C:\$Recycle.Bin\S-1-5-21\item"));
    assert!(is_kernel_protected_str("/Users/demo/.Trash/file.txt"));
    assert!(is_kernel_protected_str("/Users/demo/Library/Keychains/login.keychain-db"));
}

#[test]
fn denylist_blocks_browser_credentials_and_cachestorage() {
    assert!(is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Cookies"
    ));
    assert!(is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Login Data"
    ));
    assert!(is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Bookmarks"
    ));
    assert!(is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Local Storage\leveldb"
    ));
    assert!(is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Service Worker\CacheStorage"
    ));
}

#[test]
fn denylist_does_not_false_positive_on_qqmusic_chrome_cache_or_reg_keys() {
    assert!(!is_kernel_protected_str(r"C:\Users\demo\AppData\Roaming\QQMusic\Cache"));
    assert!(!is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Cache"
    ));
    assert!(!is_kernel_protected_str(
        r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Service Worker\ScriptCache"
    ));
    assert!(!is_kernel_protected_str(
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZZ"
    ));
}

#[test]
fn path_guard_rejects_drive_roots_and_windows_system_user_roots() {
    let ctx = windows_ctx();
    for bad in [
        r"C:\",
        r"D:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Windows\SysWOW64",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"C:\Users",
        r"C:\Users\Public",
        r"C:\Users\demo",
        r"C:\Users\demo\AppData\Local",
        r"C:\Users\demo\AppData\Roaming",
        r"C:\Users\demo\Documents",
    ] {
        assert!(!is_path_guard_safe_str(bad, Some(&ctx)), "should reject {}", bad);
    }
}

#[test]
fn path_guard_rejects_posix_and_macos_critical_roots() {
    let ctx = macos_ctx();
    for bad in [
        "/",
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/var",
        "/Library",
        "/Applications",
        "/Users",
        "/Volumes",
        "/Users/demo",
        "/Users/demo/Library",
        "/Users/demo/Library/Caches",
        "/Users/demo/Library/Logs",
        "/Users/demo/Library/Application Support",
        "/Users/demo/Library/Preferences",
        "/Users/demo/Documents",
        "/Users/demo/Desktop",
        "/Users/demo/Downloads",
    ] {
        assert!(!is_path_guard_safe_str(bad, Some(&ctx)), "should reject {}", bad);
    }
}

#[test]
fn path_guard_rejects_relative_unc_bare_drive_and_empty() {
    let ctx = windows_ctx();
    for bad in [
        "",
        "   ",
        "relative/path",
        r"relative\path",
        "C:",
        r"\\server\share\folder",
        "//server/share/folder",
        r"HKEY_CURRENT_USER\Software\Foo\Bar",
    ] {
        assert!(!is_path_guard_safe_str(bad, Some(&ctx)), "should reject {}", bad);
    }
}

#[test]
fn path_guard_catches_dotdot_traversal_escape() {
    let ctx = windows_ctx();
    assert!(!is_path_guard_safe_str(
        r"C:\Users\demo\AppData\Local\Temp\..\..\..",
        Some(&ctx)
    ));
    assert!(!is_path_guard_safe_str(
        r"C:\Users\demo\AppData\Local\Foo\..\..\..\Documents\xwechat_files\wxid",
        Some(&ctx)
    ));
    assert!(!is_path_guard_safe_str(
        "/Users/demo/Library/Caches/../../..",
        Some(&macos_ctx())
    ));
}

#[test]
fn path_guard_protects_app_self_dir_and_allows_normal_cache() {
    let ctx = windows_ctx();
    assert!(!is_path_guard_safe_str(r"C:\Tools\ClearSpace", Some(&ctx)));
    assert!(!is_path_guard_safe_str(r"C:\Tools\ClearSpace\logs", Some(&ctx)));
    assert!(is_path_guard_safe_str(
        r"C:\Users\demo\AppData\Local\Temp\mycache",
        Some(&ctx)
    ));
    assert!(is_path_guard_safe_str(
        "/Users/demo/Library/Caches/Homebrew",
        Some(&macos_ctx())
    ));
}

#[test]
fn normalize_lexical_path_handles_windows_posix_and_dots() {
    assert_eq!(
        normalize_lexical_path(r"c:/Windows\..\Windows\Temp/"),
        r"C:\Windows\Temp"
    );
    assert_eq!(
        normalize_lexical_path(r"\\?\C:\Users\demo\foo\"),
        r"C:\Users\demo\foo"
    );
    assert_eq!(normalize_lexical_path("/Users/demo/a/../b/"), "/Users/demo/b");
    assert_eq!(normalize_lexical_path("/"), "/");
    assert_eq!(normalize_lexical_path(r"c:\"), r"C:\");
}

#[test]
fn reg_key_guard_allows_deep_leaf_and_blocks_trunks_and_shallow() {
    assert!(is_reg_key_guard_safe(
        r"HKEY_CURRENT_USER\Software\ZZVendor\ZZProduct\Uninstall\ZZ"
    ));
    assert!(is_reg_key_guard_safe(
        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ZZSvc"
    ));
    assert!(is_reg_key_guard_safe(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZZ"
    ));
    // Blocked: trunk keys, parents of trunks, shallow, HKCR, PSDrive prefix, empty
    assert!(!is_reg_key_guard_safe(
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    ));
    assert!(!is_reg_key_guard_safe(
        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet"
    ));
    assert!(!is_reg_key_guard_safe(r"HKEY_CURRENT_USER\Software\ZZVendor"));
    assert!(!is_reg_key_guard_safe(
        r"HKEY_CLASSES_ROOT\CLSID\{zz}\InprocServer32"
    ));
    assert!(!is_reg_key_guard_safe(r"HKCU:\Software\ZZVendor\ZZProduct\X"));
    assert!(!is_reg_key_guard_safe(""));
}

#[test]
fn reg_value_guard_only_allows_run_and_runonce_values() {
    assert!(is_reg_value_guard_safe(
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "ZZApp"
    ));
    assert!(is_reg_value_guard_safe(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "ZZOnce"
    ));
    assert!(!is_reg_value_guard_safe(
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ZZ",
        "DisplayName"
    ));
    assert!(!is_reg_value_guard_safe(
        r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ""
    ));
    assert!(!is_reg_value_guard_safe(
        r"HKEY_CLASSES_ROOT\Software\Foo\Run",
        "Val"
    ));
}

#[test]
fn tree_op_scan_never_counts_child_link_target() {
    let fx = TempDir::new("child_link_scan");
    let root = fx.path().join("A");
    let canary_dir = fx.path().join("B").join("canary");
    write_file(&root.join("f.txt"), b"123");
    write_file(&root.join("sub").join("g.txt"), b"4567");
    write_file(&canary_dir.join("keep.txt"), b"SECRET_CANARY");
    create_dir_link(&root.join("link"), &canary_dir);

    let res = tree_operation(&root, &TreeOpOptions::default(), None);
    assert!(res.found);
    assert_eq!(res.files, 2);
    assert_eq!(res.bytes, 7);
    assert_eq!(res.links_skipped, 1);
    assert!(!res.root_was_link);
}

#[test]
fn tree_op_keep_root_remove_dirs_removes_child_link_only_leaving_canary() {
    let fx = TempDir::new("child_link_clear");
    let root = fx.path().join("A");
    let canary_dir = fx.path().join("B").join("canary");
    let canary_file = canary_dir.join("keep.txt");
    write_file(&root.join("f.txt"), b"123");
    write_file(&root.join("sub").join("g.txt"), b"4567");
    write_file(&canary_file, b"SECRET_CANARY");
    let link_path = root.join("link");
    create_dir_link(&link_path, &canary_dir);

    let opts = TreeOpOptions {
        delete: true,
        keep_root: true,
        remove_dirs: true,
        ..TreeOpOptions::default()
    };
    let res = tree_operation(&root, &opts, None);
    assert_eq!(res.deleted, 2);
    assert_eq!(res.freed, 7);
    assert_eq!(res.links_removed, 1);
    assert!(root.exists());
    assert!(link_path.symlink_metadata().is_err(), "link entry itself should be removed");
    assert!(canary_file.exists(), "target canary file MUST survive");
    assert_eq!(fs::read(&canary_file).unwrap(), b"SECRET_CANARY");
}

#[test]
fn tree_op_whole_dir_removes_root_and_child_link_leaving_canary() {
    let fx = TempDir::new("child_link_whole");
    let root = fx.path().join("A");
    let canary_dir = fx.path().join("B").join("canary");
    let canary_file = canary_dir.join("keep.txt");
    write_file(&root.join("f.txt"), b"hello");
    write_file(&canary_file, b"CANARY_INTACT");
    create_dir_link(&root.join("link"), &canary_dir);

    let opts = TreeOpOptions {
        delete: true,
        keep_root: false,
        remove_dirs: true,
        ..TreeOpOptions::default()
    };
    let res = tree_operation(&root, &opts, None);
    assert_eq!(res.deleted, 1);
    assert_eq!(res.links_removed, 1);
    assert!(!root.exists());
    assert!(canary_file.exists(), "target canary MUST survive whole-dir delete");
}

#[test]
fn tree_op_root_link_never_traversed_and_removed_safely() {
    let fx = TempDir::new("root_link");
    let canary_dir = fx.path().join("real_target");
    let canary_file = canary_dir.join("important.docx");
    write_file(&canary_file, b"USER_DOC");
    let root_link = fx.path().join("root_link");
    create_dir_link(&root_link, &canary_dir);

    // Scan refuses to enter root link
    let dry = tree_operation(&root_link, &TreeOpOptions::default(), None);
    assert!(dry.found);
    assert!(dry.root_was_link);
    assert_eq!(dry.files, 0);
    assert_eq!(dry.bytes, 0);
    assert_eq!(dry.links_skipped, 1);

    // Delete removes ONLY the link itself
    let del = tree_operation(
        &root_link,
        &TreeOpOptions {
            delete: true,
            keep_root: false,
            remove_dirs: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert!(del.root_was_link);
    assert_eq!(del.links_removed, 1);
    assert_eq!(del.deleted, 0);
    assert!(root_link.symlink_metadata().is_err());
    assert!(canary_file.exists(), "target behind root link MUST survive");
}

#[test]
fn tree_op_delete_refuses_wechat_files_and_drive_root() {
    let fx = TempDir::new("refuse_protected");
    let wechat = fx.path().join("WeChat Files").join("wxid");
    let msg = wechat.join("msg.db");
    write_file(&msg, b"CHAT_DATA");

    let r1 = tree_operation(
        &wechat,
        &TreeOpOptions {
            delete: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(r1.failed, 1);
    assert_eq!(r1.deleted, 0);
    assert!(msg.exists());

    let root = if cfg!(windows) {
        PathBuf::from(r"C:\")
    } else {
        PathBuf::from("/")
    };
    let r2 = tree_operation(
        &root,
        &TreeOpOptions {
            delete: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(r2.failed, 1);
    assert_eq!(r2.deleted, 0);
}

// ============================================================================
// 3. Concurrent Scanner & Dry-Run / Execute Parity (10 tests)
// ============================================================================

#[test]
fn wildcard_match_case_insensitive_star_and_question() {
    assert!(wildcard_match("thumbcache_*.db", "ThumbCache_1024.DB"));
    assert!(wildcard_match("*.log", "app.LOG"));
    assert!(wildcard_match("a?c.tmp", "aXc.tmp"));
    assert!(!wildcard_match("a?c.tmp", "ac.tmp"));
    assert!(!wildcard_match("thumbcache_*.db", "iconcache_16.db"));
    assert!(wildcard_match("*", "anything.bin"));
    assert!(wildcard_match("a*b*c", "axxxbyyyc"));
    assert!(!wildcard_match("a*b*c", "axxxbyyy"));
}

#[test]
fn tree_op_aged_cutoff_deletes_old_nested_and_readonly_keeps_new_and_links() {
    let fx = TempDir::new("aged");
    let root = fx.path().join("T");
    let canary_dir = fx.path().join("canary");
    let canary_file = canary_dir.join("keep.txt");
    write_file(&canary_file, b"keep");

    let old_file = root.join("old.txt");
    let old_nested = root.join("sub").join("older.dat");
    let new_file = root.join("new.txt");
    write_file(&old_file, b"old"); // 3
    write_file(&old_nested, b"older"); // 5
    write_file(&new_file, b"new");
    create_dir_link(&root.join("link"), &canary_dir);

    // Wait briefly so cutoff cleanly separates old files from new_file
    std::thread::sleep(Duration::from_millis(60));
    let cutoff = SystemTime::now();
    std::thread::sleep(Duration::from_millis(60));
    write_file(&new_file, b"new_updated");

    // Mark old_file read-only to verify read-only fallback removal
    let mut perms = fs::metadata(&old_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&old_file, perms).unwrap();

    let dry = tree_operation(
        &root,
        &TreeOpOptions {
            cutoff: Some(cutoff),
            delete: false,
            keep_root: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(dry.files, 2);
    assert_eq!(dry.bytes, 8);

    let exec = tree_operation(
        &root,
        &TreeOpOptions {
            cutoff: Some(cutoff),
            delete: true,
            keep_root: true,
            remove_dirs: false,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(exec.deleted, dry.files);
    assert_eq!(exec.freed, dry.bytes);
    assert!(!old_file.exists());
    assert!(!old_nested.exists());
    assert!(new_file.exists());
    assert!(root.join("sub").exists(), "aged cleanup preserves dirs");
    assert!(root.join("link").symlink_metadata().is_ok(), "aged cleanup preserves links");
    assert!(canary_file.exists());
}

#[test]
fn tree_op_filter_and_top_only_parity() {
    let fx = TempDir::new("filter_top");
    let root = fx.path().join("F");
    write_file(&root.join("a.log"), b"aaaa");
    write_file(&root.join("b.tmp"), b"bb");
    write_file(&root.join("sub").join("c.log"), b"ccc");

    let dry = tree_operation(
        &root,
        &TreeOpOptions {
            filter: Some("*.log".to_string()),
            top_only: true,
            delete: false,
            keep_root: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(dry.files, 1);
    assert_eq!(dry.bytes, 4);

    let exec = tree_operation(
        &root,
        &TreeOpOptions {
            filter: Some("*.log".to_string()),
            top_only: true,
            delete: true,
            keep_root: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(exec.deleted, 1);
    assert_eq!(exec.freed, 4);
    assert!(!root.join("a.log").exists());
    assert!(root.join("b.tmp").exists());
    assert!(root.join("sub").join("c.log").exists());
}

#[test]
fn tree_op_handles_single_file_target() {
    let fx = TempDir::new("single_file");
    let dmp = fx.path().join("MEMORY.DMP");
    write_file(&dmp, b"dumpdata1234");

    let dry = tree_operation(&dmp, &TreeOpOptions::default(), None);
    assert!(dry.found);
    assert_eq!(dry.files, 1);
    assert_eq!(dry.bytes, 12);

    let exec = tree_operation(
        &dmp,
        &TreeOpOptions {
            delete: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(exec.deleted, 1);
    assert_eq!(exec.freed, 12);
    assert!(!dmp.exists());
}

#[test]
fn tree_op_handles_deeply_nested_directory() {
    let fx = TempDir::new("deep_dir");
    let root = fx.path().join("LP");
    let mut cur = root.clone();
    for i in 0..22 {
        cur = cur.join(format!("d{}_xxxxxxxx", i));
    }
    let deep_file = cur.join("leaf.cache");
    write_file(&deep_file, b"deep");

    let dry = tree_operation(&root, &TreeOpOptions::default(), None);
    assert_eq!(dry.files, 1);
    assert_eq!(dry.bytes, 4);

    let exec = tree_operation(
        &root,
        &TreeOpOptions {
            delete: true,
            keep_root: false,
            remove_dirs: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(exec.deleted, 1);
    assert_eq!(exec.freed, 4);
    assert!(!root.exists());
}

#[test]
fn tree_op_nonexistent_path_returns_not_found() {
    let fx = TempDir::new("nonexistent");
    let missing = fx.path().join("does_not_exist");
    let res = tree_operation(&missing, &TreeOpOptions::default(), None);
    assert!(!res.found);
    assert_eq!(res.files, 0);
    assert_eq!(res.bytes, 0);
    assert_eq!(res.failed, 0);
}

#[test]
fn dry_run_and_execute_have_exact_byte_and_count_parity() {
    let fx = TempDir::new("parity");
    let root = fx.path().join("Cache");
    let canary_dir = fx.path().join("outside");
    write_file(&root.join("a.bin"), &vec![1u8; 128]);
    write_file(&root.join("sub").join("b.bin"), &vec![2u8; 512]);
    write_file(&root.join("sub").join("deep").join("c.bin"), &vec![3u8; 256]);
    write_file(&canary_dir.join("keep.bin"), b"stay");
    create_dir_link(&root.join("sub").join("link"), &canary_dir);

    let dry = tree_operation(
        &root,
        &TreeOpOptions {
            delete: false,
            keep_root: true,
            remove_dirs: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    let exec = tree_operation(
        &root,
        &TreeOpOptions {
            delete: true,
            keep_root: true,
            remove_dirs: true,
            ..TreeOpOptions::default()
        },
        None,
    );
    assert_eq!(dry.files, 3);
    assert_eq!(dry.bytes, 896);
    assert_eq!(exec.deleted, dry.files);
    assert_eq!(exec.freed, dry.bytes);
    assert!(canary_dir.join("keep.bin").exists());
}

#[test]
fn parallel_scanner_returns_deterministic_order_and_progress() {
    let fx = TempDir::new("parallel_scan");
    let mut targets = Vec::new();
    for i in 0..24 {
        let dir = fx.path().join(format!("cache_{:02}", i));
        write_file(&dir.join("f.bin"), &vec![0u8; (i + 1) * 10]);
        targets.push(ExpandedTarget {
            rule_key: format!("rule_{:02}", i),
            app: format!("App{}", i),
            desc: "Cache".to_string(),
            evidence_kind: EvidenceKind::SafeCache,
            needs_admin: false,
            impact: "Safe".to_string(),
            path: dir,
            filter: None,
            top_only: false,
            whole: false,
            old_days: 0,
        });
    }

    let progress_events = Mutex::new(Vec::new());
    let cb = |p: ScanProgress| {
        progress_events.lock().unwrap().push(p.completed);
    };
    let items = scan_targets_parallel(&targets, &TokenContext::default(), Some(4), Some(&cb));
    assert_eq!(items.len(), 24);
    for (i, item) in items.iter().enumerate() {
        assert_eq!(item.group_key, format!("rule_{:02}", i));
        assert_eq!(item.bytes, ((i + 1) * 10) as u64);
        assert_eq!(item.files, 1);
        assert_eq!(item.action, CleanAction::Clear);
    }
    let mut done_nums = progress_events.into_inner().unwrap();
    done_nums.sort();
    assert_eq!(done_nums, (1..=24).collect::<Vec<_>>());
}

#[test]
fn scan_rule_packs_runs_end_to_end_on_synthetic_windows_tree() {
    let fx = TempDir::new("e2e_win_scan");
    let local = fx.path().join("Local");
    let roaming = fx.path().join("Roaming");
    let profile = fx.path().join("Profile");
    write_file(&local.join("uv").join("cache").join("pkg.whl"), b"wheel");
    write_file(&roaming.join("Code").join("Cache").join("c.bin"), b"vscode");
    write_file(
        &local
            .join("Microsoft")
            .join("Windows")
            .join("Explorer")
            .join("thumbcache_32.db"),
        b"thumb",
    );
    write_file(
        &local
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default")
            .join("Cache")
            .join("data_0"),
        b"chrome",
    );
    // Browser cookies MUST never be scanned
    write_file(
        &local
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default")
            .join("Cookies"),
        b"cookie_secret",
    );

    let ctx = TokenContext {
        local: Some(local.to_string_lossy().to_string()),
        roaming: Some(roaming.to_string_lossy().to_string()),
        profile: Some(profile.to_string_lossy().to_string()),
        ..TokenContext::default()
    };
    let rule_set = load_rule_packs_from_dir(&rules_dir(), TargetOs::Windows).unwrap();
    let host_os = if cfg!(windows) {
        TargetOs::Windows
    } else {
        TargetOs::Macos
    };
    let items = scan_rule_packs(&rule_set, &ctx, host_os, Some(2));

    assert!(items.iter().any(|i| i.group_key == "dev_uv" && i.bytes == 5));
    assert!(items
        .iter()
        .any(|i| i.group_key == "win_vscode" && i.bytes == 6));
    assert!(items
        .iter()
        .any(|i| i.group_key == "win_thumb" && i.action == CleanAction::Filtered));
    assert!(items
        .iter()
        .any(|i| i.group_key == "win_chrome" && i.bytes == 6));
    assert!(!items
        .iter()
        .any(|i| i.path.to_lowercase().contains("cookies")));
}

#[test]
fn scan_targets_parallel_handles_empty_input_and_missing_dirs() {
    let fx = TempDir::new("parallel_empty");
    assert!(scan_targets_parallel(&[], &TokenContext::default(), None, None).is_empty());

    let targets = vec![ExpandedTarget {
        rule_key: "missing".to_string(),
        app: "Missing".to_string(),
        desc: "Missing".to_string(),
        evidence_kind: EvidenceKind::SafeCache,
        needs_admin: false,
        impact: "".to_string(),
        path: fx.path().join("nope"),
        filter: None,
        top_only: false,
        whole: false,
        old_days: 0,
    }];
    assert!(scan_targets_parallel(&targets, &TokenContext::default(), Some(2), None).is_empty());
}

#[test]
fn parallel_work_stealing_scanner_matches_tree_operation_parity() {
    let fx = TempDir::new("ws_parity");
    let big = fx.path().join("big_store");
    let canary_dir = fx.path().join("outside_canary");
    write_file(&canary_dir.join("secret.docx"), b"CANARY");
    for d in 0..8 {
        for f in 0..5 {
            write_file(
                &big.join(format!("sub_{}", d)).join(format!("file_{}.bin", f)),
                &vec![42u8; (d + 1) * 100 + f],
            );
        }
    }
    write_file(&big.join("top.log"), b"toplog");
    create_dir_link(&big.join("sub_0").join("link_to_canary"), &canary_dir);

    let aged_dir = fx.path().join("aged_tmp");
    write_file(&aged_dir.join("fresh.tmp"), b"fresh");

    let targets = vec![
        ExpandedTarget {
            rule_key: "ws_big".to_string(),
            app: "Store".to_string(),
            desc: "Big tree".to_string(),
            evidence_kind: EvidenceKind::Rebuildable,
            needs_admin: false,
            impact: "".to_string(),
            path: big.clone(),
            filter: None,
            top_only: false,
            whole: false,
            old_days: 0,
        },
        ExpandedTarget {
            rule_key: "ws_filter".to_string(),
            app: "Log".to_string(),
            desc: "Top log".to_string(),
            evidence_kind: EvidenceKind::SafeCache,
            needs_admin: false,
            impact: "".to_string(),
            path: big.clone(),
            filter: Some("*.log".to_string()),
            top_only: true,
            whole: false,
            old_days: 0,
        },
        ExpandedTarget {
            rule_key: "ws_aged".to_string(),
            app: "Temp".to_string(),
            desc: "Old temp".to_string(),
            evidence_kind: EvidenceKind::Expired,
            needs_admin: false,
            impact: "".to_string(),
            path: aged_dir,
            filter: None,
            top_only: false,
            whole: false,
            old_days: 2,
        },
    ];

    let tree_big = tree_operation(&big, &TreeOpOptions::default(), None);
    let items = scan_targets_parallel(&targets, &TokenContext::default(), Some(4), None);

    let big_item = items.iter().find(|i| i.group_key == "ws_big").unwrap();
    assert_eq!(big_item.files, tree_big.files);
    assert_eq!(big_item.bytes, tree_big.bytes);
    assert_eq!(big_item.action, CleanAction::Clear);

    let filter_item = items.iter().find(|i| i.group_key == "ws_filter").unwrap();
    assert_eq!(filter_item.files, 1);
    assert_eq!(filter_item.bytes, 6);
    assert_eq!(filter_item.action, CleanAction::Filtered);

    // Fresh file in aged_dir must NOT be matched by 2-day cutoff.
    assert!(items.iter().all(|i| i.group_key != "ws_aged"));
}

// ============================================================================
// 4. Content-Aware Guard (8 tests)
// ============================================================================

#[test]
fn content_guard_clean_junk_folder_has_no_user_data() {
    let fx = TempDir::new("cg_junk");
    write_file(&fx.path().join("a.log"), b"log");
    write_file(&fx.path().join("b.tmp"), b"tmp");
    write_file(&fx.path().join("sub").join("c.cache"), b"cache");

    let profile = inspect_folder_content(fx.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert_eq!(profile.sampled_files, 3);
    assert_eq!(profile.junk_files, 3);
    assert_eq!(profile.user_data_files, 0);
    assert!(!profile.has_user_data);
    assert!(profile.first_user_ext.is_empty());
}

#[test]
fn content_guard_detects_documents() {
    let fx = TempDir::new("cg_docs");
    write_file(&fx.path().join("report.docx"), b"doc");
    write_file(&fx.path().join("invoice.PDF"), b"pdf");

    let p = inspect_folder_content(fx.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert!(p.has_user_data);
    assert_eq!(p.user_data_files, 2);
    assert!(p.first_user_ext == ".docx" || p.first_user_ext == ".pdf");
}

#[test]
fn content_guard_detects_source_code_and_photos() {
    let fx_code = TempDir::new("cg_code");
    write_file(&fx_code.path().join("main.rs"), b"fn main(){}");
    let p_code = inspect_folder_content(fx_code.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert!(p_code.has_user_data);
    assert_eq!(p_code.first_user_ext, ".rs");

    let fx_photo = TempDir::new("cg_photo");
    write_file(&fx_photo.path().join("vacation.JPG"), b"img");
    write_file(&fx_photo.path().join("design.psd"), b"psd");
    let p_photo = inspect_folder_content(fx_photo.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert!(p_photo.has_user_data);
    assert_eq!(p_photo.user_data_files, 2);
}

#[test]
fn content_guard_detects_saves_dbs_keys_and_archives() {
    let cases = [
        ("slot1.sav", ".sav"),
        ("app.sqlite3", ".sqlite3"),
        ("vault.kdbx", ".kdbx"),
        ("cert.pem", ".pem"),
        ("backup.7z", ".7z"),
        (".env", ".env"),
        ("ext4.vhdx", ".vhdx"),
        ("disk.vmdk", ".vmdk"),
        ("vm.qcow2", ".qcow2"),
    ];
    for (fname, expected_ext) in cases {
        let fx = TempDir::new("cg_sensitive");
        write_file(&fx.path().join(fname), b"data");
        let p = inspect_folder_content(fx.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
        assert!(p.has_user_data, "failed to flag {}", fname);
        assert_eq!(p.first_user_ext, expected_ext);
    }

    // Extensionless game saves inside `Saves/` directory must also trigger warning.
    let fx_save = TempDir::new("cg_save_dir");
    write_file(
        &fx_save.path().join("Saves").join("farm_123").join("SaveGameInfo"),
        b"<SaveGame/>",
    );
    let p_save = inspect_folder_content(fx_save.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert!(p_save.has_user_data, "failed to flag Saves/ directory");
    assert_eq!(p_save.first_user_ext, "Saves/");
    assert!(p_save.user_data_files >= 2);
}

#[test]
fn content_guard_extension_helpers_are_case_insensitive() {
    assert!(is_user_data_extension(".docx"));
    assert!(is_user_data_extension("DOCX"));
    assert!(is_user_data_extension(".RS"));
    assert!(is_user_data_extension(".Sav"));
    assert!(!is_user_data_extension(".tmp"));
    assert!(!is_user_data_extension(".log"));
    assert!(is_junk_extension(".LOG"));
    assert!(is_junk_extension("tmp"));
    assert!(!is_junk_extension(".pdf"));
}

#[test]
fn content_guard_enforces_200_file_sample_cap() {
    let fx = TempDir::new("cg_cap");
    for i in 0..350 {
        write_file(&fx.path().join(format!("f_{:03}.log", i)), b"x");
    }
    let p200 = inspect_folder_content(fx.path(), DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert_eq!(p200.sampled_files, 200);
    assert_eq!(p200.junk_files, 200);
    assert!(!p200.has_user_data);

    let p50 = inspect_folder_content(fx.path(), 50);
    assert_eq!(p50.sampled_files, 50);
    assert_eq!(inspect_folder_content(fx.path(), 0).sampled_files, 0);
}

#[test]
fn content_guard_skips_child_junction_to_secret_docx() {
    let fx = TempDir::new("cg_child_link");
    let root = fx.path().join("sample_root");
    let target = fx.path().join("secret_target");
    fs::create_dir_all(&root).unwrap();
    write_file(&target.join("secret.docx"), b"keep");
    create_dir_link(&root.join("link"), &target);

    let p = inspect_folder_content(&root, DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert_eq!(p.sampled_files, 0);
    assert!(!p.has_user_data);
}

#[test]
fn content_guard_skips_root_junction_to_secret_docx() {
    let fx = TempDir::new("cg_root_link");
    let target = fx.path().join("secret_target");
    write_file(&target.join("secret.docx"), b"keep");
    let root_link = fx.path().join("root_link");
    create_dir_link(&root_link, &target);

    let p = inspect_folder_content(&root_link, DEFAULT_CONTENT_SAMPLE_LIMIT);
    assert_eq!(p.sampled_files, 0);
    assert!(!p.has_user_data);
}

// ============================================================================
// 5. 4-Tier Smart Planner, Policy & Fingerprint Memory (12 tests)
// ============================================================================

#[test]
fn base_tier_resolves_junk_evidence_kinds() {
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Aged;
            i.evidence_kind = EvidenceKind::Expired;
        })),
        CleanTier::AutoSafe
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::SafeCache;
        })),
        CleanTier::AutoSafe
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::Rebuildable;
        })),
        CleanTier::PromptCard
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::WinSxS;
            i.evidence_kind = EvidenceKind::DeepAction;
        })),
        CleanTier::PromptCard
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.action = CleanAction::None;
            i.evidence_kind = EvidenceKind::UserData;
        })),
        CleanTier::Never
    );
}

#[test]
fn base_tier_resolves_residue_rules_conservatively() {
    // Old PathLinked under Program Files with no live refs -> AutoSafe
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::Folder;
            i.evidence_kind = EvidenceKind::PathLinked;
            i.under_program_files = true;
            i.live_refs = false;
            i.age_days = 60;
        })),
        CleanTier::AutoSafe
    );
    // Recent PathLinked (<30d) -> PromptCard
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::Folder;
            i.evidence_kind = EvidenceKind::PathLinked;
            i.under_program_files = true;
            i.live_refs = false;
            i.age_days = 5;
        })),
        CleanTier::PromptCard
    );
    // Service -> always PromptCard
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::Service;
            i.evidence_kind = EvidenceKind::DeadPath;
            i.drive_present = true;
        })),
        CleanTier::PromptCard
    );
    // Desktop shortcut / missing drive / non-explicit path -> PromptCard
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::File;
            i.evidence_kind = EvidenceKind::DeadPath;
            i.group_key = "lnk-desktop".to_string();
        })),
        CleanTier::PromptCard
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::RegKey;
            i.evidence_kind = EvidenceKind::DeadPath;
            i.drive_present = false;
        })),
        CleanTier::PromptCard
    );
    assert_eq!(
        resolve_base_tier(&make_item(|i| {
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::RegKey;
            i.evidence_kind = EvidenceKind::DeadPath;
            i.explicit_path = true;
            i.drive_present = true;
        })),
        CleanTier::AutoSafe
    );
}

#[test]
fn base_tier_forces_never_on_kernel_protected_path() {
    let it = make_item(|i| {
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::SafeCache;
        i.path = r"C:\Users\demo\Documents\xwechat_files\wxid".to_string();
    });
    assert_eq!(resolve_base_tier(&it), CleanTier::Never);
}

#[test]
fn smart_plan_routes_all_four_tiers_and_sorts_cards_descending() {
    let fx = TempDir::new("planner_4tier");
    let clean_dir = fx.path().join("clean_old_app");
    write_file(&clean_dir.join("cache.log"), b"log");
    let dirty_dir = fx.path().join("old_game");
    write_file(&dirty_dir.join("save01.sav"), b"save");

    let items = vec![
        make_item(|i| {
            i.app = "Chrome".to_string();
            i.group_key = "win_chrome".to_string();
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::SafeCache;
            i.bytes = 50 * MB;
            i.path = fx.path().join("chrome").to_string_lossy().to_string();
        }),
        make_item(|i| {
            i.app = "WinUpdate".to_string();
            i.group_key = "win_wu".to_string();
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::SafeCache;
            i.needs_admin = true;
            i.bytes = 120 * MB;
        }),
        make_item(|i| {
            i.app = "HuggingFace".to_string();
            i.group_key = "dev_huggingface".to_string();
            i.desc = "AI models".to_string();
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::Rebuildable;
            i.bytes = 500 * MB;
        }),
        make_item(|i| {
            i.app = "OldGame".to_string();
            i.group_key = "folder:oldgame".to_string();
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::Folder;
            i.evidence_kind = EvidenceKind::PathLinked;
            i.under_program_files = true;
            i.age_days = 90;
            i.bytes = 100 * MB;
            i.path = dirty_dir.to_string_lossy().to_string();
        }),
        make_item(|i| {
            i.app = "TinyApp".to_string();
            i.group_key = "dyn:tiny".to_string();
            i.engine = ScanEngine::Junk;
            i.action = CleanAction::Clear;
            i.evidence_kind = EvidenceKind::Rebuildable;
            i.bytes = 10 * KB;
        }),
        make_item(|i| {
            i.app = "TinyRes".to_string();
            i.group_key = "folder:tiny".to_string();
            i.engine = ScanEngine::Residue;
            i.action = CleanAction::Folder;
            i.evidence_kind = EvidenceKind::NameOnly;
            i.bytes = 50 * KB;
        }),
    ];

    let plan = build_smart_plan(
        &items,
        &PolicySettings::default(),
        &PlannerCapabilities::default(),
    );
    assert_eq!(plan.auto_safe.len(), 1);
    assert_eq!(plan.auto_safe[0].app, "Chrome");
    assert_eq!(plan.auto_safe_bytes, 50 * MB);
    assert_eq!(plan.admin_locked.len(), 1);
    assert_eq!(plan.admin_locked_bytes, 120 * MB);
    assert_eq!(plan.prompt_cards.len(), 2);
    assert_eq!(plan.prompt_cards[0].bytes, 500 * MB);
    assert_eq!(plan.prompt_cards[1].bytes, 100 * MB);
    assert_eq!(plan.prompt_cards[1].kind, "residue_warn");
    assert!(plan.prompt_cards[1]
        .warning
        .as_deref()
        .unwrap_or("")
        .contains(".sav"));
    assert_eq!(plan.hidden_noise_count, 2);
}

#[test]
fn smart_plan_keeps_clean_path_linked_folder_in_auto_safe() {
    let fx = TempDir::new("clean_path_linked");
    let clean_dir = fx.path().join("clean_old");
    write_file(&clean_dir.join("a.log"), b"log");
    write_file(&clean_dir.join("b.tmp"), b"tmp");

    let item = make_item(|i| {
        i.app = "CleanOld".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::PathLinked;
        i.under_program_files = true;
        i.live_refs = false;
        i.age_days = 120;
        i.bytes = 40 * MB;
        i.path = clean_dir.to_string_lossy().to_string();
    });

    let plan = build_smart_plan(
        &[item],
        &PolicySettings::default(),
        &PlannerCapabilities::default(),
    );
    assert_eq!(plan.auto_safe.len(), 1);
    assert!(plan.prompt_cards.is_empty());
}

#[test]
fn smart_plan_demotes_path_linked_folder_with_code_file() {
    let fx = TempDir::new("code_path_linked");
    let dir = fx.path().join("dev_residue");
    write_file(&dir.join("src").join("lib.rs"), b"pub fn x(){}");

    let item = make_item(|i| {
        i.app = "DevResidue".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::PathLinked;
        i.under_program_files = true;
        i.live_refs = false;
        i.age_days = 60;
        i.bytes = 30 * MB;
        i.path = dir.to_string_lossy().to_string();
    });

    let plan = build_smart_plan(
        &[item],
        &PolicySettings::default(),
        &PlannerCapabilities::default(),
    );
    assert!(plan.auto_safe.is_empty());
    assert_eq!(plan.prompt_cards.len(), 1);
    assert_eq!(plan.prompt_cards[0].kind, "residue_warn");
    assert!(plan.prompt_cards[0].undoable);
    assert!(plan.prompt_cards[0]
        .warning
        .as_deref()
        .unwrap_or("")
        .contains(".rs"));
}

#[test]
fn smart_plan_name_only_folder_threshold_20mb() {
    let small = make_item(|i| {
        i.app = "SmallRes".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::NameOnly;
        i.bytes = 19 * MB;
    });
    let big = make_item(|i| {
        i.app = "BigRes".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::NameOnly;
        i.bytes = 20 * MB;
    });
    let plan = build_smart_plan(
        &[small, big],
        &PolicySettings::default(),
        &PlannerCapabilities::default(),
    );
    assert_eq!(plan.hidden_noise_count, 1);
    assert_eq!(plan.prompt_cards.len(), 1);
    assert_eq!(plan.prompt_cards[0].kind, "residue_folder");
    assert!(plan.prompt_cards[0].undoable);
}

#[test]
fn smart_plan_teams_spotify_5mb_threshold_and_warnings() {
    let teams_ok = make_item(|i| {
        i.app = "Teams".to_string();
        i.group_key = "win_teams".to_string();
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::Rebuildable;
        i.bytes = 6 * MB;
    });
    let cargo_small = make_item(|i| {
        i.app = "Cargo".to_string();
        i.group_key = "dev_cargo".to_string();
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::Rebuildable;
        i.bytes = 6 * MB;
    });
    let hf = make_item(|i| {
        i.app = "HuggingFace".to_string();
        i.group_key = "dev_huggingface".to_string();
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::Rebuildable;
        i.bytes = 50 * MB;
    });
    let plan = build_smart_plan(
        &[teams_ok, cargo_small, hf],
        &PolicySettings::default(),
        &PlannerCapabilities::default(),
    );
    assert_eq!(plan.hidden_noise_count, 1); // cargo 6MB < 10MB
    assert_eq!(plan.prompt_cards.len(), 2);
    assert!(plan
        .prompt_cards
        .iter()
        .any(|c| c.warning.as_deref().unwrap_or("").contains("AI model")));
    assert!(plan
        .prompt_cards
        .iter()
        .any(|c| c.warning.as_deref().unwrap_or("").contains("Teams")));
}

#[test]
fn smart_plan_gates_recycle_bin_winsxs_and_safari_fda() {
    let rb_tiny = make_item(|i| {
        i.action = CleanAction::RecycleBin;
        i.engine = ScanEngine::Junk;
        i.evidence_kind = EvidenceKind::DeepAction;
        i.bytes = 500 * KB;
    });
    let rb_big = make_item(|i| {
        i.action = CleanAction::RecycleBin;
        i.engine = ScanEngine::Junk;
        i.evidence_kind = EvidenceKind::DeepAction;
        i.bytes = 2 * MB;
    });
    let winsxs = make_item(|i| {
        i.action = CleanAction::WinSxS;
        i.engine = ScanEngine::Junk;
        i.evidence_kind = EvidenceKind::DeepAction;
        i.needs_admin = true;
        i.bytes = 12 * 1024 * MB;
    });
    let safari = make_item(|i| {
        i.group_key = "mac_safari".to_string();
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::SafeCache;
        i.needs_admin = true;
        i.bytes = 30 * MB;
    });

    // Without admin or FDA
    let p_no = build_smart_plan(
        &[rb_tiny.clone(), rb_big.clone(), winsxs.clone(), safari.clone()],
        &PolicySettings::default(),
        &PlannerCapabilities {
            is_admin: false,
            has_full_disk_access: false,
            running_apps: vec![],
        },
    );
    assert_eq!(p_no.hidden_noise_count, 1);
    assert_eq!(p_no.admin_locked.len(), 2); // winsxs + safari
    assert_eq!(p_no.prompt_cards.len(), 1); // rb_big

    // With admin AND FDA
    let p_yes = build_smart_plan(
        &[rb_tiny, rb_big, winsxs, safari],
        &PolicySettings::default(),
        &PlannerCapabilities {
            is_admin: true,
            has_full_disk_access: true,
            running_apps: vec![],
        },
    );
    assert!(p_yes.admin_locked.is_empty());
    assert_eq!(p_yes.auto_safe.len(), 1); // safari
    assert_eq!(p_yes.prompt_cards.len(), 2); // winsxs + rb_big
    assert_eq!(p_yes.prompt_cards[0].kind, "winsxs");
}

#[test]
fn always_clean_only_applies_to_rebuildable_caches_never_residue_folders() {
    let cache_item = make_item(|i| {
        i.group_key = "dev_cargo".to_string();
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::Rebuildable;
    });
    let folder_item = make_item(|i| {
        i.group_key = "folder:zzold".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::NameOnly;
    });

    assert!(is_group_rememberable(&[cache_item.clone()]));
    assert!(!is_group_rememberable(&[folder_item.clone()]));
    assert!(!is_group_rememberable(&[cache_item.clone(), folder_item.clone()]));

    let mut settings = PolicySettings::default();
    settings.always_clean_groups.insert("dev_cargo".to_string());
    settings
        .always_clean_groups
        .insert("folder:zzold".to_string());

    let out = apply_policy(&[cache_item, folder_item], &settings);
    assert_eq!(out[0].tier, CleanTier::AutoSafe);
    assert_eq!(out[0].remembered.as_deref(), Some("always"));
    assert_eq!(out[1].tier, CleanTier::PromptCard);
    assert!(out[1].remembered.is_none());
}

#[test]
fn fingerprint_memory_ignores_unchanged_and_resurfaces_on_change() {
    let base = make_item(|i| {
        i.app = "ZZFP".to_string();
        i.group_key = "folder:zzfp".to_string();
        i.engine = ScanEngine::Residue;
        i.action = CleanAction::Folder;
        i.evidence_kind = EvidenceKind::NameOnly;
        i.path = r"C:\Users\demo\AppData\Roaming\ZZFP".to_string();
        i.bytes = 1234;
        i.last_write_ticks = 638_000_000_000_000_000;
    });

    let mut settings = PolicySettings::default();
    settings.ignore_folder(&base);
    assert!(!settings.never_clean_groups.contains("folder:zzfp"));
    assert_eq!(settings.ignored_folders.len(), 1);

    // Unchanged -> hidden
    assert!(apply_policy(&[base.clone()], &settings).is_empty());

    // Size changed -> re-surfaces
    let mut size_changed = base.clone();
    size_changed.bytes = 5678;
    assert_eq!(apply_policy(&[size_changed], &settings).len(), 1);

    // Mtime changed -> re-surfaces
    let mut mtime_changed = base;
    mtime_changed.last_write_ticks += 1000;
    assert_eq!(apply_policy(&[mtime_changed], &settings).len(), 1);
}

#[test]
fn policy_settings_roundtrip_corrupt_fallback_and_running_apps() {
    let fx = TempDir::new("policy_io");
    let path = fx.path().join("settings.json");
    let mut s = PolicySettings::default();
    s.always_clean_groups.insert("dev_cargo".to_string());
    s.never_clean_groups.insert("folder:keep".to_string());
    s.ignore_paths.push(r"C:\Temp\ignored.lnk".to_string());
    s.save_to_file(&path).unwrap();

    let loaded = PolicySettings::load_from_file_or_default(&path);
    assert_eq!(loaded, s);

    // Corrupt JSON falls back cleanly
    fs::write(&path, "{ invalid json!!!").unwrap();
    let fallback = PolicySettings::load_from_file_or_default(&path);
    assert_eq!(fallback, PolicySettings::default());

    // Running app warning detects active browser against AutoSafe paths
    let chrome = make_item(|i| {
        i.engine = ScanEngine::Junk;
        i.action = CleanAction::Clear;
        i.evidence_kind = EvidenceKind::SafeCache;
        i.path = r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Cache".to_string();
        i.bytes = 10 * MB;
    });
    let plan = build_smart_plan(
        &[chrome],
        &PolicySettings::default(),
        &PlannerCapabilities {
            is_admin: false,
            has_full_disk_access: false,
            running_apps: vec!["chrome".to_string(), "notepad".to_string()],
        },
    );
    assert_eq!(plan.running_apps, vec!["Chrome".to_string()]);
}

// ============================================================================
// 6. Undo Journal (6 tests)
// ============================================================================

#[test]
fn undo_journal_creates_session_and_manifest() {
    let fx = TempDir::new("undo_create");
    let journal = UndoJournal::start_session(
        fx.path(),
        "20261225_010000",
        "0.1.0",
        "2026-12-25T01:00:00Z",
    )
    .unwrap();
    assert!(journal.manifest_path().exists());
    assert!(!journal.session().undone);
    assert!(journal.session().entries.is_empty());
}

#[test]
fn undo_journal_records_and_reloads_typed_entries() {
    let fx = TempDir::new("undo_entries");
    let mut journal = UndoJournal::start_session(
        fx.path(),
        "20261225_010001",
        "0.1.0",
        "2026-12-25T01:00:01Z",
    )
    .unwrap();

    journal
        .record_entry(UndoEntry {
            kind: "recycled".to_string(),
            original_path: r"C:\Users\demo\AppData\Roaming\OldApp".to_string(),
            backup_file: None,
            timestamp_utc: "2026-12-25T01:00:02Z".to_string(),
            bytes: 4096,
            undoable: true,
            ..UndoEntry::default()
        })
        .unwrap();

    journal
        .record_entry(UndoEntry {
            kind: "regvalue".to_string(),
            original_path: "cmd".to_string(),
            backup_file: Some("Run_backup.reg".to_string()),
            timestamp_utc: "2026-12-25T01:00:03Z".to_string(),
            undoable: true,
            reg_key: Some(r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run".to_string()),
            reg_value_name: Some("ZZA".to_string()),
            reg_value_type: Some("ExpandString".to_string()),
            reg_value_data: Some(json!("%TEMP%\\zza\\a.exe")),
            ..UndoEntry::default()
        })
        .unwrap();

    let reloaded = UndoJournal::load_session(journal.session_dir()).unwrap();
    assert_eq!(reloaded.entries.len(), 2);
    assert_eq!(reloaded.entries[0].kind, "recycled");
    assert_eq!(reloaded.entries[0].bytes, 4096);
    assert_eq!(reloaded.entries[1].reg_value_name.as_deref(), Some("ZZA"));
    assert_eq!(
        reloaded.entries[1].reg_value_data,
        Some(json!("%TEMP%\\zza\\a.exe"))
    );
}

#[test]
fn undo_journal_marks_session_undone() {
    let fx = TempDir::new("undo_mark");
    let mut journal = UndoJournal::start_session(
        fx.path(),
        "20261225_010002",
        "0.1.0",
        "2026-12-25T01:00:02Z",
    )
    .unwrap();
    journal.mark_undone().unwrap();
    let reloaded = UndoJournal::load_session(journal.session_dir()).unwrap();
    assert!(reloaded.undone);
}

#[test]
fn undo_journal_lists_sessions_newest_first() {
    let fx = TempDir::new("undo_list");
    UndoJournal::start_session(fx.path(), "20261225_000001", "0.1.0", "t1").unwrap();
    UndoJournal::start_session(fx.path(), "20261225_000003", "0.1.0", "t3").unwrap();
    UndoJournal::start_session(fx.path(), "20261225_000002", "0.1.0", "t2").unwrap();

    let sessions = UndoJournal::list_sessions(fx.path()).unwrap();
    let ids: Vec<&str> = sessions.iter().map(|s| s.session_id.as_str()).collect();
    assert_eq!(ids, vec!["20261225_000003", "20261225_000002", "20261225_000001"]);
}

#[test]
fn undo_journal_prunes_old_sessions_safely() {
    let fx = TempDir::new("undo_prune");
    for i in 1..=5 {
        UndoJournal::start_session(
            fx.path(),
            &format!("20261225_00000{}", i),
            "0.1.0",
            "t",
        )
        .unwrap();
    }
    let pruned = UndoJournal::prune_old_sessions(fx.path(), 2).unwrap();
    assert_eq!(pruned, 3);
    let remaining = UndoJournal::list_sessions(fx.path()).unwrap();
    let ids: Vec<&str> = remaining.iter().map(|s| s.session_id.as_str()).collect();
    assert_eq!(ids, vec!["20261225_000005", "20261225_000004"]);
}

#[test]
fn undo_journal_returns_error_on_corrupt_manifest() {
    let fx = TempDir::new("undo_corrupt");
    let bad_dir = fx.path().join("undo_bad");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("manifest.json"), "{ not json").unwrap();
    assert!(UndoJournal::load_session(&bad_dir).is_err());

    // `list_sessions` skips corrupt dirs gracefully
    UndoJournal::start_session(fx.path(), "20261225_000099", "0.1.0", "t").unwrap();
    let sessions = UndoJournal::list_sessions(fx.path()).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id, "20261225_000099");
}

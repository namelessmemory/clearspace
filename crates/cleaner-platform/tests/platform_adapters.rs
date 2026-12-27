//! Unit and safety-boundary tests for `cleaner-platform` (M2).
//!
//! Strictly read-only with respect to real user files, registry keys, and scheduled tasks.
//! All destructive-path tests run exclusively inside isolated temp directories and verify
//! that safety guards refuse protected/UNC/junction/symlink targets before touching anything.

use cleaner_core::{
    CleanAction, EvidenceKind, InstalledApp, PlatformAdapter, TokenContext,
};
use cleaner_platform::common::{
    clear_dir_contents_non_reparse, measure_dir_bytes_readonly, normalize_match_name,
    sanitize_backup_filename, unique_backup_path, unix_secs_to_iso8601,
};
use cleaner_platform::mac_logic::{
    discover_installed_apps_in_dirs, filter_macos_target_pids, find_bundled_macos_apps,
    is_protected_macos_identifier, looks_like_bundle_id, parse_app_bundle_plist,
    parse_brew_cleanup_dry_run, parse_simctl_unavailable_count, parse_tmutil_local_snapshots,
    scan_macos_app_artifacts, scan_macos_library_residue,
};
use cleaner_platform::win_logic::{
    build_app_match_tokens, classify_uninstall_entry, decode_reg_json_to_bytes,
    encode_reg_bytes_to_json, expand_windows_env_vars, extract_cmd_exe_path,
    extract_windows_drive_root, filter_target_app_pids, find_bundled_windows_apps,
    is_name_protected, is_systemish_name, join_windows_shell_args, lnk_bytes_reference_any_dir,
    parse_recycle_bin_i_file,
    parse_scheduled_task_xml, parse_service_image_path, parse_uninstall_command,
    resolve_muicache_path, strip_windows_long_prefix, UninstallEntryRecord, UninstallStatus,
    WindowsResidueMatcher,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("clearspace_m2_{}_{}_{}", tag, pid, seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = clear_dir_contents_non_reparse(&self.path);
        let _ = fs::remove_dir(&self.path);
    }
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, data).expect("write test file");
}

fn create_dir_link(link: &Path, target: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).expect("create link parent");
    }
    #[cfg(windows)]
    {
        let link_str = link.to_string_lossy().replace('/', "\\");
        let target_str = target.to_string_lossy().replace('/', "\\");
        let out = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", &link_str, &target_str])
            .output()
            .expect("cmd mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create symlink");
    }
}

fn make_i_file_v2(path: &str, size: i64, filetime: i64) -> Vec<u8> {
    let mut utf16: Vec<u16> = path.encode_utf16().collect();
    utf16.push(0); // NUL terminator included in Win10+ char count
    let mut buf = Vec::with_capacity(28 + utf16.len() * 2);
    buf.extend_from_slice(&2i64.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&filetime.to_le_bytes());
    buf.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
    for u in utf16 {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf
}

fn make_i_file_v1(path: &str, size: i64, filetime: i64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + 520);
    buf.extend_from_slice(&1i64.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&filetime.to_le_bytes());
    let utf16: Vec<u16> = path.encode_utf16().collect();
    let mut path_bytes = vec![0u8; 520];
    for (i, u) in utf16.iter().take(259).enumerate() {
        let le = u.to_le_bytes();
        path_bytes[i * 2] = le[0];
        path_bytes[i * 2 + 1] = le[1];
    }
    buf.extend_from_slice(&path_bytes);
    buf
}

fn write_plist_dict(path: &Path, bundle_id: &str, display_name: &str, binary: bool) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create plist parent");
    }
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".to_string(),
        plist::Value::String(bundle_id.to_string()),
    );
    dict.insert(
        "CFBundleDisplayName".to_string(),
        plist::Value::String(display_name.to_string()),
    );
    let val = plist::Value::Dictionary(dict);
    if binary {
        val.to_file_binary(path).expect("write binary plist");
    } else {
        val.to_file_xml(path).expect("write xml plist");
    }
}

// ============================================================================
// 1. Cross-platform `common` helpers
// ============================================================================

#[test]
fn unix_secs_to_iso8601_formats_known_dates() {
    assert_eq!(unix_secs_to_iso8601(0), "1970-01-01T00:00:00Z");
    assert_eq!(unix_secs_to_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
}

#[test]
fn sanitize_and_unique_backup_paths_avoid_collisions() {
    let fx = TempDir::new("backup_names");
    assert_eq!(
        sanitize_backup_filename(r"HKLM\Software\Bad:Key*?", 90),
        "HKLM_Software_Bad_Key"
    );
    assert_eq!(sanitize_backup_filename("///", 90), "backup");

    let first = unique_backup_path(fx.path(), "Run key", "reg");
    assert_eq!(first.file_name().unwrap().to_string_lossy(), "Run_key.reg");
    fs::write(&first, b"reg1").unwrap();

    let second = unique_backup_path(fx.path(), "Run key", "reg");
    assert_eq!(
        second.file_name().unwrap().to_string_lossy(),
        "Run_key_1.reg"
    );
}

#[test]
fn normalize_match_name_keeps_alnum_and_cjk() {
    assert_eq!(normalize_match_name("Visual Studio Code!"), "visualstudiocode");
    assert_eq!(normalize_match_name("微信 (WeChat)"), "微信wechat");
}

#[test]
fn measure_dir_bytes_readonly_never_follows_links() {
    let fx = TempDir::new("measure_no_link");
    let root = fx.path().join("bin");
    let external = fx.path().join("external");
    write_file(&root.join("a.bin"), b"12345");
    write_file(&root.join("sub").join("b.bin"), b"6789");
    write_file(&external.join("secret.bin"), b"DO_NOT_COUNT_ME_EVER");
    create_dir_link(&root.join("link"), &external);

    assert_eq!(measure_dir_bytes_readonly(&root), 9);
}

#[test]
fn clear_dir_contents_non_reparse_unlinks_child_link_keeping_canary() {
    let fx = TempDir::new("clear_trash_safe");
    let trash_root = fx.path().join("trash");
    let canary_dir = fx.path().join("canary_dir");
    let canary_file = canary_dir.join("keep.txt");
    write_file(&trash_root.join("item.tmp"), b"abcd");
    write_file(&trash_root.join("nested").join("old.log"), b"ef");
    write_file(&canary_file, b"INTACT");
    let link_path = trash_root.join("linked_dir");
    create_dir_link(&link_path, &canary_dir);

    let (deleted, freed, failed) = clear_dir_contents_non_reparse(&trash_root);
    assert_eq!(failed, 0);
    assert_eq!(deleted, 3); // 2 files + 1 link entry
    assert_eq!(freed, 6);
    assert!(trash_root.exists(), "root dir itself must remain");
    assert!(link_path.symlink_metadata().is_err(), "link entry removed");
    assert!(canary_file.exists(), "canary file MUST survive");
    assert_eq!(fs::read(&canary_file).unwrap(), b"INTACT");
}

// ============================================================================
// 2. Windows pure logic (`win_logic`)
// ============================================================================

#[test]
fn parse_recycle_bin_i_file_v2_v1_and_invalid() {
    let v2 = make_i_file_v2(r"C:\Users\demo\Desktop\old_dir", 4096, 133_500_000_000_000_000);
    let rec2 = parse_recycle_bin_i_file(&v2).expect("v2 parse");
    assert_eq!(rec2.original_path, r"C:\Users\demo\Desktop\old_dir");
    assert_eq!(rec2.original_size, 4096);
    assert_eq!(rec2.deleted_filetime, 133_500_000_000_000_000);

    let v1 = make_i_file_v1(r"D:\Games\OldMod", 1234, 999);
    let rec1 = parse_recycle_bin_i_file(&v1).expect("v1 parse");
    assert_eq!(rec1.original_path, r"D:\Games\OldMod");
    assert_eq!(rec1.original_size, 1234);
    assert_eq!(rec1.deleted_filetime, 999);

    assert!(parse_recycle_bin_i_file(&[0u8; 10]).is_none());
    assert!(parse_recycle_bin_i_file(&[9u8; 40]).is_none());
}

#[test]
fn windows_path_prefix_and_drive_root_helpers() {
    assert_eq!(strip_windows_long_prefix(r"\\?\C:\foo\bar"), r"C:\foo\bar");
    assert_eq!(strip_windows_long_prefix(r"\\?\UNC\srv\share\a"), "");
    assert_eq!(strip_windows_long_prefix(r"\\srv\share\a"), "");

    assert_eq!(
        extract_windows_drive_root(r"d:\Apps\Tool"),
        Some(r"D:\".to_string())
    );
    assert_eq!(extract_windows_drive_root(r"\\srv\share\a"), None);
    assert_eq!(extract_windows_drive_root("relative\\path"), None);
    assert_eq!(extract_windows_drive_root("C:"), None);
}

#[test]
fn expand_windows_env_vars_handles_known_and_unknown() {
    let out = expand_windows_env_vars(r"%LOCALAPPDATA%\Demo\%MISSING%\bin", &|k| match k {
        "LOCALAPPDATA" => Some(r"C:\Users\demo\AppData\Local".to_string()),
        _ => None,
    });
    assert_eq!(out, r"C:\Users\demo\AppData\Local\Demo\%MISSING%\bin");
}

#[test]
fn extract_cmd_exe_path_handles_quoted_spaced_and_flags() {
    assert_eq!(
        extract_cmd_exe_path(
            r#""C:\Program Files\My App\unins000.exe" /VERYSILENT"#,
            &|_| false
        ),
        r"C:\Program Files\My App\unins000.exe"
    );
    assert_eq!(
        extract_cmd_exe_path(
            r"C:\Program Files\Ghost App\uninstall.exe /S /D=1",
            &|_| false
        ),
        r"C:\Program Files\Ghost App\uninstall.exe"
    );
    assert_eq!(
        extract_cmd_exe_path(r"C:\Tools\App Two\run.exe --bg", &|p| {
            p == r"C:\Tools\App Two\run.exe"
        }),
        r"C:\Tools\App Two\run.exe"
    );
    assert_eq!(extract_cmd_exe_path("notepad.exe foo.txt", &|_| false), "notepad.exe");
}

#[test]
fn parse_service_image_path_and_muicache() {
    assert_eq!(
        parse_service_image_path(r"\??\C:\Drivers\foo.sys", r"C:\Windows", &|_| false),
        Some(r"C:\Drivers\foo.sys".to_string())
    );
    assert_eq!(
        parse_service_image_path(
            r"\SystemRoot\System32\drivers\bar.sys",
            r"C:\Windows",
            &|_| false
        ),
        Some(r"C:\Windows\System32\drivers\bar.sys".to_string())
    );
    assert!(parse_service_image_path(r"\Device\HarddiskVolume1\x.sys", r"C:\Windows", &|_| false)
        .is_none());
    assert!(parse_service_image_path("svchost.exe -k netsvcs", r"C:\Windows", &|_| false).is_none());

    assert_eq!(
        resolve_muicache_path(r"C:\Apps\Demo.exe.FriendlyAppName"),
        r"C:\Apps\Demo.exe"
    );
    assert_eq!(
        resolve_muicache_path(r"C:\Apps\Demo.exe.ApplicationCompany"),
        r"C:\Apps\Demo.exe"
    );
    assert_eq!(resolve_muicache_path(r"C:\Apps\Demo.exe,1"), r"C:\Apps\Demo.exe");
    // Non-ASCII UTF-8 paths near byte offsets must never panic.
    assert_eq!(
        parse_service_image_path(r"C:\Program\网易云\app.exe", r"C:\Windows", &|_| false),
        Some(r"C:\Program\网易云\app.exe".to_string())
    );
    assert_eq!(
        resolve_muicache_path(r"C:\中文应用\测试程序名称.exe"),
        r"C:\中文应用\测试程序名称.exe"
    );
}

#[test]
fn parse_scheduled_task_xml_extracts_uri_and_exec_commands() {
    let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2">
  <RegistrationInfo>
    <URI>\Vendor\MyUpdater</URI>
  </RegistrationInfo>
  <Actions>
    <Exec>
      <Command>C:\Apps\Vendor\updater.exe</Command>
      <Arguments>--check</Arguments>
    </Exec>
  </Actions>
</Task>"#;
    let parsed = parse_scheduled_task_xml(xml, r"\", "fallback").expect("task xml");
    assert_eq!(parsed.task_path, r"\Vendor\");
    assert_eq!(parsed.task_name, "MyUpdater");
    assert_eq!(parsed.commands, vec![r"C:\Apps\Vendor\updater.exe"]);
}

#[test]
fn registry_value_json_round_trip_all_types() {
    // REG_SZ
    let sz_bytes = decode_reg_json_to_bytes("REG_SZ", &json!(r"C:\Apps\run.exe --min")).unwrap();
    let sz_enc = encode_reg_bytes_to_json("REG_SZ", &sz_bytes).unwrap();
    assert_eq!(sz_enc.value_type, "REG_SZ");
    assert_eq!(sz_enc.value_data, json!(r"C:\Apps\run.exe --min"));

    // REG_EXPAND_SZ
    let exp_bytes =
        decode_reg_json_to_bytes("REG_EXPAND_SZ", &json!(r"%LOCALAPPDATA%\a.exe")).unwrap();
    let exp_enc = encode_reg_bytes_to_json("REG_EXPAND_SZ", &exp_bytes).unwrap();
    assert_eq!(exp_enc.value_data, json!(r"%LOCALAPPDATA%\a.exe"));

    // REG_DWORD
    let dw_bytes = decode_reg_json_to_bytes("REG_DWORD", &json!(42u32)).unwrap();
    assert_eq!(dw_bytes, 42u32.to_le_bytes());
    let dw_enc = encode_reg_bytes_to_json("REG_DWORD", &dw_bytes).unwrap();
    assert_eq!(dw_enc.value_data, json!(42u32));

    // REG_QWORD
    let qw_bytes = decode_reg_json_to_bytes("REG_QWORD", &json!(9_876_543_210u64)).unwrap();
    assert_eq!(qw_bytes, 9_876_543_210u64.to_le_bytes());
    let qw_enc = encode_reg_bytes_to_json("REG_QWORD", &qw_bytes).unwrap();
    assert_eq!(qw_enc.value_data, json!(9_876_543_210u64));

    // REG_BINARY
    let bin_bytes = decode_reg_json_to_bytes("REG_BINARY", &json!([0, 15, 255, 7])).unwrap();
    let bin_enc = encode_reg_bytes_to_json("REG_BINARY", &bin_bytes).unwrap();
    assert_eq!(bin_enc.value_data, json!([0, 15, 255, 7]));

    // REG_MULTI_SZ
    let multi_bytes =
        decode_reg_json_to_bytes("REG_MULTI_SZ", &json!(["alpha", "beta"])).unwrap();
    let multi_enc = encode_reg_bytes_to_json("REG_MULTI_SZ", &multi_bytes).unwrap();
    assert_eq!(multi_enc.value_data, json!(["alpha", "beta"]));
}

#[test]
fn windows_residue_matcher_respects_stopwords_aliases_and_msi() {
    let mut m = WindowsResidueMatcher::new();
    m.add_installed_name("Node.js");
    m.add_installed_name("Acme Studio");

    assert!(m.is_alias_protected("pnpm"));
    assert!(m.is_alias_protected("npm-cache"));
    assert!(m.matches_installed("Acme Studio Pro"));
    // Generic stopword-only token must NOT false-match
    assert!(!m.matches_installed("Update Service Helper"));
    assert!(is_name_protected("WindowsDefender"));
    assert!(is_name_protected("wsl"));
    assert!(is_name_protected("Docker"));
    assert!(is_name_protected("DockerDesktop"));
    assert!(is_systemish_name("Microsoft Visual C++ 2015-2022 Redistributable"));

    let msi = UninstallEntryRecord {
        display_name: "Some MSI".to_string(),
        uninstall_string: r"C:\Missing\unins.exe".to_string(),
        is_msi: true,
        ..UninstallEntryRecord::default()
    };
    assert_eq!(
        classify_uninstall_entry(&msi, &|_| false, &|_| false, &|_| false),
        UninstallStatus::Alive
    );

    let winget = UninstallEntryRecord {
        display_name: "Winget Tool".to_string(),
        uninstall_string: "winget uninstall --id Foo.Bar".to_string(),
        ..UninstallEntryRecord::default()
    };
    assert_eq!(
        classify_uninstall_entry(&winget, &|_| false, &|_| false, &|_| false),
        UninstallStatus::Alive
    );

    let dead = UninstallEntryRecord {
        display_name: "RemovedApp".to_string(),
        uninstall_string: r"C:\Program Files\RemovedApp\uninstall.exe".to_string(),
        install_location: r"C:\Program Files\RemovedApp".to_string(),
        ..UninstallEntryRecord::default()
    };
    assert_eq!(
        classify_uninstall_entry(&dead, &|_| false, &|_| false, &|_| false),
        UninstallStatus::Dead {
            missing_path: r"C:\Program Files\RemovedApp\uninstall.exe".to_string(),
            half_installed: false,
        }
    );
}

// ============================================================================
// 3. macOS pure logic (`mac_logic` — tested on BOTH Windows and macOS CI!)
// ============================================================================

#[test]
fn parse_app_bundle_plist_xml_and_binary() {
    let fx = TempDir::new("mac_plist");
    let xml_app = fx.path().join("Alpha.app");
    write_plist_dict(
        &xml_app.join("Contents/Info.plist"),
        "com.example.alpha",
        "Alpha App",
        false,
    );
    let parsed_xml = parse_app_bundle_plist(&xml_app).expect("xml app bundle");
    assert_eq!(parsed_xml.name, "Alpha App");
    assert_eq!(parsed_xml.identifier.as_deref(), Some("com.example.alpha"));
    assert_eq!(parsed_xml.publisher.as_deref(), Some("example"));

    let bin_app = fx.path().join("Beta.app");
    write_plist_dict(
        &bin_app.join("Contents/Info.plist"),
        "org.demo.beta",
        "Beta Tool",
        true,
    );
    let parsed_bin = parse_app_bundle_plist(&bin_app).expect("binary app bundle");
    assert_eq!(parsed_bin.name, "Beta Tool");
    assert_eq!(parsed_bin.identifier.as_deref(), Some("org.demo.beta"));
}

#[test]
fn discover_installed_apps_scans_utilities_and_skips_symlinks() {
    let fx = TempDir::new("mac_discover");
    let apps_dir = fx.path().join("Applications");
    let real_app = apps_dir.join("Main.app");
    let util_app = apps_dir.join("Utilities").join("Helper.app");
    let outside_app = fx.path().join("Outside.app");

    write_plist_dict(&real_app.join("Contents/Info.plist"), "com.a.main", "Main", false);
    write_plist_dict(
        &util_app.join("Contents/Info.plist"),
        "com.a.helper",
        "Helper",
        true,
    );
    write_plist_dict(
        &outside_app.join("Contents/Info.plist"),
        "com.a.outside",
        "Outside",
        false,
    );
    create_dir_link(&apps_dir.join("Linked.app"), &outside_app);

    let found = discover_installed_apps_in_dirs(&[apps_dir]);
    let ids: Vec<&str> = found
        .iter()
        .filter_map(|a| a.identifier.as_deref())
        .collect();
    assert_eq!(ids, vec!["com.a.helper", "com.a.main"]);
}

#[test]
fn scan_macos_library_residue_matches_bundles_and_protects_apple_and_chat() {
    let fx = TempDir::new("mac_residue");
    let home = fx.path().join("home");
    let lib = home.join("Library");

    // Installed app data (must NOT be flagged)
    write_file(
        &lib.join("Application Support/com.keep.editor/settings.json"),
        b"{}",
    );
    write_file(&lib.join("Caches/com.keep.editor/cache.bin"), b"123");
    write_file(
        &lib.join("Preferences/com.keep.editor.plist"),
        b"plist-data",
    );

    // Apple / protected / chat data (must NOT be flagged)
    write_file(&lib.join("Caches/com.apple.Safari/Cache.db"), b"apple");
    write_file(
        &lib.join("Preferences/com.apple.finder.plist"),
        b"finder",
    );
    write_file(&lib.join("Application Support/WeChat/msg.db"), b"chat");
    write_file(
        &lib.join("Application Support/Telegram Desktop/tdata"),
        b"tg",
    );

    // Uninstalled third-party Bundle ID leftovers (MUST be flagged)
    write_file(
        &lib.join("Application Support/com.oldvendor.ghostapp/data.bin"),
        b"ghost-support",
    );
    write_file(
        &lib.join("Caches/com.oldvendor.ghostapp/tmp.bin"),
        b"ghost-cache",
    );
    write_file(
        &lib.join("Preferences/com.oldvendor.ghostapp.plist"),
        b"ghost-pref",
    );
    write_file(
        &lib.join("Containers/com.oldvendor.ghostapp/state.bin"),
        b"ghost-container",
    );
    write_file(
        &lib.join("Saved Application State/com.oldvendor.ghostapp.savedState/window.data"),
        b"ghost-saved",
    );

    // Symlinked fake residue (MUST be skipped)
    let ext = fx.path().join("ext_data");
    write_file(&ext.join("keep.txt"), b"external");
    create_dir_link(&lib.join("Caches/com.oldvendor.linked"), &ext);

    // Broken LaunchAgent plist pointing to missing absolute binary
    let mut agent = plist::Dictionary::new();
    agent.insert(
        "Label".to_string(),
        plist::Value::String("com.oldvendor.agent".to_string()),
    );
    agent.insert(
        "ProgramArguments".to_string(),
        plist::Value::Array(vec![plist::Value::String(
            "/Applications/RemovedGhost.app/Contents/MacOS/RemovedGhost".to_string(),
        )]),
    );
    fs::create_dir_all(lib.join("LaunchAgents")).unwrap();
    plist::Value::Dictionary(agent)
        .to_file_xml(lib.join("LaunchAgents/com.oldvendor.agent.plist"))
        .unwrap();

    let installed = vec![InstalledApp {
        name: "Editor".to_string(),
        identifier: Some("com.keep.editor".to_string()),
        publisher: Some("keep".to_string()),
        install_location: Some("/Applications/Editor.app".to_string()),
        source: "AppBundle".to_string(),
        ..InstalledApp::default()
    }];

    let ctx = TokenContext {
        home: Some(home.to_string_lossy().to_string()),
        lib_caches: Some(lib.join("Caches").to_string_lossy().to_string()),
        lib_logs: Some(lib.join("Logs").to_string_lossy().to_string()),
        lib_app_support: Some(lib.join("Application Support").to_string_lossy().to_string()),
        lib_prefs: Some(lib.join("Preferences").to_string_lossy().to_string()),
        ..TokenContext::default()
    };

    let items = scan_macos_library_residue(&home, &installed, &[], &ctx);
    let paths: Vec<String> = items
        .iter()
        .map(|i| i.path.to_lowercase().replace('\\', "/"))
        .collect();

    assert!(paths.iter().any(|p| p.contains("application support/com.oldvendor.ghostapp")));
    assert!(paths.iter().any(|p| p.contains("caches/com.oldvendor.ghostapp")));
    assert!(paths.iter().any(|p| p.contains("preferences/com.oldvendor.ghostapp.plist")));
    assert!(paths.iter().any(|p| p.contains("containers/com.oldvendor.ghostapp")));
    assert!(paths.iter().any(|p| p.contains("com.oldvendor.ghostapp.savedstate")));
    assert!(items.iter().any(|i| {
        i.evidence_kind == EvidenceKind::DeadPath
            && i.action == CleanAction::File
            && i.path.to_lowercase().contains("com.oldvendor.agent.plist")
    }));

    // Never flag installed app, Apple, chat, or symlinked entries
    assert!(!paths.iter().any(|p| p.contains("com.keep.editor")));
    assert!(!paths.iter().any(|p| p.contains("com.apple.")));
    assert!(!paths.iter().any(|p| p.contains("wechat")));
    assert!(!paths.iter().any(|p| p.contains("telegram")));
    assert!(!paths.iter().any(|p| p.contains("com.oldvendor.linked")));

    assert!(is_protected_macos_identifier("com.apple.Safari"));
    assert!(is_protected_macos_identifier("Keychains"));
    assert!(looks_like_bundle_id("com.oldvendor.ghostapp.plist"));
    assert!(!looks_like_bundle_id("RandomFolder"));
}

#[test]
fn macos_cli_output_parsers_handle_realistic_outputs() {
    let tm = "\
Snapshots for volume group containing disk /:
com.apple.TimeMachine.2026-12-20-120000.local
com.apple.TimeMachine.2026-12-24-093000.local
";
    assert_eq!(parse_tmutil_local_snapshots(tm).len(), 2);

    let simctl = r#"{
        "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-17-0": [
                { "name": "iPhone 15", "isAvailable": false, "availabilityError": "runtime profile not found" },
                { "name": "iPhone 15 Pro", "isAvailable": true }
            ]
        }
    }"#;
    assert_eq!(parse_simctl_unavailable_count(simctl), 1);

    let brew = "\
Would remove: /Users/demo/Library/Caches/Homebrew/foo--1.0.tar.gz (12.5MB)
Would remove: /Users/demo/Library/Caches/Homebrew/bar--2.0.bottle.tar.gz (512KB)
==> This operation would free approximately 13.0MB of disk space.
";
    let (count, bytes) = parse_brew_cleanup_dry_run(brew);
    assert_eq!(count, 2);
    assert!(bytes > 12 * 1024 * 1024);
}

// ============================================================================
// 4. Windows Live Read-Only & Safety Boundary Tests
// ============================================================================

#[cfg(target_os = "windows")]
mod windows_live_tests {
    use super::*;
    use cleaner_core::{ScanItem, UndoEntry, UndoJournal};
    use cleaner_platform::windows::WindowsAdapter;

    #[test]
    fn windows_list_drives_returns_ready_fixed_system_drive() {
        let adapter = WindowsAdapter::default();
        let drives = adapter.list_drives();
        assert!(!drives.is_empty());
        assert!(drives.iter().all(|d| d.is_fixed && d.total_bytes > 0));
        assert!(drives.iter().any(|d| d.is_system));
    }

    #[test]
    fn windows_permission_status_reports_sid_and_profile() {
        let adapter = WindowsAdapter::default();
        let status = adapter.permission_status();
        assert_eq!(status.os, "windows");
        assert!(status.has_full_disk_access);
        let sid = status.current_sid.expect("current SID");
        assert!(sid.starts_with("S-1-5-"), "unexpected SID: {}", sid);
        assert!(status.target_profile.is_some());
    }

    #[test]
    fn windows_build_token_context_redirects_target_profile() {
        let adapter = WindowsAdapter::with_target_user(
            Some("S-1-5-21-1000-2000-3000-1001".to_string()),
            Some(PathBuf::from(r"D:\Profiles\Alice")),
        );
        let ctx = adapter.build_token_context(None);
        assert_eq!(ctx.profile.as_deref(), Some(r"D:\Profiles\Alice"));
        assert_eq!(ctx.home.as_deref(), Some(r"D:\Profiles\Alice"));
        assert_eq!(
            ctx.local.as_deref(),
            Some(r"D:\Profiles\Alice\AppData\Local")
        );
        assert_eq!(
            ctx.roaming.as_deref(),
            Some(r"D:\Profiles\Alice\AppData\Roaming")
        );
        assert_eq!(ctx.docs.as_deref(), Some(r"D:\Profiles\Alice\Documents"));
    }

    #[test]
    fn windows_running_app_names_is_non_empty_and_deduped() {
        let adapter = WindowsAdapter::default();
        let apps = adapter.running_app_names();
        assert!(!apps.is_empty());
        let mut lower: Vec<String> = apps.iter().map(|s| s.to_ascii_lowercase()).collect();
        let before = lower.len();
        lower.sort();
        lower.dedup();
        assert_eq!(before, lower.len());
    }

    #[test]
    fn windows_move_to_trash_refuses_unsafe_targets_and_junctions() {
        let adapter = WindowsAdapter::default();
        let fx = TempDir::new("win_trash_guard");
        let canary_dir = fx.path().join("canary");
        let canary_file = canary_dir.join("keep.docx");
        write_file(&canary_file, b"IMPORTANT_DOC");
        let junction = fx.path().join("junc");
        create_dir_link(&junction, &canary_dir);

        for bad in [
            PathBuf::from(r"\\server\share\file.txt"),
            PathBuf::from(r"relative\path.txt"),
            PathBuf::from(r"C:\"),
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Users\demo\Documents\xwechat_files\wxid"),
            PathBuf::from(r"C:\Users\demo\Documents\WeChat Files\wxid"),
            PathBuf::from(
                r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Cookies",
            ),
            fx.path().join("does_not_exist.tmp"),
            junction.clone(),
        ] {
            assert!(
                adapter.move_to_trash(&bad).is_err(),
                "move_to_trash MUST refuse {}",
                bad.display()
            );
        }

        assert!(canary_file.exists(), "junction canary MUST remain intact");
        assert_eq!(fs::read(&canary_file).unwrap(), b"IMPORTANT_DOC");
    }

    #[test]
    fn windows_backup_and_remove_refuses_trunks_non_run_and_system_tasks() {
        let adapter = WindowsAdapter::default();
        let fx = TempDir::new("win_backup_guard");
        let mut journal =
            UndoJournal::start_session(fx.path(), "guard_test", "0.1.0", "2026-12-25T00:00:00Z")
                .expect("start temp journal");

        // Trunk registry key
        let trunk = ScanItem {
            action: CleanAction::RegKey,
            reg_full_name: Some(
                r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall".to_string(),
            ),
            ..ScanItem::default()
        };
        assert!(adapter.backup_and_remove_item(&trunk, &mut journal).is_err());

        // Non-Run registry value
        let bad_val = ScanItem {
            action: CleanAction::RegValue,
            reg_full_name: Some(
                r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\SomeApp"
                    .to_string(),
            ),
            value_name: Some("DisplayName".to_string()),
            ..ScanItem::default()
        };
        assert!(adapter.backup_and_remove_item(&bad_val, &mut journal).is_err());

        // Microsoft system scheduled task
        let sys_task = ScanItem {
            action: CleanAction::Task,
            task_path: Some(r"\Microsoft\Windows\".to_string()),
            task_name: Some("Defrag".to_string()),
            ..ScanItem::default()
        };
        assert!(adapter.backup_and_remove_item(&sys_task, &mut journal).is_err());

        // Kernel-protected file path
        let protected = ScanItem {
            action: CleanAction::Folder,
            path: r"C:\Users\demo\Documents\xwechat_files\wxid".to_string(),
            ..ScanItem::default()
        };
        assert!(adapter
            .backup_and_remove_item(&protected, &mut journal)
            .is_err());
    }

    #[test]
    fn windows_restore_undo_session_reports_manual_and_missing_backups() {
        let adapter = WindowsAdapter::default();
        let fx = TempDir::new("win_undo_report");
        let mut journal =
            UndoJournal::start_session(fx.path(), "report_test", "0.1.0", "2026-12-25T00:00:00Z")
                .expect("start journal");
        journal
            .record_entry(UndoEntry {
                kind: "deleted".to_string(),
                original_path: r"C:\Temp\perm_deleted.tmp".to_string(),
                undoable: false,
                ..UndoEntry::default()
            })
            .unwrap();
        journal
            .record_entry(UndoEntry {
                kind: "regkey".to_string(),
                original_path: r"HKEY_CURRENT_USER\Software\Fake\Missing\Key".to_string(),
                backup_file: Some("missing.reg".to_string()),
                undoable: true,
                ..UndoEntry::default()
            })
            .unwrap();

        let report = adapter
            .restore_undo_session(journal.session_dir())
            .expect("restore_undo_session");
        assert_eq!(report.restored, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(report.manual_items, vec![r"C:\Temp\perm_deleted.tmp"]);
    }
}

// ============================================================================
// 5. macOS Live Read-Only & Safety Boundary Tests
// ============================================================================

#[cfg(target_os = "macos")]
mod macos_live_tests {
    use super::*;
    use cleaner_platform::macos::MacosAdapter;

    #[test]
    fn macos_list_drives_returns_root_volume() {
        let adapter = MacosAdapter::default();
        let drives = adapter.list_drives();
        assert!(drives.iter().any(|d| d.mount_point == "/" && d.total_bytes > 0));
    }

    #[test]
    fn macos_permission_status_reports_macos() {
        let adapter = MacosAdapter::default();
        let status = adapter.permission_status();
        assert_eq!(status.os, "macos");
    }

    #[test]
    fn macos_running_app_names_is_non_empty() {
        let adapter = MacosAdapter::default();
        assert!(!adapter.running_app_names().is_empty());
    }

    #[test]
    fn macos_move_to_trash_refuses_protected_and_symlinks() {
        let adapter = MacosAdapter::default();
        let fx = TempDir::new("mac_trash_guard");
        let canary_dir = fx.path().join("canary");
        let canary_file = canary_dir.join("keep.txt");
        write_file(&canary_file, b"INTACT");
        let sym = fx.path().join("sym");
        create_dir_link(&sym, &canary_dir);

        for bad in [
            PathBuf::from("/"),
            PathBuf::from("/System"),
            PathBuf::from("/Users/demo/Library/Keychains/login.keychain-db"),
            PathBuf::from("relative/path"),
            sym,
        ] {
            assert!(
                adapter.move_to_trash(&bad).is_err(),
                "move_to_trash MUST refuse {}",
                bad.display()
            );
        }
        assert!(canary_file.exists());
    }
}

// ============================================================================
// 6. Targeted App Uninstaller & Bundle Detection Tests (Windows + macOS)
// ============================================================================

#[test]
fn parse_uninstall_command_handles_msi_and_quoted_args() {
    let (exe, args) =
        parse_uninstall_command(r#"MsiExec.exe /I{11111111-2222-3333-4444-555555555555} /qn"#, &|_| false)
            .expect("msiexec parse");
    assert_eq!(exe.to_ascii_lowercase(), "msiexec.exe");
    assert_eq!(args, vec!["/X{11111111-2222-3333-4444-555555555555}", "/qn"]);

    let (exe2, args2) = parse_uninstall_command(
        r#""C:\Program Files\Demo App\unins000.exe" /VERYSILENT /NORESTART"#,
        &|_| false,
    )
    .expect("quoted parse");
    assert_eq!(exe2, r"C:\Program Files\Demo App\unins000.exe");
    assert_eq!(args2, vec!["/VERYSILENT", "/NORESTART"]);
}

#[test]
fn find_bundled_windows_apps_detects_companions_and_ignores_giants() {
    let main_app = InstalledApp {
        id: r"HKLM\...\Uninstall\SuperNote".to_string(),
        name: "SuperNote".to_string(),
        publisher: Some("AcmeSoft".to_string()),
        install_location: Some(r"C:\Program Files\SuperNote".to_string()),
        install_date: Some("20261201".to_string()),
        registry_key: Some(r"HKLM\...\Uninstall\SuperNote".to_string()),
        ..InstalledApp::default()
    };
    let nested = InstalledApp {
        id: r"HKLM\...\Uninstall\SuperNoteDriver".to_string(),
        name: "Acme Driver".to_string(),
        install_location: Some(r"C:\Program Files\SuperNote\Driver".to_string()),
        ..InstalledApp::default()
    };
    let child_key = InstalledApp {
        id: r"HKLM\...\Uninstall\SuperNoteExt".to_string(),
        name: "Note Extension".to_string(),
        ..InstalledApp::default()
    };
    let helper_suffix = InstalledApp {
        id: r"HKCU\...\Uninstall\SuperNoteUpdater".to_string(),
        name: "SuperNote Updater".to_string(),
        ..InstalledApp::default()
    };
    let same_day = InstalledApp {
        id: r"HKCU\...\Uninstall\AcmeClip".to_string(),
        name: "AcmeClip".to_string(),
        publisher: Some("AcmeSoft".to_string()),
        install_date: Some("20261201".to_string()),
        ..InstalledApp::default()
    };
    let giant_main = InstalledApp {
        id: "ms_a".to_string(),
        name: "Edge".to_string(),
        publisher: Some("Microsoft Corporation".to_string()),
        install_date: Some("20261201".to_string()),
        ..InstalledApp::default()
    };
    let giant_other = InstalledApp {
        id: "ms_b".to_string(),
        name: "VS Code".to_string(),
        publisher: Some("Microsoft Corporation".to_string()),
        install_date: Some("20261201".to_string()),
        ..InstalledApp::default()
    };

    let all = vec![
        main_app.clone(),
        nested.clone(),
        child_key.clone(),
        helper_suffix.clone(),
        same_day.clone(),
        giant_main.clone(),
        giant_other.clone(),
    ];
    let links = vec![(
        child_key.id.clone(),
        "SuperNote".to_string(),
        String::new(),
    )];

    let found = find_bundled_windows_apps(&main_app, &all, &links);
    assert!(found.iter().any(|m| m.app.id == nested.id && m.high_confidence));
    assert!(found.iter().any(|m| m.app.id == child_key.id && m.high_confidence));
    assert!(found.iter().any(|m| m.app.id == helper_suffix.id && !m.high_confidence));
    assert!(found.iter().any(|m| m.app.id == same_day.id && !m.high_confidence));

    // Giant publishers must NEVER match purely on install date + publisher
    let ms_found = find_bundled_windows_apps(&giant_main, &all, &[]);
    assert!(!ms_found.iter().any(|m| m.app.id == giant_other.id));
}

#[test]
fn build_app_match_tokens_prevents_collisions_with_unrelated_apps() {
    let target = InstalledApp {
        id: "t1".to_string(),
        name: "Alpha Studio".to_string(),
        install_location: Some(r"C:\Program Files\AlphaStudio".to_string()),
        ..InstalledApp::default()
    };
    let unrelated = InstalledApp {
        id: "u1".to_string(),
        name: "Beta Studio".to_string(),
        install_location: Some(r"C:\Program Files\BetaStudio".to_string()),
        ..InstalledApp::default()
    };
    let profile = build_app_match_tokens(&[&target], &[&unrelated]);
    assert!(profile.matches_exact_name("Alpha Studio"));
    assert!(profile.matches_exact_name("AlphaStudio"));
    assert!(!profile.matches_exact_name("Studio"), "shared token must be removed");
    assert!(!profile.matches_exact_name("Beta Studio"));
    assert!(!profile.matches_exact_name("Microsoft"));
    assert!(profile.path_under_install_dirs(r"c:\program files\alphastudio\bin\alpha.exe"));
    assert!(!profile.path_under_install_dirs(r"c:\program files\alphastudio2\bin\app.exe"));
}

#[test]
fn lnk_bytes_reference_any_dir_matches_ascii_and_utf16le() {
    let dirs = vec![r"c:\program files\coolapp".to_string()];
    let mut ascii_blob = vec![0u8; 10];
    ascii_blob.extend_from_slice(br"C:\Program Files\CoolApp\cool.exe");
    ascii_blob.push(0);
    assert!(lnk_bytes_reference_any_dir(&ascii_blob, &dirs));

    let mut utf16_blob = vec![0x01u8]; // odd offset alignment test
    for u in r"C:\Program Files\CoolApp\launcher.exe".encode_utf16() {
        utf16_blob.extend_from_slice(&u.to_le_bytes());
    }
    assert!(lnk_bytes_reference_any_dir(&utf16_blob, &dirs));
    assert!(!lnk_bytes_reference_any_dir(b"unrelated shortcut bytes", &dirs));
}

#[test]
fn macos_uninstaller_detects_bundles_user_data_and_blocks_kernel_denylist() {
    let fx = TempDir::new("mac_uninstall_sandbox");
    let home = fx.path().join("home");
    let apps_dir = home.join("Applications");
    let lib = home.join("Library");
    fs::create_dir_all(apps_dir.join("FooApp.app/Contents")).unwrap();
    fs::create_dir_all(apps_dir.join("FooAppHelper.app/Contents")).unwrap();
    fs::create_dir_all(lib.join("Application Support/com.example.fooapp")).unwrap();
    fs::create_dir_all(lib.join("Caches/com.example.fooapp")).unwrap();
    fs::create_dir_all(lib.join("Preferences")).unwrap();
    fs::create_dir_all(lib.join("Application Support/WeChat")).unwrap();

    // User data file inside Application Support triggers Content-Aware Guard
    write_file(
        &lib.join("Application Support/com.example.fooapp/notes.docx"),
        b"important doc",
    );
    write_file(&lib.join("Caches/com.example.fooapp/cache.tmp"), b"12345");
    write_file(&lib.join("Preferences/com.example.fooapp.plist"), b"plist");

    let target = InstalledApp {
        id: "com.example.fooapp".to_string(),
        name: "FooApp".to_string(),
        identifier: Some("com.example.fooapp".to_string()),
        install_location: Some(apps_dir.join("FooApp.app").to_string_lossy().to_string()),
        source: "AppBundle".to_string(),
        ..InstalledApp::default()
    };
    let helper = InstalledApp {
        id: "com.example.fooapp.helper".to_string(),
        name: "FooApp Helper".to_string(),
        identifier: Some("com.example.fooapp.helper".to_string()),
        install_location: Some(apps_dir.join("FooAppHelper.app").to_string_lossy().to_string()),
        source: "AppBundle".to_string(),
        ..InstalledApp::default()
    };
    let all_apps = vec![target.clone(), helper.clone()];

    let bundled = find_bundled_macos_apps(&target, &all_apps);
    assert_eq!(bundled.len(), 1);
    assert_eq!(bundled[0].app.id, helper.id);
    assert!(bundled[0].high_confidence);

    let ctx = TokenContext {
        home: Some(home.to_string_lossy().to_string()),
        lib_caches: Some(lib.join("Caches").to_string_lossy().to_string()),
        lib_logs: Some(lib.join("Logs").to_string_lossy().to_string()),
        lib_app_support: Some(lib.join("Application Support").to_string_lossy().to_string()),
        lib_prefs: Some(lib.join("Preferences").to_string_lossy().to_string()),
        ..TokenContext::default()
    };

    let res = scan_macos_app_artifacts(&home, &target, &[&target, &helper], &all_apps, &[], &ctx);
    let data_item = res
        .items
        .iter()
        .find(|i| i.path.contains("Application Support") && i.path.contains("com.example.fooapp"))
        .expect("Application Support match");
    assert_eq!(data_item.evidence_kind, EvidenceKind::UserData);
    assert!(
        !res.recommended_ids.contains(&data_item.id),
        "UserData folder MUST NOT be recommended by default"
    );

    let cache_item = res
        .items
        .iter()
        .find(|i| i.path.contains("Caches") && i.path.contains("com.example.fooapp"))
        .expect("Caches match");
    assert!(res.recommended_ids.contains(&cache_item.id));

    // Kernel-protected WeChat directory must NEVER appear in items
    assert!(!res.items.iter().any(|i| i.path.to_lowercase().contains("wechat")));
}

#[test]
fn filter_target_app_pids_matches_install_dir_and_blocks_system_and_self() {
    let dirs = vec![r"D:\百度网盘\安装包\BaiduNetdisk".to_string()];
    let procs = vec![
        (4u32, "System".to_string(), None),
        (
            1234u32,
            "YunDetectService".to_string(),
            Some(PathBuf::from(
                r"D:\百度网盘\安装包\BaiduNetdisk\YunDetectService.exe",
            )),
        ),
        (
            2222u32,
            "ClearSpace".to_string(),
            Some(PathBuf::from(
                r"D:\百度网盘\安装包\BaiduNetdisk\ClearSpace.exe",
            )),
        ),
        (
            3333u32,
            "explorer".to_string(),
            Some(PathBuf::from(
                r"D:\百度网盘\安装包\BaiduNetdisk\explorer.exe",
            )),
        ),
        (
            4444u32,
            "svchost".to_string(),
            Some(PathBuf::from(r"C:\Windows\System32\svchost.exe")),
        ),
        (
            5555u32,
            "OtherApp".to_string(),
            Some(PathBuf::from(r"D:\百度网盘\安装包\BaiduNetdisk2\OtherApp.exe")),
        ),
        (
            6666u32,
            "SelfApp".to_string(),
            Some(PathBuf::from(r"D:\百度网盘\安装包\BaiduNetdisk\SelfApp.exe")),
        ),
    ];

    let hits = filter_target_app_pids(&procs, &dirs, 6666);
    assert_eq!(hits, vec![(1234u32, "YunDetectService.exe".to_string())]);
}

#[test]
fn filter_macos_target_pids_matches_bundle_and_blocks_protected() {
    let apps = vec!["/Applications/DemoApp.app".to_string()];
    let procs = vec![
        (1u32, PathBuf::from("/sbin/launchd")),
        (
            100u32,
            PathBuf::from("/Applications/DemoApp.app/Contents/MacOS/DemoApp"),
        ),
        (
            200u32,
            PathBuf::from("/Applications/DemoApp.app/Contents/MacOS/ClearSpace"),
        ),
        (
            300u32,
            PathBuf::from("/Applications/DemoApp.app/Contents/MacOS/SelfBin"),
        ),
        (
            400u32,
            PathBuf::from("/Applications/DemoApp2.app/Contents/MacOS/DemoApp2"),
        ),
    ];

    let hits = filter_macos_target_pids(&procs, &apps, 300);
    assert_eq!(hits, vec![(100u32, "DemoApp".to_string())]);
}

#[test]
fn join_windows_shell_args_quotes_spaces_and_backslashes() {
    let args = vec![
        "/VERYSILENT".to_string(),
        r"C:\Program Files\My App\".to_string(),
        r#"key="val""#.to_string(),
        "".to_string(),
    ];
    let joined = join_windows_shell_args(&args);
    assert_eq!(
        joined,
        r#"/VERYSILENT "C:\Program Files\My App\\" "key=\"val\"" """#
    );
}

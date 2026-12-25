# ClearSpace M4 Real-Machine QA & Acceptance Checklist

> Verification Date: 2026-12-25  
> Platform Tested: Windows (standard user account `asus`, non-elevated)  
> Toolchain: `rustc 1.101.0` / `cargo 1.101.0` / `Node.js` / `Vite 8.4.6` / `Tauri 2.13.1`  
> Target Quick Smart Scan Latency: `< 1,500 ms`

---

## 1. Rule Pack Full Audit (`rules/*.json`)

- [x] `rules/windows.json` — **23 rules** (`version: 2`, `os: "windows"`):
  - Fixed `win_opera` to cover both `{LOCAL}\Opera Software\Opera Stable` and `{ROAMING}\Opera Software\Opera Stable` (`type: "chromium"`).
  - Fixed `win_spotify` to cover both `{LOCAL}\Spotify\Storage` and `{ROAMING}\Spotify\Storage`.
  - Added 6 high-value safe/expired Windows system rules:
    - `win_temp_user` (`Expired`, `old_days: 2`, `{TEMP}`)
    - `win_temp_sys` (`Expired`, `admin: true`, `old_days: 2`, `{WIN}\Temp`)
    - `win_crash_dumps` (`Expired`, `old_days: 2`, `{LOCAL}\CrashDumps`)
    - `win_sys_dumps` (`Expired`, `admin: true`, `old_days: 2`, `{WIN}\Minidump`, `{WIN}\LiveKernelReports`, `{WIN}\MEMORY.DMP`)
    - `win_wer_user` (`SafeCache`, `{LOCAL}\Microsoft\Windows\WER`)
    - `win_wer_sys` (`SafeCache`, `admin: true`, `{PROGRAMDATA}\Microsoft\Windows\WER`)
  - Updated `dynamic_skip_apps` with `spotify`, `crashdumps`, `wer`.
- [x] `rules/macos.json` — **15 rules** (`version: 2`, `os: "macos"`):
  - Fixed `mac_firefox` item type from `"path"` to `"firefox"` (protects profile data, only cleans `cache2`/`startupCache`/`shader-cache`).
  - Normalized `mac_logs` CrashReporter path to `{LIB_APP_SUPPORT}/CrashReporter`.
  - Added 5 cross-OS parity rules: `mac_vivaldi`, `mac_opera`, `mac_vscode`, `mac_discord`, `mac_spotify`.
  - Updated `dynamic_skip_apps` with `vivaldi`, `com.operasoftware.opera`, `code`, `discord`, `com.spotify.client`.
  - Added `mac_spotify` sensitive-app warning & 5 MB threshold in `planner.rs`.
- [x] `rules/dev_common.json` — **14 rules** (`version: 2`, `os: "all"`):
  - Added `{LIB_CACHES}/uv` to `dev_uv`.
  - Added 3 high-value dev rules: `dev_nuget_http` (`SafeCache`), `dev_nuget_pkg` (`Rebuildable`), `dev_conda` (`Rebuildable`).
- [x] Merged uniqueness & safety validation (`scripts/validate-json.mjs` + `cleaner-core`):
  - `windows + dev_common`: **37 unique rules, 70 unique items**, 0 duplicates, 0 unresolved tokens, 0 denylist hits.
  - `macos + dev_common`: **29 unique rules, 47 unique items**, 0 duplicates, 0 unresolved tokens, 0 denylist hits.
  - Schema rejects unknown/unclosed `{...}` tokens, duplicate normalized items, `Expired` rules with `old_days == 0`, and `old_days > 0` combined with `whole == true`.

---

## 2. Real-Machine Performance & Memory Benchmark (Release Build)

Command:
```powershell
cargo test --release -p clearspace --lib real_machine_m4_qa_and_benchmark --no-run
# Run compiled binary with --ignored --nocapture while sampling PeakWorkingSet64
```

| Scenario | Cold / Warm | Wall-Clock Time | Targets | AutoSafe | Decision Cards | AdminLocked | HiddenNoise | Residue Items | Peak Working Set |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Quick Smart Scan** (`include_deep=true, include_residue=false`) | Cold | **125 ms** | 95 | 18 (270.8 MB) | 5 | 3 | 0 | 0 | — |
| **Quick Smart Scan** (`include_deep=true, include_residue=false`) | Warm | **125 ms** | 95 | 18 (270.8 MB) | 5 | 3 | 0 | 0 | — |
| **Full Smart Scan** (`include_deep=true, include_residue=true`) | Warm | **286 ms** | 95 | 18 (270.8 MB) | 7 | 20 | 29 | 49 | **32.90 MB** |

Target check: **125 ms < 1,500 ms** (**12× faster than target**).

### Single-Thread Rule Target Breakdown (Top Contributors)
| Time (1 thread) | Files | Size | Path |
| :---: | :---: | :---: | :--- |
| 591 ms | 90,037 | 1,424.5 MB | `C:\Users\asus\AppData\Local\pnpm\store` |
| 41 ms | 876 | 46.8 MB | `C:\Users\asus\AppData\Local\Temp` |
| 23 ms | 356 | 147.4 MB | `C:\Users\asus\AppData\Local\npm-cache` |
| < 1 ms | 695 | 40.3 MB | `C:\Users\asus\AppData\Local\Google\Chrome\User Data\Profile 1\Code Cache` |
| < 1 ms | 245 | 37.6 MB | `C:\Users\asus\.cargo\registry\cache` |
| < 1 ms | 8 | 157.0 MB | `C:\Users\asus\AppData\Local\JetBrains\PyCharm2024.1\caches` |
| < 1 ms | 7 | 463.7 MB | `C:\Users\asus\.cache\huggingface\hub` |

### Optimizations Implemented
- Replaced per-child `fs::symlink_metadata(&entry_path)` with `entry.metadata()` (never follows symlinks, avoids extra NTFS syscall per file) across `scanner.rs`, `content_guard.rs`, `common.rs`, and `windows.rs`.
- Upgraded `scan_targets_parallel` to a pure-`std` **work-stealing directory queue** (`Mutex` + `Condvar` + atomic target accumulators), distributing large trees like `pnpm\store` (90k files) across up to 16 workers with exact `tree_operation` parity and `old_days` cutoff support.
- Added `enumerate_process_names_only()` in `windows.rs` to skip `OpenProcess`/`QueryFullProcessImageNameW` when only names are needed.
- Skipped `\Microsoft\` task subtree prior to recursion in `collect_task_files`.
- Checked residue folder linkage & `age_days` before directory walks, then measured remaining candidates in parallel (`std::thread::scope`, capped at 8 threads).
- Ran rule scan, deep system scan, and residue scan concurrently in `run_smart_scan`.

---

## 3. Real-Machine Defects Caught & Fixed During M4 QA

- [x] **UTF-8 char-boundary panic on Chinese Windows service paths (`crates/cleaner-platform/src/win_logic.rs`)**:
  - `parse_service_image_path` sliced `pn[..12]` and `resolve_muicache_path` sliced `s[i..]` without checking UTF-8 char boundaries.
  - Replaced with `pn.get(..12)` / `s.get(i..)` and added non-ASCII regression tests in `platform_adapters.rs`. Verified `STDERR: (empty)`.
- [x] **WSL2 virtual disk false positive (`AppData\Local\wsl\...\ext4.vhdx`, 14.1 GB)**:
  - Added VM disk extensions (`.vhdx`, `.vhd`, `.vmdk`, `.qcow2`, `.vdi`, `.ova`) to `USER_DATA_EXTENSIONS` in `content_guard.rs`.
  - Added `"wsl"`, `"docker"`, `"dockerdesktop"` to `FOLDER_PROTECT` in `win_logic.rs`.
  - Verified `wsl` no longer appears in Full Smart Scan residue cards (Full scan dropped from 443 ms → 286 ms).
- [x] **Extensionless game save warning gap (`AppData\Roaming\StardewValley\Saves\...\SaveGameInfo`)**:
  - Added `USER_DATA_DIR_NAMES` (`saves`, `savegames`, `save_games`, `savedata`, `save_data`, `savegame`) and `USER_DATA_FILE_NAMES` (`savegameinfo`, `steam_autocloud.vdf`) to `content_guard.rs`.
  - Verified `StardewValley` (20.2 MB) is now flagged with `warn=true` on its `DecisionCard`.

---

## 4. Zero-Network & Offline Security Audit

- [x] **Rust Dependency Tree (Windows `x86_64-pc-windows-msvc` & macOS `aarch64-apple-darwin`)**:
  - `cleaner-core`: only `serde`, `serde_json` (zero OS/network crates).
  - `cleaner-platform`: `cleaner-core`, `serde`, `serde_json`, `plist`, plus `winreg`/`windows-sys` (Windows) or `libc`/`trash` (macOS).
  - Workspace (`src-tauri`): **0 hits** for `reqwest`, `hyper`, `curl`, `ureq`, `surf`, `tungstenite`, `rustls`, `native-tls`, `openssl`, `socket`, `telemetry`, `sentry`, `analytics`, or updater crates.
  - `tokio` features pulled by `tauri`: `bytes`, `fs`, `io-util`, `rt`, `rt-multi-thread`, `sync` — **no `net` feature**.
  - `http` and `url` crates are strictly internal Tauri local protocol/IPC types.
- [x] **Frontend Source & Built `dist/` Audit**:
  - Zero `http://`, `https://`, `fetch(`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `@import`, Google Fonts, or CDN references in `src/`, `index.html`, or `src/App.css`.
  - Built `dist/assets/index-*.js` contains only React error message strings (`https://react.dev/errors/`), W3C XML/SVG namespaces (`http://www.w3.org/...`), and Vite's same-origin `modulepreload` polyfill (`fetch(e.href,n)`). Zero `XMLHttpRequest`/`WebSocket`/`sendBeacon`/`EventSource`.
- [x] **CSP Hardening (`src-tauri/tauri.conf.json`)**:
  - `"default-src 'self'; connect-src 'self' ipc: http://ipc.localhost; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'"`
- [x] **Minimal Capabilities (`src-tauri/capabilities/default.json`)**:
  - Grants only `["core:default"]`.

---

## 5. Functional, Permission & Safety Acceptance Checklist

- [x] **Standard User Mode**: Verified running as non-elevated Windows user (`elevated=false`, `user=asus`); `AutoSafe` caches scan & clean cleanly while system items (`win_temp_sys`, `win_sys_dumps`, `win_wer_sys`, `win_wu`, `WinSxS`, HKLM residue) are properly gated into `AdminLocked`.
- [x] **UAC Elevation Argument Passing**: Verified `parse_target_user_args` + `WindowsAdapter::with_target_user` redirects `{PROFILE}`, `{LOCAL}`, `{ROAMING}`, `{TEMP}`, and `{HOME}` cleanly when invoked with `--target-sid` / `--target-profile`.
- [x] **Temporary Sandbox Dry-Run vs Execute Parity + Junction Safety + Real Recycle Bin Undo**:
  - Cache directory (`6,144 B`) with child NTFS junction pointing to external `precious.docx` canary + residue folder (`42 B`).
  - Dry-Run projected: `6,186 B` (files untouched).
  - Real Execute freed: `6,186 B` (**exact byte parity**).
  - NTFS junction entry removed; external canary survived intact.
  - Residue folder moved to real Windows Recycle Bin; `restore_undo_session` restored `1` item, `0` failures, payload verified byte-for-byte.
  - Sandbox directory cleaned up completely afterwards.
- [x] **UI Defaults & Copy Polish**:
  - `dryRun` defaults to `false` in `src/App.tsx` (ordinary users can clean directly) while keeping the prominent `Dry-Run Preview` toggle pill.
  - `drawer.title` updated to `"清理预览清单"` (`zh-CN`) / `"Cleanup Preview Queue"` (`en-US`) with exact i18n key parity (200 keys).
- [x] **Clean-Tree Verification Gates (0 warnings, 0 failures)**:
  - `npm run validate`
  - `npm run build`
  - `RUSTFLAGS="-D warnings" cargo test --workspace` (`cleaner-core`: 70, `cleaner-platform`: 24, `clearspace_lib`: 10 passed / 1 ignored real-machine QA test)
- [ ] **macOS Real-Machine Spot Check** (deferred to `macos-latest` CI / M5 release validation): verify Full Disk Access probe, `NSFileManager` Trash restore, `tmutil` snapshots, and `mac_firefox` rule expansion on macOS hardware.
- [ ] **Manual Interactive Elevated Launch Check** (optional user sanity check): click "Relaunch as Admin" in the desktop GUI, approve UAC prompt, confirm the elevated window retains the original user's profile and unlocks `AdminLocked` items.

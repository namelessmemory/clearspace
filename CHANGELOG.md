# Changelog

All notable changes to ClearSpace are documented in this file.  
本项目的重要变更均记录于此。

## [1.0.0] - 2026-12-25

First cross-platform open-source release for **Windows (x64)** and **macOS (Universal: Apple Silicon + Intel)**.  
ClearSpace 首个双平台正式开源版本（Windows x64 + macOS 通用镜像 Apple Silicon / Intel）。

### Highlights · 核心亮点

- **Fast & Lightweight / 极速轻量**
  - Real-machine Release benchmark (Windows): **125 ms** Quick Smart Scan (cold & warm), **286 ms** Full Smart Scan (including residue detection), **32.9 MB** peak working set (`PeakWorkingSet64`).
  - Windows 实机 Release 基准测试：快速智能扫描 **125 ms**（冷/热一致），全量扫描 **286 ms**，峰值内存仅 **32.9 MB**。
- **100% Offline & Zero Telemetry / 100% 离线零遥测**
  - Audited Rust dependency tree and frontend bundle: zero networking crates, zero analytics, zero crash reporters, zero remote update checkers, strict offline Tauri CSP, and minimal `core:default` capabilities.
  - 完整审计 Rust 依赖树与前端产物：零网络请求库、零埋点分析、零崩溃上报、零更新检查，内置严格离线 CSP 与最小权限策略。
- **5-Layer Safety Kernel (`cleaner-core`) / 五层独立安全防线**
  - Abstract runtime path tokens, root & child symlink / NTFS junction / reparse-point ban, hardcoded unoverrideable kernel denylist (WeChat / `xwechat_files`, QQ, Telegram, WhatsApp, Keychain, browser credentials, system roots), 200-file content-aware sampling guard (including VM disks `.vhdx`/`.vhd`/`.vmdk`/`.qcow2`/`.vdi`/`.ova` and extensionless game saves), and Recycle Bin / Trash + `.reg`/`.xml` backup undo journal.
- **Native Platform Adapters (`cleaner-platform`) / 原生平台适配器**
  - **Windows**: fixed-drive verification before silent Recycle Bin operations, UAC elevation preserving original user profile (`--target-sid` / `--target-profile`), `DISM` WinSxS component cleanup, Delivery Optimization, registry/task backup & restore, Uninstall/Run/Service residue detection.
  - **macOS**: OS Trash integration, Full Disk Access probe & settings helper, Bundle ID residue matching, `tmutil` local snapshots, Xcode/Homebrew cache rules.
- **Guided Desktop UI (Tauri 2 + React/TypeScript) / 零干扰向导式界面**
  - One-click **Smart Clean**, 4-tier classification (`AutoSafe` / `AdminLocked` / `PromptCards` / `HiddenNoise`), modal **Decision Cards** wizard (size, path, impact, risk warning, undoability, 4 actions), Dry-Run parity preview drawer, Advanced Deep/Residue tabs, Undo Center with fingerprint ignore memory, Light/Dark theme, and `zh-CN` / `en-US` exact key parity (200 keys).
  - Displays unified app version (`v1.0.0`) in the sidebar footer and About & Privacy view.
- **Verified Rule Packs / 审计通过的规则库**
  - `windows.json` (23 rules), `macos.json` (15 rules), `dev_common.json` (14 rules).
  - Merged sets: **37 unique rules / 70 items** on Windows, **29 unique rules / 47 items** on macOS, validated with zero duplicates, zero unresolved tokens, and zero denylist hits.

### Fixed · 修复与加固

- Fixed UTF-8 char-boundary panic risk on non-ASCII Windows service paths (`parse_service_image_path`, `resolve_muicache_path`).
- Protected WSL2/Docker virtual disks and extensionless game save directories (`Saves/`, `SaveGameInfo`, `steam_autocloud.vdf`) from false-positive residue deletion.
- Added automated version parity checks across `package.json`, `src-tauri/tauri.conf.json`, `Cargo.toml`, and `src-tauri/Cargo.toml` in `scripts/validate-json.mjs`.

### Release Packaging · 发布产物

- Dual-OS GitHub Actions workflow (`.github/workflows/release.yml`) triggered by `v*` tags or manual `workflow_dispatch`:
  - `ClearSpace-v1.0.0-windows-x64-portable.zip` (portable executable + `LICENSE` + bilingual quick-start guide)
  - `ClearSpace-v1.0.0-windows-x64-setup.exe` (NSIS installer)
  - `ClearSpace-v1.0.0-macos-universal.dmg` (Universal `arm64` + `x86_64`)
  - `SHA256SUMS.txt` (SHA-256 integrity checksums for all artifacts)
- Releases are created as **Draft** for manual verification prior to publishing.

### Test Summary · 测试与校验

- `cleaner-core`: 70 tests passed
- `cleaner-platform`: 24 tests passed
- `clearspace_lib`: 10 tests passed (1 ignored real-machine QA benchmark)
- Zero compiler warnings (`RUSTFLAGS="-D warnings"`)

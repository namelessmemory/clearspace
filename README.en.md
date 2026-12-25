# ClearSpace

**A 100% offline, zero-telemetry, open-source cross-platform disk cleaner** for **Windows and macOS**, built with **Rust + Tauri 2 + React/TypeScript**.

> [中文文档](./README.md) · [Changelog](./CHANGELOG.md) · [Roadmap](./ROADMAP.md) · [Architecture](./docs/ARCHITECTURE.md) · [Safety Model](./docs/SAFETY_MODEL.md) · [UX Flow](./docs/UX_FLOW.md) · [M4 QA Report](./docs/QA_CHECKLIST.md)

## Highlights

- **125 ms Quick Smart Scan**: Multi-threaded work-stealing Rust scanner benchmarked on real Windows hardware at **125 ms** (Quick Smart Scan) and **286 ms** (Full Scan with residue detection).
- **33 MB Peak RAM**: Lightweight Tauri 2 desktop app using OS WebView (`32.9 MB` peak working set), with zero external runtime dependencies.
- **5-Layer Independent Safety Kernel**:
  1. Portable abstract path tokens (resolved dynamically at runtime for the target account);
  2. Root & child symlink / NTFS junction / reparse-point ban;
  3. Hardcoded unoverrideable kernel denylist (system roots, WeChat / `xwechat_files`, QQ, Telegram, WhatsApp, Keychain, browser credentials);
  4. 200-file content-aware sampling guard (demotes folders containing documents, media, archives, DBs, keys, VM disks, or game saves to warning cards);
  5. Recycle Bin / Trash + `.reg` / `.xml` backup undo journal (skip on failure — never silently hard-delete residue).
- **100% Offline & Zero Telemetry**: Zero networking crates, analytics, crash reporters, or remote update checkers; locked-down offline CSP, minimal capabilities, and auditable JSON rule packs under `rules/`.
- **Zero-Hunting Guided UX**: One click on **Smart Clean** clears zero-risk caches, hides tiny low-confidence noise, and presents concise Decision Cards only for high-impact items with path, size, impact, risk warnings, and reversibility — plus Dry-Run preview parity and an Undo Center.

## Downloads & Usage (GitHub Releases)

Download prebuilt binaries from [GitHub Releases](https://github.com/namelessmemory/clearspace/releases) (latest version: **`v1.0.0`**):

| Platform | Asset | Description |
| :--- | :--- | :--- |
| Windows x64 (Portable) | `ClearSpace-v1.0.0-windows-x64-portable.zip` | Extract and run `ClearSpace.exe` directly (includes `LICENSE` and `README-PORTABLE.txt`) |
| Windows x64 (Installer) | `ClearSpace-v1.0.0-windows-x64-setup.exe` | Optional NSIS installer |
| macOS (Universal) | `ClearSpace-v1.0.0-macos-universal.dmg` | Supports both Apple Silicon (`arm64`) and Intel (`x86_64`) |
| Checksums | `SHA256SUMS.txt` | SHA-256 hashes for every release artifact |

### Quick Start

1. **Windows**:
   - Extract `ClearSpace-v1.0.0-windows-x64-portable.zip` (or run `setup.exe`);
   - Launch `ClearSpace.exe` and click **Smart Clean**;
   - For system-level items (WinSxS, Windows Update, etc.), click **Relaunch as Admin** in the banner.
2. **macOS**:
   - Open `ClearSpace-v1.0.0-macos-universal.dmg` and drag `ClearSpace.app` into `/Applications`;
   - To scan protected caches (e.g., Safari), grant Full Disk Access under **System Settings → Privacy & Security → Full Disk Access** and restart.

### Honest Notice for Unsigned Binaries

This open-source `v1.0.0` release is **not yet commercially code-signed** (Windows Authenticode / Apple Developer ID). Please **verify `SHA256SUMS.txt` first**, then allow launch:

- **Windows SmartScreen**:
  When Windows shows *"Windows protected your PC"*, click **More info → Run anyway**.
- **macOS Gatekeeper**:
  If macOS warns that the developer cannot be verified or the app is damaged, move `ClearSpace.app` to `/Applications` and run:
  ```bash
  xattr -d com.apple.quarantine /Applications/ClearSpace.app
  # If nested components remain quarantined, clear recursively:
  xattr -dr com.apple.quarantine /Applications/ClearSpace.app
  ```

### Verify File Integrity (`SHA256SUMS.txt`)

Compare the computed digest against the matching line in `SHA256SUMS.txt`:

- **Windows (PowerShell)**:
  ```powershell
  Get-FileHash .\ClearSpace-v1.0.0-windows-x64-portable.zip -Algorithm SHA256
  ```
- **macOS (Terminal)**:
  ```bash
  shasum -a 256 ClearSpace-v1.0.0-macos-universal.dmg
  ```

## Build from Source

Prerequisites:
- Windows: Visual Studio 2022 (MSVC C++ build tools)
- macOS: Xcode Command Line Tools
- Node.js 22+
- Rust toolchain (`stable`)

Commands:

```bash
npm ci
npm run validate            # Check rule JSON schema, i18n parity, and version parity
npm run build               # Build frontend (TypeScript + Vite)
cargo test --workspace      # Run all Rust workspace tests
npx tauri build             # Build Release bundle for the host OS
```

## License

[MIT License](./LICENSE)

# ClearSpace — Workspace Rules

ClearSpace is a **100% offline, zero-telemetry, open-source cross-platform disk cleaner** targeting **Windows and macOS** (built with **Rust + Tauri 2 + React/TypeScript**), with a future path to reuse `cleaner-core` on HarmonyOS PC via NAPI.

## Non-Negotiable Safety Invariants

1. **Offline & Zero Telemetry**: Never add network requests, analytics, update checkers, or remote API calls inside the application binary.
2. **Root & Child Symlink / ReparsePoint Ban**: Never follow symlinks, Windows junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), or macOS aliases during scanning, content sampling, or deletion. Only delete the link entry itself when explicitly clearing an entire rebuildable directory.
3. **Hardcoded Kernel Denylist**: `cleaner-core` enforces an unoverrideable denylist (drive roots, system directories, user home roots, WeChat / WeChat 4.x `xwechat_files`, QQ, Telegram, WhatsApp, Keychain/Credential stores). No external rule in `rules/*.json` may bypass this denylist.
4. **No Silent Permanent Delete for Residue**: Suspect residue folders and user-adjacent items must always go to the OS Recycle Bin / Trash (verifying fixed local drive on Windows). If moving to Trash fails, **skip and report** — never silently fall back to permanent deletion.
5. **Content-Aware Guard Before Auto-Clean**: Any `PathLinked` / orphan folder eligible for auto-clean must pass the 200-file content sampler (`InspectFolderContent`). If documents, media, archives, databases, keys, or game saves are detected, demote it to a warning `DecisionCard` and recommend skipping.
6. **Dry-Run / Execute Parity**: Scanning (`Dry-Run`) and execution must share the exact same traversal, filter, and guard logic so reported bytes match deleted bytes.

## Engineering Conventions

- Keep repository path strictly **pure ASCII, lowercase, no spaces** (`E:\project\antigravity\clearspace`).
- Develop milestone by milestone (`ROADMAP.md`); run `cargo test --workspace` and rule JSON validation before committing each milestone.
- Keep platform-specific syscalls isolated inside `crates/cleaner-platform`; keep `crates/cleaner-core` pure cross-platform Rust with high unit-test coverage.
- Never commit local logs (`*.log`), scan reports (`*.csv`), build outputs (`target/`, `dist/`), or secrets.
- Every UI string must exist in both `zh-CN` and `en-US` locale files with exact key parity.
- Reference PowerShell prototype (Windows rules & battle-tested invariants): `E:\project\zcode\缓存清理` (read-only reference).

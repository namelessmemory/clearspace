# ClearSpace Roadmap

> Strategy: Build a fast, trustworthy, open-source cross-platform disk cleaner distributed via **GitHub Releases** first (portable Windows `.exe`/`.zip` + macOS `.dmg`), gather real user feedback, then evaluate store signing/distribution.

## Milestones

| Milestone | Scope | Exit Criteria | Status |
| :--- | :--- | :--- | :---: |
| **M0** | **Toolchain & Tauri Bootstrap** — Install `rustup` (`winget install Rustlang.Rustup`), scaffold `src-tauri/` + Vite/React/TS frontend, verify `cargo test --workspace` and `npm run tauri dev` | Blank ClearSpace window launches on Windows with IPC ping | Done |
| **M1** | **`cleaner-core` Engine & Safety Tests** — Implement rule loader & token expander, safe non-reparse parallel walker (`jwalk`/`rayon`), 200-file content-aware sampler, 4-tier Smart Planner (`AutoSafe` / `AdminLocked` / `PromptCards` / `HiddenNoise`), Undo Journal, and 50+ unit tests (junctions, symlinks, denylist, Dry-Run parity, fingerprint memory) | `cargo test -p cleaner-core` passes 50+ tests with 0 failures | Done |
| **M2** | **Platform Adapters (`windows.rs` + `macos.rs`)** — Windows: fixed-drive silent Recycle Bin (`IFileOperation`/SHFileOperationW), UAC elevation & target SID/profile handling, `DISM` WinSxS, Delivery Optimization, registry/task backup & restore, Uninstall/Run/Service residue detection. macOS: `trash::delete` / `NSFileManager`, Full Disk Access check & prompt helper, `Bundle ID` residue matching, `tmutil` snapshots, Xcode/Homebrew helpers | Adapters compile cleanly on both `windows-latest` & `macos-latest` CI | Done |
| **M3** | **Tauri 2 + React/TS Desktop UI** — Modern light/dark UI, **Smart Guided Clean** hero button, per-drive space bars, modal **Decision Cards** wizard (size, path, impact, red warning, undo badge, 4 actions), Dry-Run preview drawer, Residue/Deep advanced tabs, Undo Center, `zh-CN`/`en-US` toggle, streaming progress events | Full end-to-end interactive clean & undo verified on Windows | Done |
| **M4** | **Rule Pack Verification & Real-Machine QA** — Validate every rule path in `rules/windows.json`, `rules/macos.json`, `rules/dev_common.json`, benchmark scan speed (< 1.5s target), verify zero network calls, test on fresh non-dev user profile and elevated/standard accounts | Sub-2s Quick scan + zero false-positive deletes in QA checklist | Done |
| **M5** | **Dual-OS GitHub Actions Release (`v1.0.0`)** — Automated `windows-latest` & `macos-latest` builds producing portable `.exe`/`.zip` + `.dmg` + `SHA256SUMS.txt`, honest SmartScreen/Gatekeeper docs, GitHub Release announcement | Automated dual-OS Draft Release `v1.0.0` with verified checksums ready for final publish | Done |

## Future (Post-v1.0)
- **HarmonyOS PC Adapter**: Compile `cleaner-core` as NAPI `.so` library for ArkUI front-end covering user-authorized public folders, dedupe, and dev workspace build-artifact cleanup.
- **Code Signing & Store Packaging**: Evaluate Windows Authenticode / Microsoft Store and Apple Developer ID notarization once GitHub feedback validates demand.

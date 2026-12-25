# ClearSpace Architecture

## 1. Design Principles

- **Small & Native**: Rust backend + OS WebView2/WebKit via Tauri 2 keeps installers around ~6–12 MB with minimal RAM usage.
- **Shared Core (~80% Reuse)**: Scanning, token expansion, safety guards, content sampling, Smart Scoring, and Undo journaling live in `crates/cleaner-core` with zero GUI or OS-specific dependencies.
- **Thin Platform Adapters (~20%)**: Only OS-native trash, elevation, permission checks, system maintenance commands, and uninstall/residue discovery live in `crates/cleaner-platform`.
- **100% Offline & Transparent**: Zero network crates (`reqwest`, etc.) in the dependency graph.

## 2. Layered Structure

```text
clearspace/
├── crates/
│   ├── cleaner-core/          # Pure Rust domain logic & safety kernel
│   │   └── src/lib.rs         # Types, PlatformAdapter trait, kernel denylist, planner
│   └── cleaner-platform/      # OS adapters compiled via #[cfg(target_os)]
│       └── src/
│           ├── lib.rs
│           ├── windows.rs     # Fixed-drive recycle bin, DISM, registry/task backup
│           └── macos.rs       # Trash, Full Disk Access, Bundle ID residue, tmutil
├── rules/                     # Declarative, auditable JSON rule packs
│   ├── schema.md
│   ├── windows.json
│   ├── macos.json
│   └── dev_common.json
├── src-tauri/                 # (M0) Tauri 2 shell & IPC command bindings
├── src/                       # (M0/M3) React + TypeScript UI
├── docs/                      # Architecture, Safety Model, UX Flow
└── .github/workflows/ci.yml   # Dual-OS CI (windows-latest + macos-latest)
```

## 3. Tauri IPC Contract (Planned for M3)

| Command | Input | Output | Notes |
| :--- | :--- | :--- | :--- |
| `check_permissions` | none | `{ isAdmin, fullDiskAccess, os }` | Drives badges & elevation/FDA guides |
| `get_drive_info` | none | `DriveInfo[]` | Ready fixed drives only (never blocks on offline network shares) |
| `scan_smart` | `{ dryRun: bool, includeDeep: bool, includeResidue: bool }` | `SmartCleanPlan` | Emits `scan-progress` events |
| `execute_plan` | `{ items: ScanItem[], permanentForSafe: bool }` | `CleanReport` | Emits `clean-progress` events; records `UndoEntry` |
| `ignore_item` | `{ item: ScanItem }` | `bool` | Stores path+size+mtime fingerprint (never auto-deletes) |
| `list_undo_sessions` | none | `UndoSession[]` | Reads local undo journal |
| `undo_session` | `{ sessionId: string }` | `UndoReport` | Restores recycled files / backed-up registry & tasks |

## 4. HarmonyOS PC Reuse Path (Future)

Because `cleaner-core` has no Tauri, Win32, or Cocoa dependencies, it can later compile via `napi-ohos` / `cdylib` into a native `.so` consumed by ArkTS/ArkUI for user-authorized directory dedupe, large-file cleanup, and developer build-artifact cleanup (`node_modules`, `target`, `build`, `dist`).

# ClearSpace Safety Model

Every cleanup decision in ClearSpace passes through **five independent defense layers**. No external rule or UI flag can bypass layers 2–4.

## Layer 1 — Abstract Token Resolution
Rules never hardcode user paths or drive letters. All paths use portable tokens resolved at runtime for the active OS and target user account:
- **Windows**: `{LOCAL}`, `{ROAMING}`, `{PROFILE}`, `{WIN}`, `{PROGRAMDATA}`, `{PF}`, `{PF86}`, `{DOCS}`
- **macOS**: `{HOME}`, `{LIB_CACHES}`, `{LIB_LOGS}`, `{LIB_APP_SUPPORT}`, `{LIB_PREFS}`

## Layer 2 — Double ReparsePoint / Symlink Protection
Before inspecting, sampling, counting, or deleting **any** directory:
1. Check attributes on the **root path itself** — if symlink, junction, or reparse point, refuse to enter.
2. Check attributes on **every child entry** — never push links onto the traversal stack.
3. Only remove the link entry itself (non-recursively) when explicitly clearing a whole rebuildable cache folder.

## Layer 3 — Hardcoded Kernel Denylist
Enforced inside `cleaner-core` (cannot be overridden by `rules/*.json`):
- Drive/filesystem roots (`C:\`, `/`, `/System`, `/usr`, `/bin`, `/Library` top-level).
- System directories (`Windows`, `Program Files`, `ProgramData`, `System32`, `/Applications`).
- User home roots and parent `Users` directories.
- Chat & messaging data (`WeChat Files`, `xwechat_files`, `Tencent Files`, `Telegram Desktop`, `WhatsApp`, `Discord` messages).
- Browser credentials/session data (`Cookies`, `Login Data`, `Bookmarks`, `Local Storage`, `Service Worker/CacheStorage`).
- Registry trunk keys (`Uninstall`, `Run`, `RunOnce`, `Services`, `Classes`, `CurrentVersion`).

## Layer 4 — Content-Aware Sampling Guard
Before any orphan/residue folder (`PathLinked` or `NameOnly`) is eligible for auto-clean or presented as safe:
- Sample up to **200 files** (non-reparse stack walk, typically < 1 ms).
- If any file matches sensitive extensions — documents (`.docx`, `.pdf`, `.md`, `.xlsx`, `.pptx`), media (`.jpg`, `.png`, `.mp4`, `.mp3`, `.psd`), archives (`.zip`, `.rar`, `.7z`), databases/keys (`.db`, `.sqlite`, `.kdbx`, `.pfx`, `.pem`, `.key`), or game saves (`.sav`, `.save`, `.slot`, `.world`) — **force-demote** it to a warning `DecisionCard` recommending Skip.

## Layer 5 — Reversible Operations & Undo Journal
- **Rebuildable caches (`AutoSafe`)**: Permanent delete for speed (never wastes C: disk copying cross-drive into Recycle Bin), logged with freed byte counts.
- **Residue folders & shortcuts**: Always sent to OS Recycle Bin / Trash. On Windows, verify `DriveType::Fixed` before calling silent `SHFileOperationW` so network/removable drives never silently hard-delete. Failure = skip, **never** permanent delete.
- **Registry keys / values / services / scheduled tasks**: Export `.reg` / `.xml` backup **before** deletion; if backup fails, refuse to delete. Roll back `Start-Service` if `sc delete` fails.
- **Fingerprint Ignore Memory**: Ignoring a suspect folder saves `(normalized_path, bytes, last_write_utc_ticks)`. It stays hidden while unchanged and automatically re-surfaces if its contents change.

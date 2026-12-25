# ClearSpace UX Flow — Zero-Hunting Guided Cleanup

## Goal
An ordinary user opens ClearSpace, clicks **one button**, optionally answers **2–5 clear cards** for genuinely impactful items, and reclaims gigabytes safely — without ever scrolling through 200 cryptic folders.

## Primary Flow: ✨ Smart Guided Clean

1. **Click `Smart Clean`** (optional `Dry-Run` toggle previews without deleting).
2. **Background parallel scan** (0.5–1.5s target) emits live progress events (never freezes UI).
3. **4-Tier Automatic Classification**:
   - **`AutoSafe`** — Zero-risk rebuildable caches + proven dead-shell entries with no user data. Summarized in one clean line (`143 items · 11.3 GB`).
   - **`AdminLocked`** — Items needing elevation/FDA, merged into a single subtle banner with a one-click `Elevate` / `Open Settings` action.
   - **`PromptCards`** — Only high-value impactful items, sorted largest-first (Recycle Bin/Trash ≥ 1 MB, WinSxS/Time Machine snapshots when elevated, heavy dev/AI caches ≥ 10 MB, Teams/Spotify ≥ 5 MB, suspect residue folders ≥ 20 MB, or any `PathLinked` folder flagged by the Content-Aware Guard).
   - **`HiddenNoise`** — Tiny/uncertain items (< 10 MB dynamic cache, < 20 MB `NameOnly` folder like `45 B`). Hidden quietly inside Advanced tabs.
4. **Modal Decision Card Wizard** (only shown for `PromptCards`):
   - Badge: `Decision 1 / 3`
   - Title + Size pill (e.g. `WinSxS Component Cleanup · 12.35 GB (ref size)`)
   - Full path box (wrappable, selectable)
   - Plain-language **Impact** explanation
   - Optional red **Warning** banner (e.g. detected `.sav`/`.docx`, Teams re-login, AI model weights)
   - **Undoable** indicator (`Sent to Recycle Bin — restorable` vs `Cannot undo automatically`)
   - 4 buttons: **`Clean Item`** | **`Skip`** | **`Ignore (Don't Ask)`** | **`Skip Rest & Start`**
5. **Execution & Summary**:
   - Shows freed space per drive, running-app locked skips (e.g., Chrome/Edge/Steam), and one-click **Undo** button for reversible actions.

## Building Trust for GitHub Releases
- **Zero network calls** (stated clearly in UI About section & README).
- **CI-built binaries with `SHA256SUMS.txt`**.
- **Honest unsigned binary notice** in README explaining Windows SmartScreen ("More info → Run anyway") and macOS Gatekeeper (`xattr -d com.apple.quarantine`) until commercial code signing is added.

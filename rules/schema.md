# ClearSpace Rule Schema (`version: 2`)

All cleanup rules live in plain, auditable JSON files under `rules/` (`windows.json`, `macos.json`, `dev_common.json`).

## Fields
- `version`: `2`
- `os`: `"windows" | "macos" | "all"`
- `dynamic_skip_apps`: lowercase directory names excluded from heuristic dynamic scanning
- `rules[]`:
  - `key`: unique identifier (e.g. `"chrome"`, `"xcode_derived"`)
  - `app`: human-readable application name
  - `desc`: short description of what is cleaned
  - `kind`: `"SafeCache"` (L1 AutoSafe) | `"Rebuildable"` (L2 PromptCard)
  - `admin`: boolean (`true` requires elevation / Full Disk Access)
  - `impact`: plain-language consequence shown in Decision Cards
  - `items[]`:
    - `type`: `"path"` | `"chromium"` | `"firefox"` | `"jetbrains"`
    - `path`: token-prefixed path template
    - `filter` (optional): glob wildcard (e.g. `"thumbcache_*.db"`)
    - `top_only` (optional): boolean
    - `whole` (optional): boolean

## Portable Tokens
- **Windows**: `{LOCAL}`, `{ROAMING}`, `{PROFILE}`, `{WIN}`, `{PROGRAMDATA}`, `{PF}`, `{PF86}`, `{DOCS}`
- **macOS**: `{HOME}`, `{LIB_CACHES}`, `{LIB_LOGS}`, `{LIB_APP_SUPPORT}`, `{LIB_PREFS}`

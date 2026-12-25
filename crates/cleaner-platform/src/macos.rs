//! macOS platform adapter (implemented in M2).
//!
//! Planned responsibilities:
//! - Detect Full Disk Access (FDA) and guide user to System Settings -> Privacy & Security
//! - Trash move via `NSFileManager.trashItemAtURL` (never silently hard-deletes residue)
//! - Bundle Identifier residue matching across `~/Library/Application Support`, `Preferences`, `LaunchAgents`
//! - Safe helpers for `tmutil thinlocalsnapshots` and `xcrun simctl delete unavailable`

use cleaner_core::PlatformAdapter;
use std::path::Path;

pub struct MacosAdapter;

impl Default for MacosAdapter {
    fn default() -> Self {
        Self
    }
}

impl PlatformAdapter for MacosAdapter {
    fn is_elevated(&self) -> bool {
        // TODO(M2): Check geteuid() == 0
        false
    }

    fn has_full_disk_access(&self) -> bool {
        // TODO(M2): Probe protected Safari/TCC path read permission without modifying anything
        false
    }

    fn move_to_trash(&self, _path: &Path) -> Result<(), String> {
        // TODO(M2): Move to ~/.Trash via NSFileManager
        Err("Not implemented yet (M2)".to_string())
    }

    fn recycle_bin_size(&self) -> u64 {
        // TODO(M2): Fast non-reparse walk of ~/.Trash
        0
    }

    fn clear_recycle_bin(&self) -> Result<u64, String> {
        // TODO(M2): Empty ~/.Trash safely
        Err("Not implemented yet (M2)".to_string())
    }

    fn running_app_names(&self) -> Vec<String> {
        // TODO(M2): Enumerate active app names
        Vec::new()
    }
}

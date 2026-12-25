//! Windows platform adapter (implemented in M2).
//!
//! Planned responsibilities:
//! - UAC elevation & cross-account TargetUserSid / TargetProfile redirection
//! - Fixed-drive verification + silent `SHFileOperationW` Recycle Bin move
//! - Official `DISM /StartComponentCleanup` & `Delete-DeliveryOptimizationCache`
//! - Uninstall / Run / RunOnce / Services / Scheduled Tasks residue discovery with `.reg`/`.xml` backup

use cleaner_core::PlatformAdapter;
use std::path::Path;

pub struct WindowsAdapter;

impl Default for WindowsAdapter {
    fn default() -> Self {
        Self
    }
}

impl PlatformAdapter for WindowsAdapter {
    fn is_elevated(&self) -> bool {
        // TODO(M2): Check TokenElevation via windows-sys
        false
    }

    fn has_full_disk_access(&self) -> bool {
        true
    }

    fn move_to_trash(&self, _path: &Path) -> Result<(), String> {
        // TODO(M2): Verify fixed drive, invoke SHFileOperationW with FOF_ALLOWUNDO | FOF_SILENT | FOF_NOERRORUI
        Err("Not implemented yet (M2)".to_string())
    }

    fn recycle_bin_size(&self) -> u64 {
        // TODO(M2): Fast direct scan of $Recycle.Bin\<SID> across ready fixed drives
        0
    }

    fn clear_recycle_bin(&self) -> Result<u64, String> {
        // TODO(M2): Invoke SHEmptyRecycleBinW per fixed drive
        Err("Not implemented yet (M2)".to_string())
    }

    fn running_app_names(&self) -> Vec<String> {
        // TODO(M2): Enumerate active process names for locked-cache warnings
        Vec::new()
    }
}

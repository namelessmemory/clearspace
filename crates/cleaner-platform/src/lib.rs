//! OS-specific adapters for ClearSpace (Windows & macOS).
//!
//! Pure cross-platform parsing and matching helpers (`common`, `win_logic`, `mac_logic`)
//! compile on every target OS so they are unit-tested on both Windows and macOS CI.

pub mod common;
pub mod mac_logic;
pub mod win_logic;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub use windows::WindowsAdapter as NativeAdapter;

#[cfg(target_os = "macos")]
pub use macos::MacosAdapter as NativeAdapter;

pub use cleaner_core::{
    AppArtifactScanResult, BundledAppMatch, DriveInfo, InstalledApp, PermissionStatus,
    PlatformAdapter, ResidueScanOptions, StopAppProcessesReport, SystemActionKind,
    SystemActionResult, UndoReport,
};

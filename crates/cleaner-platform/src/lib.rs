//! OS-specific adapters for ClearSpace (Windows & macOS).

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub use windows::WindowsAdapter as NativeAdapter;

#[cfg(target_os = "macos")]
pub use macos::MacosAdapter as NativeAdapter;

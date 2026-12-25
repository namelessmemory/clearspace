use serde::Serialize;

#[cfg(any(target_os = "windows", target_os = "macos"))]
use cleaner_core::PlatformAdapter;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use cleaner_platform::NativeAdapter;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub message: String,
    pub app_version: String,
    pub os: String,
    pub is_admin: bool,
    pub full_disk_access: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionsInfo {
    pub is_admin: bool,
    pub full_disk_access: bool,
    pub os: String,
}

fn current_permissions() -> (bool, bool) {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let adapter = NativeAdapter::default();
        (adapter.is_elevated(), adapter.has_full_disk_access())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        (false, false)
    }
}

pub fn build_permissions_info() -> PermissionsInfo {
    let (is_admin, full_disk_access) = current_permissions();
    PermissionsInfo {
        is_admin,
        full_disk_access,
        os: std::env::consts::OS.to_string(),
    }
}

pub fn build_ping_response() -> PingResponse {
    let perms = build_permissions_info();
    PingResponse {
        message: "pong".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os: perms.os,
        is_admin: perms.is_admin,
        full_disk_access: perms.full_disk_access,
    }
}

#[tauri::command]
fn ping() -> PingResponse {
    build_ping_response()
}

#[tauri::command]
fn check_permissions() -> PermissionsInfo {
    build_permissions_info()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![ping, check_permissions])
        .run(tauri::generate_context!())
        .expect("error while running ClearSpace");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn ping_returns_pong_and_metadata() {
        let resp = build_ping_response();
        assert_eq!(resp.message, "pong");
        assert_eq!(resp.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(resp.os, std::env::consts::OS);
    }

    #[test]
    fn permissions_info_reports_current_os() {
        let info = build_permissions_info();
        assert_eq!(info.os, std::env::consts::OS);
    }

    #[test]
    fn core_kernel_denylist_accessible_from_tauri_crate() {
        assert!(cleaner_core::is_kernel_protected(Path::new(
            r"C:\Users\demo\Documents\xwechat_files\wxid"
        )));
    }
}

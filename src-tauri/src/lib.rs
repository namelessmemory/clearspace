pub mod commands;
pub mod engine;
pub mod models;

use commands::AppState;
use engine::{active_target_os, parse_target_user_args, EngineConfig};
use std::path::PathBuf;
use tauri::Manager;

fn resolve_data_dir(app: &tauri::App) -> PathBuf {
    if let Ok(dir) = app.path().app_local_data_dir() {
        let _ = std::fs::create_dir_all(&dir);
        return dir;
    }
    let fallback = std::env::temp_dir().join("clearspace");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

fn resolve_rules_dir(app: &tauri::App) -> Option<PathBuf> {
    if let Ok(res_dir) = app.path().resource_dir() {
        let candidate = res_dir.join("rules");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    let cwd_candidate = PathBuf::from("rules");
    if cwd_candidate.is_dir() {
        return Some(cwd_candidate);
    }
    let parent_candidate = PathBuf::from("../rules");
    if parent_candidate.is_dir() {
        return Some(parent_candidate);
    }
    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let (target_user_sid, target_profile) = parse_target_user_args(std::env::args());
    let app_self_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    tauri::Builder::default()
        .setup(move |app| {
            let config = EngineConfig {
                data_dir: resolve_data_dir(app),
                rules_dir: resolve_rules_dir(app),
                app_self_dir,
                app_version: env!("CARGO_PKG_VERSION").to_string(),
                target_os: active_target_os(),
            };
            app.manage(AppState {
                config,
                target_user_sid,
                target_profile,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::ping,
            commands::check_permissions,
            commands::request_permission_action,
            commands::get_drive_info,
            commands::get_diagnostics,
            commands::scan_smart,
            commands::scan_advanced,
            commands::execute_plan,
            commands::ignore_item,
            commands::get_policy,
            commands::update_policy,
            commands::list_undo_sessions,
            commands::undo_session,
            commands::reveal_path,
            commands::list_installed_apps,
            commands::scan_app_artifacts,
            commands::launch_app_uninstaller,
            commands::stop_app_processes,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ClearSpace");
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn core_kernel_denylist_accessible_from_tauri_crate() {
        assert!(cleaner_core::is_kernel_protected(Path::new(
            r"C:\Users\demo\Documents\xwechat_files\wxid"
        )));
    }
}

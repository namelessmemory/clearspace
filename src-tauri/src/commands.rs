use crate::engine::{
    self, build_diagnostics, build_permissions_response, EngineConfig,
};
use crate::models::{
    AdvancedScanRequest, AdvancedScanResponse, AppDiagnostics, CleanReport, ExecutePlanRequest,
    IgnoreItemRequest, InstalledAppsResponse, LaunchUninstallerRequest, LaunchUninstallerResponse,
    PermissionActionResult, PermissionsResponse, PingResponse, PolicyMutationRequest,
    ScanAppArtifactsRequest, ScanSmartRequest, SmartScanResponse, StopAppProcessesRequest,
};
use cleaner_core::{
    AppArtifactScanResult, DriveInfo, PolicySettings, StopAppProcessesReport, UndoReport,
    UndoSession,
};
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, State};

#[cfg(any(target_os = "windows", target_os = "macos"))]
use cleaner_platform::NativeAdapter;

pub struct AppState {
    pub config: EngineConfig,
    pub target_user_sid: Option<String>,
    pub target_profile: Option<PathBuf>,
}

#[cfg(target_os = "windows")]
pub fn make_adapter(state: &AppState) -> NativeAdapter {
    let mut adapter = NativeAdapter::new();
    if state.target_user_sid.is_some() {
        adapter.target_user_sid = state.target_user_sid.clone();
    }
    if state.target_profile.is_some() {
        adapter.target_profile = state.target_profile.clone();
    }
    if adapter.app_self_dir.is_none() {
        adapter.app_self_dir = state.config.app_self_dir.clone();
    }
    adapter
}

#[cfg(target_os = "macos")]
pub fn make_adapter(state: &AppState) -> NativeAdapter {
    let mut adapter = NativeAdapter::new();
    if adapter.app_self_dir.is_none() {
        adapter.app_self_dir = state.config.app_self_dir.clone();
    }
    adapter
}

fn clone_state_context(state: &State<'_, AppState>) -> (EngineConfig, Option<String>, Option<PathBuf>) {
    (
        state.config.clone(),
        state.target_user_sid.clone(),
        state.target_profile.clone(),
    )
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn adapter_from_parts(
    cfg: &EngineConfig,
    target_user_sid: Option<String>,
    target_profile: Option<PathBuf>,
) -> NativeAdapter {
    let tmp = AppState {
        config: cfg.clone(),
        target_user_sid,
        target_profile,
    };
    make_adapter(&tmp)
}

#[tauri::command]
pub fn ping(state: State<'_, AppState>) -> PingResponse {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let perms = {
        let adapter = make_adapter(&state);
        build_permissions_response(&adapter)
    };
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let perms = PermissionsResponse {
        os: std::env::consts::OS.to_string(),
        is_admin: false,
        full_disk_access: false,
        is_elevated: false,
        has_full_disk_access: false,
        current_user: None,
        current_sid: None,
        target_user_sid: None,
        target_profile: None,
    };

    PingResponse {
        message: "pong".to_string(),
        app_version: state.config.app_version.clone(),
        os: perms.os,
        is_admin: perms.is_admin,
        full_disk_access: perms.full_disk_access,
    }
}

#[tauri::command]
pub async fn check_permissions(state: State<'_, AppState>) -> Result<PermissionsResponse, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            Ok(build_permissions_response(&adapter))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof);
            Ok(PermissionsResponse {
                os: std::env::consts::OS.to_string(),
                is_admin: false,
                full_disk_access: false,
                is_elevated: false,
                has_full_disk_access: false,
                current_user: None,
                current_sid: None,
                target_user_sid: None,
                target_profile: None,
            })
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn request_permission_action(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<PermissionActionResult, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    let res = tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::request_permission_action(&adapter)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof);
            Ok(PermissionActionResult {
                action: "unsupported".to_string(),
                message: "Permission elevation helper is not supported on this OS.".to_string(),
                should_exit: false,
            })
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))??;

    if res.should_exit {
        let handle = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(350));
            handle.exit(0);
        });
    }

    Ok(res)
}

#[tauri::command]
pub async fn get_drive_info(state: State<'_, AppState>) -> Result<Vec<DriveInfo>, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            Ok(cleaner_core::PlatformAdapter::list_drives(&adapter))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof);
            Ok(Vec::new())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub fn get_diagnostics(state: State<'_, AppState>) -> AppDiagnostics {
    build_diagnostics(&state.config)
}

#[tauri::command]
pub async fn scan_smart(
    app: AppHandle,
    state: State<'_, AppState>,
    req: Option<ScanSmartRequest>,
) -> Result<SmartScanResponse, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    let request = req.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::run_smart_scan(&adapter, &cfg, &request, &|ev| {
                let _ = app.emit("scan-progress", ev);
            })
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (app, cfg, sid, prof, request);
            Err("Scanning is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn scan_advanced(
    app: AppHandle,
    state: State<'_, AppState>,
    req: AdvancedScanRequest,
) -> Result<AdvancedScanResponse, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::run_advanced_scan(&adapter, &cfg, &req, &|ev| {
                let _ = app.emit("scan-progress", ev);
            })
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (app, cfg, sid, prof, req);
            Err("Scanning is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn execute_plan(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExecutePlanRequest,
) -> Result<CleanReport, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::run_execute_plan(&adapter, &cfg, &req, &|ev| {
                let _ = app.emit("clean-progress", ev);
            })
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (app, cfg, sid, prof, req);
            Err("Execution is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn ignore_item(
    state: State<'_, AppState>,
    req: IgnoreItemRequest,
) -> Result<bool, String> {
    let cfg = state.config.clone();
    tauri::async_runtime::spawn_blocking(move || engine::ignore_scan_item(&cfg, &req))
        .await
        .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn get_policy(state: State<'_, AppState>) -> Result<PolicySettings, String> {
    let cfg = state.config.clone();
    tauri::async_runtime::spawn_blocking(move || Ok(engine::get_policy(&cfg)))
        .await
        .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn update_policy(
    state: State<'_, AppState>,
    req: PolicyMutationRequest,
) -> Result<PolicySettings, String> {
    let cfg = state.config.clone();
    tauri::async_runtime::spawn_blocking(move || engine::mutate_policy(&cfg, &req))
        .await
        .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn list_undo_sessions(state: State<'_, AppState>) -> Result<Vec<UndoSession>, String> {
    let cfg = state.config.clone();
    tauri::async_runtime::spawn_blocking(move || engine::list_undo_sessions(&cfg))
        .await
        .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn undo_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<UndoReport, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::restore_undo_session(&adapter, &cfg, &session_id)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof, session_id);
            Err("Undo restore is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn reveal_path(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || engine::reveal_in_file_manager(&path))
        .await
        .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn list_installed_apps(
    state: State<'_, AppState>,
) -> Result<InstalledAppsResponse, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            Ok(engine::run_list_installed_apps(&adapter))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof);
            Err("Listing installed apps is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn scan_app_artifacts(
    state: State<'_, AppState>,
    req: ScanAppArtifactsRequest,
) -> Result<AppArtifactScanResult, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            Ok(engine::run_scan_app_artifacts(&adapter, &req))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof, req);
            Err("Scanning app artifacts is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn launch_app_uninstaller(
    state: State<'_, AppState>,
    req: LaunchUninstallerRequest,
) -> Result<LaunchUninstallerResponse, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::run_launch_app_uninstaller(&adapter, &req)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof, req);
            Err("Launching official uninstallers is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

#[tauri::command]
pub async fn stop_app_processes(
    state: State<'_, AppState>,
    req: StopAppProcessesRequest,
) -> Result<StopAppProcessesReport, String> {
    let (cfg, sid, prof) = clone_state_context(&state);
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let adapter = adapter_from_parts(&cfg, sid, prof);
            engine::run_stop_app_processes(&adapter, &req)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = (cfg, sid, prof, req);
            Err("Stopping app processes is only supported on Windows and macOS.".to_string())
        }
    })
    .await
    .map_err(|e| format!("task join error: {}", e))?
}

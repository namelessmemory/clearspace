import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AdvancedScanResponse,
  AppArtifactScanResult,
  AppDiagnostics,
  CleanProgressEvent,
  CleanReport,
  DriveInfo,
  InstalledApp,
  InstalledAppsResponse,
  LaunchUninstallerResponse,
  PermissionActionResult,
  PermissionsResponse,
  PolicyMutationRequest,
  PolicySettings,
  ScanItem,
  ScanProgressEvent,
  ScanSmartRequest,
  SmartScanResponse,
  StopAppProcessesReport,
  UndoReport,
  UndoSession,
} from "../types/ipc";

export function isTauriRuntime(): boolean {
  return isTauri();
}

export async function checkPermissions(): Promise<PermissionsResponse> {
  return invoke<PermissionsResponse>("check_permissions");
}

export async function requestPermissionAction(): Promise<PermissionActionResult> {
  return invoke<PermissionActionResult>("request_permission_action");
}

export async function getDriveInfo(): Promise<DriveInfo[]> {
  return invoke<DriveInfo[]>("get_drive_info");
}

export async function getDiagnostics(): Promise<AppDiagnostics> {
  return invoke<AppDiagnostics>("get_diagnostics");
}

export async function scanSmart(req?: ScanSmartRequest): Promise<SmartScanResponse> {
  return invoke<SmartScanResponse>("scan_smart", { req: req ?? null });
}

export async function scanAdvanced(
  mode: "deep" | "residue",
  deepResidue = false,
): Promise<AdvancedScanResponse> {
  return invoke<AdvancedScanResponse>("scan_advanced", {
    req: { mode, deepResidue },
  });
}

export async function executePlan(items: ScanItem[], dryRun: boolean): Promise<CleanReport> {
  return invoke<CleanReport>("execute_plan", {
    req: { items, dryRun },
  });
}

export async function ignoreItem(
  item: ScanItem,
  mode?: "fingerprint" | "group" | "path",
): Promise<boolean> {
  return invoke<boolean>("ignore_item", {
    req: { item, mode: mode ?? null },
  });
}

export async function getPolicy(): Promise<PolicySettings> {
  return invoke<PolicySettings>("get_policy");
}

export async function updatePolicy(req: PolicyMutationRequest): Promise<PolicySettings> {
  return invoke<PolicySettings>("update_policy", { req });
}

export async function listUndoSessions(): Promise<UndoSession[]> {
  return invoke<UndoSession[]>("list_undo_sessions");
}

export async function restoreUndoSession(sessionId: string): Promise<UndoReport> {
  return invoke<UndoReport>("undo_session", { sessionId });
}

export async function revealPath(path: string): Promise<void> {
  return invoke<void>("reveal_path", { path });
}

export async function listInstalledApps(): Promise<InstalledAppsResponse> {
  return invoke<InstalledAppsResponse>("list_installed_apps");
}

export async function scanAppArtifacts(
  app: InstalledApp,
  includeBundled: boolean,
  selectedBundledIds: string[],
): Promise<AppArtifactScanResult> {
  return invoke<AppArtifactScanResult>("scan_app_artifacts", {
    req: { app, includeBundled, selectedBundledIds },
  });
}

export async function launchAppUninstaller(
  app: InstalledApp,
): Promise<LaunchUninstallerResponse> {
  return invoke<LaunchUninstallerResponse>("launch_app_uninstaller", {
    req: { app },
  });
}

export async function stopAppProcesses(
  app: InstalledApp,
  bundledApps: InstalledApp[],
): Promise<StopAppProcessesReport> {
  return invoke<StopAppProcessesReport>("stop_app_processes", {
    req: { app, bundledApps },
  });
}

export function onScanProgress(
  handler: (event: ScanProgressEvent) => void,
): Promise<UnlistenFn> {
  return listen<ScanProgressEvent>("scan-progress", (e) => handler(e.payload));
}

export function onCleanProgress(
  handler: (event: CleanProgressEvent) => void,
): Promise<UnlistenFn> {
  return listen<CleanProgressEvent>("clean-progress", (e) => handler(e.payload));
}

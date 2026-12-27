export type CleanAction =
  | "None"
  | "Aged"
  | "Filtered"
  | "Clear"
  | "WholeDir"
  | "Folder"
  | "File"
  | "RegKey"
  | "RegValue"
  | "Service"
  | "Task"
  | "DeliveryOpt"
  | "RecycleBin"
  | "WinSxS"
  | "TmSnapshots";

export type CleanTier =
  | "AutoSafe"
  | "AdminLocked"
  | "PromptCard"
  | "HiddenNoise"
  | "Never";

export type ScanEngine = "Junk" | "Residue";

export type EvidenceKind =
  | "Expired"
  | "SafeCache"
  | "Rebuildable"
  | "DeepAction"
  | "DeadPath"
  | "PathLinked"
  | "NameOnly"
  | "UserData"
  | "System";

// cleaner-core structs serialized in snake_case
export interface ScanItem {
  id: string;
  app: string;
  category: string;
  group_key: string;
  desc: string;
  path: string;
  bytes: number;
  files: number;
  age_days: number;
  last_write_ticks: number;
  needs_admin: boolean;
  evidence_kind: EvidenceKind;
  evidence: string;
  impact: string;
  action: CleanAction;
  tier: CleanTier;
  engine: ScanEngine;
  filter?: string | null;
  old_days: number;
  top_only: boolean;
  whole_dir: boolean;
  under_program_files: boolean;
  live_refs: boolean;
  drive_present: boolean;
  explicit_path: boolean;
  reg_full_name?: string | null;
  value_name?: string | null;
  service_name?: string | null;
  task_name?: string | null;
  task_path?: string | null;
  bundle_id?: string | null;
  remembered?: string | null;
}

export interface DecisionCard {
  kind: string;
  title: string;
  bytes: number;
  path: string;
  impact: string;
  warning: string | null;
  undoable: boolean;
  can_ignore: boolean;
  items: ScanItem[];
}

export interface SmartCleanPlan {
  auto_safe: ScanItem[];
  auto_safe_bytes: number;
  admin_locked: ScanItem[];
  admin_locked_bytes: number;
  prompt_cards: DecisionCard[];
  hidden_noise_count: number;
  running_apps: string[];
}

export interface UndoEntry {
  kind: string;
  original_path: string;
  backup_file: string | null;
  timestamp_utc: string;
  bytes: number;
  undoable: boolean;
  reg_key?: string | null;
  reg_value_name?: string | null;
  reg_value_type?: string | null;
  reg_value_data?: unknown;
  task_name?: string | null;
  task_path?: string | null;
}

export interface UndoSession {
  session_id: string;
  created_at_utc: string;
  app_version: string;
  undone: boolean;
  entries: UndoEntry[];
}

export interface FolderFingerprint {
  bytes: number;
  last_write_ticks: number;
}

export interface PolicySettings {
  version: number;
  always_clean_groups: string[];
  never_clean_groups: string[];
  ignore_paths: string[];
  ignored_folders: Record<string, FolderFingerprint>;
}

// cleaner-core structs serialized in camelCase
export interface DriveInfo {
  mountPoint: string;
  label: string;
  fileSystem: string;
  totalBytes: number;
  availableBytes: number;
  isFixed: boolean;
  isSystem: boolean;
}

export interface UndoReport {
  sessionId: string;
  restored: number;
  failed: number;
  manualItems: string[];
  errors: string[];
}

// src-tauri models serialized in camelCase
export interface PermissionsResponse {
  os: string;
  isAdmin: boolean;
  fullDiskAccess: boolean;
  isElevated: boolean;
  hasFullDiskAccess: boolean;
  currentUser: string | null;
  currentSid: string | null;
  targetUserSid: string | null;
  targetProfile: string | null;
}

export interface PermissionActionResult {
  action: "already_elevated" | "relaunch_requested" | "opened_settings" | "unsupported" | string;
  message: string;
  shouldExit: boolean;
}

export interface ScanProgressEvent {
  phase: string;
  completed: number;
  total: number;
  currentPath: string;
  foundItems: number;
  foundBytes: number;
}

export interface CleanProgressEvent {
  completed: number;
  total: number;
  currentItem: string;
  currentPath: string;
  freedBytes: number;
  dryRun: boolean;
}

export interface ScanSmartRequest {
  includeDeep?: boolean;
  includeResidue?: boolean;
  residueDeep?: boolean;
}

export interface SmartScanResponse {
  plan: SmartCleanPlan;
  hiddenNoiseItems: ScanItem[];
  deepItems: ScanItem[];
  residueItems: ScanItem[];
  durationMs: number;
  scannedTargets: number;
}

export interface AdvancedScanResponse {
  mode: "deep" | "residue" | string;
  items: ScanItem[];
  hiddenNoiseIds: string[];
  runningApps: string[];
  durationMs: number;
}

export type CleanItemStatus =
  | "cleaned"
  | "simulated"
  | "partial"
  | "skipped_locked"
  | "skipped_permission"
  | "skipped"
  | "failed"
  | string;

export interface CleanItemResult {
  id: string;
  app: string;
  desc: string;
  path: string;
  action: CleanAction;
  status: CleanItemStatus;
  freedBytes: number;
  deletedFiles: number;
  failedFiles: number;
  undoable: boolean;
  message: string | null;
}

export interface DriveDelta {
  mountPoint: string;
  label: string;
  beforeAvailableBytes: number;
  afterAvailableBytes: number;
  reclaimedBytes: number;
}

export interface CleanReport {
  dryRun: boolean;
  sessionId: string | null;
  totalFreedBytes: number;
  cleanedCount: number;
  partialCount: number;
  skippedCount: number;
  failedCount: number;
  undoableCount: number;
  lockedApps: string[];
  driveDeltas: DriveDelta[];
  results: CleanItemResult[];
  durationMs: number;
}

export interface PolicyMutationRequest {
  action:
    | "remove_never_group"
    | "remove_always_group"
    | "add_always_group"
    | "remove_ignored_folder"
    | "remove_ignore_path"
    | "reset_all";
  key?: string;
  path?: string;
}

export interface AppDiagnostics {
  appVersion: string;
  os: string;
  dataDir: string;
  rulesLoaded: number;
  ruleSource: string;
}

export type NavTab = "smart" | "deep" | "residue" | "uninstall" | "undo" | "about";
export type ThemeMode = "light" | "dark";

export interface InstalledApp {
  id: string;
  name: string;
  identifier: string | null;
  publisher: string | null;
  version: string | null;
  installLocation: string | null;
  uninstallCommand: string | null;
  quietUninstallCommand: string | null;
  installDate: string | null;
  estimatedBytes: number;
  registryKey: string | null;
  isSystemComponent: boolean;
  isProtected: boolean;
  isRunning: boolean;
  source: string;
}

export interface BundledAppMatch {
  app: InstalledApp;
  reason: string;
  highConfidence: boolean;
}

export interface AppArtifactScanResult {
  app: InstalledApp;
  runningProcesses: string[];
  bundledApps: BundledAppMatch[];
  items: ScanItem[];
  recommendedIds: string[];
  blockedItems: string[];
  totalBytes: number;
  durationMs: number;
}

export interface InstalledAppsResponse {
  apps: InstalledApp[];
  durationMs: number;
}

export interface LaunchUninstallerResponse {
  launched: boolean;
  message: string;
}

export interface StopAppProcessesReport {
  stoppedPids: number[];
  stoppedNames: string[];
  failed: string[];
  stillRunning: string[];
}

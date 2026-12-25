import { t, type Locale } from "../i18n";
import type {
  CleanProgressEvent,
  CleanReport,
  DriveInfo,
  NavTab,
  PermissionsResponse,
  ScanItem,
  ScanProgressEvent,
  SmartScanResponse,
} from "../types/ipc";
import { formatBytes, formatDuration } from "../utils/format";
import { DriveStrip } from "./DriveStrip";
import { ExecutionSummary } from "./ExecutionSummary";
import {
  ChevronRightIcon,
  EyeIcon,
  LayersIcon,
  LockIcon,
  RefreshIcon,
  ShieldAlertIcon,
  ShieldIcon,
  SparklesIcon,
} from "./Icons";
import { PermissionBanner } from "./PermissionBanner";

interface SmartCleanViewProps {
  locale: Locale;
  isTauriEnv: boolean;
  drives: DriveInfo[];
  drivesLoading: boolean;
  permissions: PermissionsResponse | null;
  permBusy: boolean;
  permMessage: string | null;
  dryRun: boolean;
  includeDeep: boolean;
  includeResidue: boolean;
  scanning: boolean;
  scanProgress: ScanProgressEvent | null;
  scanResult: SmartScanResponse | null;
  confirmedItems: ScanItem[];
  skippedCardCount: number;
  ignoredCardCount: number;
  executing: boolean;
  cleanProgress: CleanProgressEvent | null;
  cleanReport: CleanReport | null;
  onRefreshDrives: () => void;
  onRequestPermission: () => void;
  onToggleDryRun: () => void;
  onToggleIncludeDeep: () => void;
  onToggleIncludeResidue: () => void;
  onStartScan: () => void;
  onOpenWizard: () => void;
  onOpenDrawer: () => void;
  onExecuteNow: () => void;
  onNavigate: (tab: NavTab) => void;
}

function phaseLabel(locale: Locale, progress: ScanProgressEvent | null): string {
  if (!progress) return t(locale, "smart.scanningBtn");
  switch (progress.phase) {
    case "rules":
      return t(locale, "smart.phaseRules");
    case "scanning":
      return t(locale, "smart.phaseScanning", {
        completed: progress.completed,
        total: progress.total,
      });
    case "system_deep":
      return t(locale, "smart.phaseSystemDeep");
    case "residue":
      return t(locale, "smart.phaseResidue");
    case "planning":
      return t(locale, "smart.phasePlanning");
    case "done":
      return t(locale, "smart.phaseDone");
    default:
      return t(locale, "smart.scanningBtn");
  }
}

export function SmartCleanView({
  locale,
  isTauriEnv,
  drives,
  drivesLoading,
  permissions,
  permBusy,
  permMessage,
  dryRun,
  includeDeep,
  includeResidue,
  scanning,
  scanProgress,
  scanResult,
  confirmedItems,
  skippedCardCount,
  ignoredCardCount,
  executing,
  cleanProgress,
  cleanReport,
  onRefreshDrives,
  onRequestPermission,
  onToggleDryRun,
  onToggleIncludeDeep,
  onToggleIncludeResidue,
  onStartScan,
  onOpenWizard,
  onOpenDrawer,
  onExecuteNow,
  onNavigate,
}: SmartCleanViewProps) {
  const plan = scanResult?.plan ?? null;
  const queuedBytes =
    (plan?.auto_safe_bytes ?? 0) +
    confirmedItems.reduce((acc, it) => acc + it.bytes, 0);
  const queuedCount = (plan?.auto_safe.length ?? 0) + confirmedItems.length;

  const progressPct =
    scanProgress && scanProgress.total > 0
      ? Math.min(100, (scanProgress.completed / scanProgress.total) * 100)
      : 0;

  return (
    <div className="main-container">
      <DriveStrip
        locale={locale}
        drives={drives}
        loading={drivesLoading}
        onRefresh={onRefreshDrives}
      />

      <PermissionBanner
        locale={locale}
        permissions={permissions}
        lockedCount={plan?.admin_locked.length ?? 0}
        lockedBytes={plan?.admin_locked_bytes ?? 0}
        busy={permBusy}
        message={permMessage}
        onRequestAction={onRequestPermission}
      />

      <section className="hero-card">
        <div className="hero-grid">
          <div className="hero-copy">
            <div className="hero-eyebrow">
              <SparklesIcon size={13} />
              {t(locale, "smart.eyebrow")}
            </div>
            <h2>{t(locale, "smart.heroTitle")}</h2>
            <p>{t(locale, "smart.heroDesc")}</p>
          </div>

          <div className="hero-actions">
            <button
              type="button"
              className="btn btn-primary btn-lg"
              onClick={onStartScan}
              disabled={!isTauriEnv || scanning || executing}
            >
              {scanning ? (
                <RefreshIcon size={17} className="spin" />
              ) : (
                <SparklesIcon size={17} />
              )}
              {scanning
                ? t(locale, "smart.scanningBtn")
                : scanResult
                  ? t(locale, "smart.rescanBtn")
                  : t(locale, "smart.scanBtn")}
            </button>

            <button
              type="button"
              role="switch"
              aria-checked={dryRun}
              className={`toggle-pill ${dryRun ? "on" : ""}`}
              onClick={onToggleDryRun}
              title={t(locale, "smart.dryRunHint")}
            >
              <EyeIcon size={13} />
              <span>{t(locale, "smart.dryRunLabel")}</span>
              <span className="toggle-track">
                <span className="toggle-thumb" />
              </span>
            </button>
          </div>
        </div>

        <div className="hero-options">
          <label className="switch-row">
            <input
              type="checkbox"
              checked={includeDeep}
              onChange={onToggleIncludeDeep}
              disabled={scanning}
            />
            <span>{t(locale, "smart.includeDeep")}</span>
          </label>
          <label className="switch-row">
            <input
              type="checkbox"
              checked={includeResidue}
              onChange={onToggleIncludeResidue}
              disabled={scanning}
            />
            <span>{t(locale, "smart.includeResidue")}</span>
          </label>
          <span style={{ fontSize: 12, color: "var(--text-muted)", marginLeft: "auto" }}>
            {t(locale, "smart.dryRunHint")}
          </span>
        </div>

        {scanning && (
          <div className="scan-progress-box" role="status" aria-live="polite">
            <div className="scan-progress-top">
              <span>{phaseLabel(locale, scanProgress)}</span>
              {scanProgress && scanProgress.total > 0 && (
                <span className="tabular" style={{ color: "var(--accent-text)" }}>
                  {Math.round(progressPct)}%
                </span>
              )}
            </div>
            <div className="progress-track">
              <div
                className={`progress-fill ${
                  !scanProgress || scanProgress.total === 0 ? "indeterminate" : ""
                }`}
                style={
                  scanProgress && scanProgress.total > 0
                    ? { width: `${progressPct.toFixed(1)}%` }
                    : undefined
                }
              />
            </div>
            {scanProgress?.currentPath && (
              <div className="scan-progress-path mono">
                {scanProgress.currentPath}
              </div>
            )}
          </div>
        )}
      </section>

      {scanResult && plan && !scanning && (
        <>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0 2px" }}>
            <span className="pill pill-neutral tabular">
              {t(locale, "smart.scanDuration", {
                duration: formatDuration(scanResult.durationMs),
                targets: scanResult.scannedTargets,
              })}
            </span>
          </div>

          {plan.running_apps.length > 0 && (
            <div className="notice-bar notice-warn">
              <div className="notice-content">
                <ShieldAlertIcon size={16} />
                <div>
                  <div className="notice-title">
                    {t(locale, "smart.runningAppsTitle")}
                  </div>
                  <div className="notice-desc">
                    {t(locale, "smart.runningAppsDesc", {
                      apps: plan.running_apps.join(", "),
                    })}
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="tier-grid">
            <div className="tier-card">
              <div className="tier-card-top">
                <h3 className="tier-title">
                  <ShieldIcon size={15} />
                  {t(locale, "smart.tierAutoSafeTitle")}
                </h3>
                <span className="pill pill-ok tabular">
                  {plan.auto_safe.length}
                </span>
              </div>
              <p className="tier-desc">{t(locale, "smart.tierAutoSafeDesc")}</p>
              <div className="tier-metric tabular">
                {formatBytes(plan.auto_safe_bytes)}
              </div>
              <div className="tier-footer">
                <span style={{ fontSize: 12, color: "var(--text-muted)" }} className="tabular">
                  {t(locale, "smart.tierAutoSafeSummary", {
                    count: plan.auto_safe.length,
                    size: formatBytes(plan.auto_safe_bytes),
                  })}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={onOpenDrawer}
                  disabled={executing}
                >
                  {t(locale, "smart.previewBtn")}
                </button>
              </div>
            </div>

            <div className="tier-card">
              <div className="tier-card-top">
                <h3 className="tier-title">
                  <SparklesIcon size={15} />
                  {t(locale, "smart.tierCardsTitle")}
                </h3>
                <span className="pill pill-accent tabular">
                  {plan.prompt_cards.length}
                </span>
              </div>
              <p className="tier-desc">{t(locale, "smart.tierCardsDesc")}</p>
              <div className="tier-metric tabular">
                {formatBytes(
                  plan.prompt_cards.reduce((acc, c) => acc + c.bytes, 0),
                )}
              </div>
              <div className="tier-footer">
                <span style={{ fontSize: 12, color: "var(--text-muted)" }} className="tabular">
                  {t(locale, "smart.tierCardsStatus", {
                    confirmed: confirmedItems.length,
                    skipped: skippedCardCount,
                    ignored: ignoredCardCount,
                  })}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={onOpenWizard}
                  disabled={plan.prompt_cards.length === 0 || executing}
                >
                  {t(locale, "smart.openWizardBtn")}
                  <ChevronRightIcon size={13} />
                </button>
              </div>
            </div>

            <div className="tier-card">
              <div className="tier-card-top">
                <h3 className="tier-title">
                  <LockIcon size={15} />
                  {t(locale, "smart.tierLockedTitle")}
                </h3>
                <span className="pill pill-warn tabular">
                  {plan.admin_locked.length}
                </span>
              </div>
              <p className="tier-desc">{t(locale, "smart.tierLockedDesc")}</p>
              <div className="tier-metric tabular">
                {formatBytes(plan.admin_locked_bytes)}
              </div>
            </div>

            <div className="tier-card">
              <div className="tier-card-top">
                <h3 className="tier-title">
                  <LayersIcon size={15} />
                  {t(locale, "smart.tierNoiseTitle")}
                </h3>
                <span className="pill pill-neutral tabular">
                  {scanResult.hiddenNoiseItems.length}
                </span>
              </div>
              <p className="tier-desc">{t(locale, "smart.tierNoiseDesc")}</p>
              <div className="tier-footer">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => onNavigate("deep")}
                >
                  {t(locale, "smart.openAdvancedBtn")}
                  <ChevronRightIcon size={13} />
                </button>
              </div>
            </div>
          </div>

          <div className="action-strip">
            <div style={{ fontSize: 13.5, fontWeight: 600 }} className="tabular">
              {queuedCount > 0
                ? t(locale, "adv.selectedSummary", {
                    count: queuedCount,
                    size: formatBytes(queuedBytes),
                  })
                : t(locale, "smart.nothingQueued")}
            </div>
            <div className="action-strip-btns">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={onOpenDrawer}
                disabled={executing || queuedCount === 0}
              >
                <EyeIcon size={14} />
                {t(locale, "smart.previewBtn")}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={onExecuteNow}
                disabled={executing || queuedCount === 0}
              >
                {dryRun
                  ? t(locale, "smart.executeDryBtn", {
                      size: formatBytes(queuedBytes),
                    })
                  : t(locale, "smart.executeCleanBtn", {
                      size: formatBytes(queuedBytes),
                    })}
              </button>
            </div>
          </div>
        </>
      )}

      {(executing || cleanReport) && (
        <ExecutionSummary
          locale={locale}
          executing={executing}
          dryRun={dryRun}
          progress={cleanProgress}
          report={cleanReport}
          onOpenUndo={() => onNavigate("undo")}
          onRescan={onStartScan}
        />
      )}
    </div>
  );
}

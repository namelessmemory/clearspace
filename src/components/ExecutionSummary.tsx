import { t, type Locale } from "../i18n";
import type { CleanItemResult, CleanProgressEvent, CleanReport } from "../types/ipc";
import { formatBytes, formatDuration } from "../utils/format";
import { CheckIcon, RefreshIcon, ShieldAlertIcon, UndoIcon } from "./Icons";

interface ExecutionSummaryProps {
  locale: Locale;
  executing: boolean;
  dryRun: boolean;
  progress: CleanProgressEvent | null;
  report: CleanReport | null;
  onOpenUndo: () => void;
  onRescan: () => void;
}

function statusPill(locale: Locale, status: CleanItemResult["status"]) {
  switch (status) {
    case "cleaned":
      return <span className="pill pill-ok">{t(locale, "exec.statusCleaned")}</span>;
    case "simulated":
      return <span className="pill pill-accent">{t(locale, "exec.statusSimulated")}</span>;
    case "partial":
      return <span className="pill pill-warn">{t(locale, "exec.statusPartial")}</span>;
    case "skipped_locked":
      return <span className="pill pill-warn">{t(locale, "exec.statusSkippedLocked")}</span>;
    case "skipped_permission":
      return <span className="pill pill-warn">{t(locale, "exec.statusSkippedPermission")}</span>;
    case "failed":
      return <span className="pill pill-danger">{t(locale, "exec.statusFailed")}</span>;
    default:
      return <span className="pill pill-neutral">{t(locale, "exec.statusSkipped")}</span>;
  }
}

export function ExecutionSummary({
  locale,
  executing,
  dryRun,
  progress,
  report,
  onOpenUndo,
  onRescan,
}: ExecutionSummaryProps) {
  if (executing) {
    const pct =
      progress && progress.total > 0
        ? Math.min(100, (progress.completed / progress.total) * 100)
        : 0;
    return (
      <section className="panel">
        <div className="section-header">
          <h3 className="section-title">
            <RefreshIcon size={15} className="spin" />
            {dryRun
              ? t(locale, "exec.runningDryTitle")
              : t(locale, "exec.runningTitle")}
          </h3>
          {progress && (
            <span className="pill pill-accent tabular">
              {progress.completed} / {progress.total} ·{" "}
              {formatBytes(progress.freedBytes)}
            </span>
          )}
        </div>
        <div className="progress-track">
          <div
            className={`progress-fill ${!progress || progress.total === 0 ? "indeterminate" : ""}`}
            style={
              progress && progress.total > 0
                ? { width: `${pct.toFixed(1)}%` }
                : undefined
            }
          />
        </div>
        {progress?.currentPath && (
          <div className="scan-progress-path mono" style={{ marginTop: 8 }}>
            {progress.currentPath}
          </div>
        )}
      </section>
    );
  }

  if (!report) return null;

  return (
    <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="section-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="section-title" style={{ fontSize: 15.5 }}>
            <CheckIcon size={16} />
            {report.dryRun
              ? t(locale, "exec.doneDryTitle")
              : t(locale, "exec.doneTitle")}
          </h3>
          <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }} className="tabular">
            {formatDuration(report.durationMs)}
            {report.failedCount > 0 &&
              ` · ${t(locale, "exec.failedCount", { count: report.failedCount })}`}
            {report.partialCount > 0 &&
              ` · ${t(locale, "exec.partialCount", { count: report.partialCount })}`}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {!report.dryRun && report.sessionId && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={onOpenUndo}
            >
              <UndoIcon size={13} />
              {t(locale, "exec.openUndoBtn")}
            </button>
          )}
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={onRescan}
          >
            <RefreshIcon size={13} />
            {t(locale, "exec.scanAgainBtn")}
          </button>
        </div>
      </div>

      <div className="metric-grid tabular">
        <div className="metric-box">
          <div className="metric-label">
            {report.dryRun
              ? t(locale, "exec.metricProjected")
              : t(locale, "exec.metricFreed")}
          </div>
          <div className="metric-value accent">
            {formatBytes(report.totalFreedBytes)}
          </div>
        </div>
        <div className="metric-box">
          <div className="metric-label">{t(locale, "exec.metricCleaned")}</div>
          <div className="metric-value">{report.cleanedCount}</div>
        </div>
        <div className="metric-box">
          <div className="metric-label">{t(locale, "exec.metricSkipped")}</div>
          <div className="metric-value">{report.skippedCount}</div>
        </div>
        <div className="metric-box">
          <div className="metric-label">{t(locale, "exec.metricUndoable")}</div>
          <div className="metric-value">{report.undoableCount}</div>
        </div>
      </div>

      {report.lockedApps.length > 0 && (
        <div className="notice-bar notice-warn">
          <div className="notice-content">
            <ShieldAlertIcon size={16} />
            <div>
              <div className="notice-title">{t(locale, "exec.lockedTitle")}</div>
              <div className="notice-desc">
                {t(locale, "exec.lockedDesc", {
                  apps: report.lockedApps.join(", "),
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      {!report.dryRun && report.driveDeltas.length > 0 && (
        <div>
          <h4 className="drawer-group-title">{t(locale, "exec.driveDeltaTitle")}</h4>
          <div className="drive-grid">
            {report.driveDeltas.map((d) => (
              <div key={d.mountPoint} className="drive-card" style={{ padding: "9px 12px" }}>
                <div className="drive-top">
                  <span className="mono" style={{ fontWeight: 650, fontSize: 12.5 }}>
                    {d.mountPoint} {d.label}
                  </span>
                  <span className="pill pill-ok tabular">
                    {t(locale, "exec.reclaimed", {
                      size: formatBytes(d.reclaimedBytes),
                    })}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div>
        <h4 className="drawer-group-title">
          {t(locale, "exec.resultsTitle", { count: report.results.length })}
        </h4>
        <div className="result-table">
          {report.results.map((r) => (
            <div key={`${r.id}-${r.path}`} className="result-row">
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                  <strong>{r.app}</strong>
                  <span style={{ color: "var(--text-muted)" }}>· {r.desc}</span>
                  {statusPill(locale, r.status)}
                </div>
                {r.path && (
                  <div className="drawer-item-path mono">{r.path}</div>
                )}
                {r.message && (
                  <div style={{ fontSize: 11.5, color: "var(--warn-text)", marginTop: 2 }}>
                    {r.message}
                  </div>
                )}
              </div>
              <div className="tabular" style={{ fontWeight: 650, whiteSpace: "nowrap" }}>
                {formatBytes(r.freedBytes)}
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

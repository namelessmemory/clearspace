import { t, type Locale } from "../i18n";
import type { DriveInfo } from "../types/ipc";
import { driveUsedPercent, formatBytes } from "../utils/format";
import { HardDriveIcon, RefreshIcon } from "./Icons";

interface DriveStripProps {
  locale: Locale;
  drives: DriveInfo[];
  loading: boolean;
  onRefresh: () => void;
}

export function DriveStrip({ locale, drives, loading, onRefresh }: DriveStripProps) {
  return (
    <section className="panel" aria-label={t(locale, "drives.title")}>
      <div className="section-header">
        <h3 className="section-title">
          <HardDriveIcon size={15} />
          {t(locale, "drives.title")}
        </h3>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={onRefresh}
          disabled={loading}
        >
          <RefreshIcon size={12} className={loading ? "spin" : undefined} />
          {t(locale, "common.refresh")}
        </button>
      </div>

      {drives.length === 0 ? (
        <div className="empty-state">{t(locale, "drives.empty")}</div>
      ) : (
        <div className="drive-grid">
          {drives.map((drive) => {
            const pct = driveUsedPercent(drive.totalBytes, drive.availableBytes);
            const barClass = pct >= 90 ? "danger" : pct >= 78 ? "warn" : "";
            return (
              <div key={drive.mountPoint} className="drive-card">
                <div className="drive-top">
                  <div className="drive-name">
                    <span className="mono">{drive.mountPoint}</span>
                    {drive.label && (
                      <span style={{ color: "var(--text-muted)", fontWeight: 500 }}>
                        {drive.label}
                      </span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 4 }}>
                    {drive.isSystem && (
                      <span className="pill pill-accent">
                        {t(locale, "drives.systemTag")}
                      </span>
                    )}
                    {drive.fileSystem && (
                      <span className="pill pill-neutral mono">
                        {drive.fileSystem}
                      </span>
                    )}
                  </div>
                </div>
                <div className="progress-track" role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100}>
                  <div
                    className={`progress-fill ${barClass}`}
                    style={{ width: `${pct.toFixed(1)}%` }}
                  />
                </div>
                <div className="drive-meta tabular">
                  <span>
                    {t(locale, "drives.freeOf", {
                      free: formatBytes(drive.availableBytes),
                      total: formatBytes(drive.totalBytes),
                    })}
                  </span>
                  <span>
                    {t(locale, "drives.usedPct", { pct: Math.round(pct) })}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

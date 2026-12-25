import { t, type Locale } from "../i18n";
import type { ScanItem } from "../types/ipc";
import { formatBytes, isFilesystemPath } from "../utils/format";
import { FolderOpenIcon, ShieldIcon, UndoIcon, XIcon } from "./Icons";

interface DryRunDrawerProps {
  locale: Locale;
  open: boolean;
  dryRun: boolean;
  safeItems: ScanItem[];
  confirmedItems: ScanItem[];
  runningApps: string[];
  busy: boolean;
  onClose: () => void;
  onConfirmExecute: () => void;
  onRevealPath: (path: string) => void;
}

function isUndoableAction(action: ScanItem["action"]): boolean {
  return (
    action === "Folder" ||
    action === "File" ||
    action === "RegKey" ||
    action === "RegValue" ||
    action === "Service" ||
    action === "Task"
  );
}

export function DryRunDrawer({
  locale,
  open,
  dryRun,
  safeItems,
  confirmedItems,
  runningApps,
  busy,
  onClose,
  onConfirmExecute,
  onRevealPath,
}: DryRunDrawerProps) {
  if (!open) return null;

  const all = [...safeItems, ...confirmedItems];
  const totalBytes = all.reduce((acc, it) => acc + it.bytes, 0);

  const renderGroup = (title: string, items: ScanItem[]) => {
    if (items.length === 0) return null;
    return (
      <div>
        <h4 className="drawer-group-title">{title}</h4>
        <div className="drawer-list">
          {items.map((item) => {
            const undoable = isUndoableAction(item.action);
            return (
              <div key={item.id} className="drawer-item">
                <div className="drawer-item-main">
                  <div className="drawer-item-title">
                    <span>{item.app}</span>
                    <span style={{ color: "var(--text-muted)", fontWeight: 500 }}>
                      · {item.desc}
                    </span>
                    <span
                      className={`pill ${undoable ? "pill-ok" : "pill-neutral"}`}
                    >
                      {undoable && <UndoIcon size={10} />}
                      {undoable
                        ? t(locale, "drawer.undoableTag")
                        : t(locale, "drawer.permanentTag")}
                    </span>
                  </div>
                  {item.path && (
                    <div className="drawer-item-path mono">{item.path}</div>
                  )}
                </div>
                <div className="drawer-item-side">
                  <span className="tabular" style={{ fontWeight: 650, fontSize: 12.5 }}>
                    {formatBytes(item.bytes)}
                  </span>
                  {item.path && isFilesystemPath(item.path) && (
                    <button
                      type="button"
                      className="btn-icon"
                      title={t(locale, "common.reveal")}
                      onClick={() => onRevealPath(item.path)}
                    >
                      <FolderOpenIcon size={13} />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    );
  };

  return (
    <div
      className="drawer-overlay"
      role="dialog"
      aria-modal="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="drawer-panel">
        <div className="drawer-header">
          <div>
            <h3>
              {dryRun ? t(locale, "drawer.titleDry") : t(locale, "drawer.title")}
            </h3>
            <p className="tabular">
              {t(locale, "drawer.subtitle", {
                count: all.length,
                size: formatBytes(totalBytes),
              })}
            </p>
            <div style={{ marginTop: 8 }}>
              <span className="pill pill-accent">
                <ShieldIcon size={11} />
                {t(locale, "drawer.parityBadge")}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="btn-icon"
            onClick={onClose}
            aria-label={t(locale, "common.close")}
          >
            <XIcon size={18} />
          </button>
        </div>

        <div className="drawer-body">
          {runningApps.length > 0 && (
            <div className="notice-bar notice-warn">
              <div className="notice-content">
                <div>
                  <div className="notice-title">
                    {t(locale, "smart.runningAppsTitle")}
                  </div>
                  <div className="notice-desc">
                    {t(locale, "smart.runningAppsDesc", {
                      apps: runningApps.join(", "),
                    })}
                  </div>
                </div>
              </div>
            </div>
          )}

          {all.length === 0 ? (
            <div className="empty-state">{t(locale, "drawer.empty")}</div>
          ) : (
            <>
              {renderGroup(
                t(locale, "drawer.groupSafe", { count: safeItems.length }),
                safeItems,
              )}
              {renderGroup(
                t(locale, "drawer.groupConfirmed", {
                  count: confirmedItems.length,
                }),
                confirmedItems,
              )}
            </>
          )}
        </div>

        <div className="drawer-footer">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onClose}
            disabled={busy}
          >
            {t(locale, "common.close")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onConfirmExecute}
            disabled={busy || all.length === 0}
          >
            {dryRun
              ? t(locale, "drawer.runDryBtn")
              : t(locale, "drawer.runCleanBtn")}
          </button>
        </div>
      </div>
    </div>
  );
}

import { useState } from "react";
import { t, type Locale } from "../i18n";
import type {
  PolicyMutationRequest,
  PolicySettings,
  UndoReport,
  UndoSession,
} from "../types/ipc";
import { formatBytes, formatUtcDate } from "../utils/format";
import {
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  RefreshIcon,
  TrashIcon,
  UndoIcon,
} from "./Icons";

interface UndoCenterViewProps {
  locale: Locale;
  isTauriEnv: boolean;
  sessions: UndoSession[];
  policy: PolicySettings | null;
  loading: boolean;
  restoringId: string | null;
  lastReport: UndoReport | null;
  onRefresh: () => void;
  onRestoreSession: (sessionId: string) => void;
  onMutatePolicy: (req: PolicyMutationRequest) => void;
}

function entryKindLabel(locale: Locale, kind: string): string {
  switch (kind) {
    case "recycled":
      return t(locale, "undo.kindRecycled");
    case "regkey":
      return t(locale, "undo.kindRegkey");
    case "regvalue":
      return t(locale, "undo.kindRegvalue");
    case "task":
      return t(locale, "undo.kindTask");
    case "deleted":
      return t(locale, "undo.kindDeleted");
    default:
      return kind;
  }
}

export function UndoCenterView({
  locale,
  isTauriEnv,
  sessions,
  policy,
  loading,
  restoringId,
  lastReport,
  onRefresh,
  onRestoreSession,
  onMutatePolicy,
}: UndoCenterViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const ignoredFolders = Object.entries(policy?.ignored_folders ?? {});
  const neverGroups = policy?.never_clean_groups ?? [];
  const alwaysGroups = policy?.always_clean_groups ?? [];
  const ignorePaths = policy?.ignore_paths ?? [];
  const policyTotal =
    ignoredFolders.length +
    neverGroups.length +
    alwaysGroups.length +
    ignorePaths.length;

  return (
    <div className="main-container">
      <div className="view-header">
        <div>
          <h2>{t(locale, "undo.title")}</h2>
          <p>{t(locale, "undo.desc")}</p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={onRefresh}
          disabled={!isTauriEnv || loading}
        >
          <RefreshIcon size={14} className={loading ? "spin" : undefined} />
          {t(locale, "common.refresh")}
        </button>
      </div>

      {lastReport && (
        <div
          className={`notice-bar ${
            lastReport.failed > 0 ? "notice-warn" : "notice-ok"
          }`}
          role="status"
        >
          <div className="notice-content">
            <CheckIcon size={16} />
            <div>
              <div className="notice-title">
                {t(locale, "undo.restoreResult", {
                  restored: lastReport.restored,
                  failed: lastReport.failed,
                  manual: lastReport.manualItems.length,
                })}
              </div>
              {lastReport.errors.length > 0 && (
                <div className="notice-desc mono">
                  {lastReport.errors.slice(0, 3).join(" | ")}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {sessions.length === 0 ? (
          <div className="empty-state">{t(locale, "undo.empty")}</div>
        ) : (
          sessions.map((session) => {
            const undoableCount = session.entries.filter((e) => e.undoable).length;
            const expanded = expandedId === session.session_id;
            const isRestoring = restoringId === session.session_id;

            return (
              <div key={session.session_id} className="session-card">
                <div
                  className="session-header"
                  onClick={() =>
                    setExpandedId((prev) =>
                      prev === session.session_id ? null : session.session_id,
                    )
                  }
                >
                  <div>
                    <div className="session-title-row">
                      {expanded ? (
                        <ChevronDownIcon size={15} />
                      ) : (
                        <ChevronRightIcon size={15} />
                      )}
                      <span className="mono">
                        {t(locale, "undo.sessionId", {
                          id: session.session_id,
                        })}
                      </span>
                      <span
                        className={`pill ${
                          session.undone ? "pill-neutral" : undoableCount > 0 ? "pill-ok" : "pill-neutral"
                        }`}
                      >
                        {session.undone
                          ? t(locale, "undo.statusUndone")
                          : t(locale, "undo.statusActive")}
                      </span>
                    </div>
                    <div className="session-meta tabular">
                      {formatUtcDate(session.created_at_utc, locale)} ·{" "}
                      {t(locale, "undo.entryCount", {
                        count: session.entries.length,
                        undoable: undoableCount,
                      })}
                    </div>
                  </div>

                  {!session.undone && undoableCount > 0 && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={isRestoring}
                      onClick={(e) => {
                        e.stopPropagation();
                        const ok = window.confirm(
                          t(locale, "undo.restoreConfirm", {
                            id: session.session_id,
                            count: undoableCount,
                          }),
                        );
                        if (ok) onRestoreSession(session.session_id);
                      }}
                    >
                      <UndoIcon size={13} />
                      {isRestoring
                        ? t(locale, "undo.restoringBtn")
                        : t(locale, "undo.restoreBtn")}
                    </button>
                  )}
                </div>

                {expanded && (
                  <div className="session-entries">
                    {session.entries.map((entry, idx) => (
                      <div key={`${entry.original_path}-${idx}`} className="entry-row">
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                            <span
                              className={`pill ${
                                entry.undoable ? "pill-ok" : "pill-neutral"
                              }`}
                            >
                              {entryKindLabel(locale, entry.kind)}
                            </span>
                            <span className="mono" style={{ wordBreak: "break-all" }}>
                              {entry.original_path}
                            </span>
                          </div>
                        </div>
                        <span className="tabular" style={{ fontWeight: 600 }}>
                          {formatBytes(entry.bytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>

      <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="section-header" style={{ marginBottom: 0 }}>
          <div>
            <h3 className="section-title">{t(locale, "policy.title")}</h3>
            <p style={{ margin: "3px 0 0", fontSize: 12.5, color: "var(--text-muted)" }}>
              {t(locale, "policy.desc")}
            </p>
          </div>
          {policyTotal > 0 && (
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={() => {
                if (window.confirm(t(locale, "policy.resetConfirm"))) {
                  onMutatePolicy({ action: "reset_all" });
                }
              }}
            >
              <TrashIcon size={12} />
              {t(locale, "policy.resetAllBtn")}
            </button>
          )}
        </div>

        {policyTotal === 0 ? (
          <div className="empty-state" style={{ padding: "14px 12px" }}>
            {t(locale, "policy.empty")}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {ignoredFolders.length > 0 && (
              <div className="policy-group">
                <div className="drawer-group-title">
                  {t(locale, "policy.ignoredFolders", {
                    count: ignoredFolders.length,
                  })}
                </div>
                {ignoredFolders.map(([path, fp]) => (
                  <div key={path} className="policy-item">
                    <span className="mono" style={{ wordBreak: "break-all", flex: 1 }}>
                      {path} ({formatBytes(fp.bytes)})
                    </span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        onMutatePolicy({
                          action: "remove_ignored_folder",
                          path,
                        })
                      }
                    >
                      {t(locale, "common.delete")}
                    </button>
                  </div>
                ))}
              </div>
            )}

            {neverGroups.length > 0 && (
              <div className="policy-group">
                <div className="drawer-group-title">
                  {t(locale, "policy.neverGroups", {
                    count: neverGroups.length,
                  })}
                </div>
                {neverGroups.map((key) => (
                  <div key={key} className="policy-item">
                    <span className="mono">{key}</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        onMutatePolicy({
                          action: "remove_never_group",
                          key,
                        })
                      }
                    >
                      {t(locale, "common.delete")}
                    </button>
                  </div>
                ))}
              </div>
            )}

            {alwaysGroups.length > 0 && (
              <div className="policy-group">
                <div className="drawer-group-title">
                  {t(locale, "policy.alwaysGroups", {
                    count: alwaysGroups.length,
                  })}
                </div>
                {alwaysGroups.map((key) => (
                  <div key={key} className="policy-item">
                    <span className="mono">{key}</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        onMutatePolicy({
                          action: "remove_always_group",
                          key,
                        })
                      }
                    >
                      {t(locale, "common.delete")}
                    </button>
                  </div>
                ))}
              </div>
            )}

            {ignorePaths.length > 0 && (
              <div className="policy-group">
                <div className="drawer-group-title">
                  {t(locale, "policy.ignorePaths", {
                    count: ignorePaths.length,
                  })}
                </div>
                {ignorePaths.map((p) => (
                  <div key={p} className="policy-item">
                    <span className="mono" style={{ wordBreak: "break-all", flex: 1 }}>
                      {p}
                    </span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        onMutatePolicy({
                          action: "remove_ignore_path",
                          path: p,
                        })
                      }
                    >
                      {t(locale, "common.delete")}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

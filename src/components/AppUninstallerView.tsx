import { useMemo, useState } from "react";
import { t, type Locale } from "../i18n";
import type {
  AppArtifactScanResult,
  CleanProgressEvent,
  CleanReport,
  InstalledApp,
  ScanItem,
} from "../types/ipc";
import { formatBytes, formatDuration, isFilesystemPath } from "../utils/format";
import { ExecutionSummary } from "./ExecutionSummary";
import {
  FolderOpenIcon,
  LockIcon,
  RefreshIcon,
  ShieldAlertIcon,
  TrashIcon,
  UndoIcon,
} from "./Icons";

interface AppUninstallerViewProps {
  locale: Locale;
  isTauriEnv: boolean;
  os: string;
  isElevated: boolean;
  apps: InstalledApp[];
  appsLoading: boolean;
  appsDurationMs: number | null;
  selectedApp: InstalledApp | null;
  artifactScan: AppArtifactScanResult | null;
  scanningArtifacts: boolean;
  stoppingProcesses: boolean;
  launchingOfficial: boolean;
  selectedBundledIds: string[];
  executing: boolean;
  dryRun: boolean;
  cleanProgress: CleanProgressEvent | null;
  cleanReport: CleanReport | null;
  onRefreshApps: () => void;
  onSelectApp: (app: InstalledApp) => void;
  onToggleBundled: (bundledId: string) => void;
  onRescanArtifacts: () => void;
  onLaunchOfficial: (app: InstalledApp) => void;
  onStopProcesses: (app: InstalledApp, bundledApps: InstalledApp[]) => void;
  onStopAndClean: (
    app: InstalledApp,
    bundledApps: InstalledApp[],
    items: ScanItem[],
    dryRun: boolean,
  ) => void;
  onToggleDryRun: () => void;
  onExecuteClean: (items: ScanItem[], dryRun: boolean) => void;
  onRevealPath: (path: string) => void;
  onOpenUndo: () => void;
}

const CATEGORY_ORDER = [
  "Service",
  "ScheduledTask",
  "Startup",
  "UninstallEntry",
  "Registry",
  "Shortcut",
  "InstallDir",
  "AppData",
];

function categoryLabel(locale: Locale, category: string): string {
  switch (category) {
    case "InstallDir":
      return t(locale, "uninstall.catInstallDir");
    case "AppData":
      return t(locale, "uninstall.catAppData");
    case "Shortcut":
      return t(locale, "uninstall.catShortcut");
    case "UninstallEntry":
      return t(locale, "uninstall.catUninstallEntry");
    case "Registry":
      return t(locale, "uninstall.catRegistry");
    case "Startup":
      return t(locale, "uninstall.catStartup");
    case "Service":
      return t(locale, "uninstall.catService");
    case "ScheduledTask":
      return t(locale, "uninstall.catScheduledTask");
    default:
      return t(locale, "uninstall.catOther");
  }
}

function actionRank(action: ScanItem["action"]): number {
  switch (action) {
    case "Service":
      return 0;
    case "Task":
      return 1;
    case "RegValue":
      return 2;
    case "RegKey":
      return 3;
    case "File":
      return 4;
    case "Folder":
      return 5;
    default:
      return 6;
  }
}

function isUndoable(item: ScanItem): boolean {
  return (
    item.action === "Folder" ||
    item.action === "File" ||
    item.action === "RegKey" ||
    item.action === "RegValue" ||
    item.action === "Service" ||
    item.action === "Task"
  );
}

export function AppUninstallerView({
  locale,
  isTauriEnv,
  os,
  isElevated,
  apps,
  appsLoading,
  appsDurationMs,
  selectedApp,
  artifactScan,
  scanningArtifacts,
  stoppingProcesses,
  launchingOfficial,
  selectedBundledIds,
  executing,
  dryRun,
  cleanProgress,
  cleanReport,
  onRefreshApps,
  onSelectApp,
  onToggleBundled,
  onRescanArtifacts,
  onLaunchOfficial,
  onStopProcesses,
  onStopAndClean,
  onToggleDryRun,
  onExecuteClean,
  onRevealPath,
  onOpenUndo,
}: AppUninstallerViewProps) {
  const [search, setSearch] = useState("");
  const [showSystem, setShowSystem] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [lastScanRef, setLastScanRef] = useState<AppArtifactScanResult | null>(
    null,
  );
  const [stopModalMode, setStopModalMode] = useState<"stop_only" | "stop_and_clean" | null>(
    null,
  );

  // Sync default checked state to recommendedIds whenever a new scan finishes.
  if (artifactScan !== lastScanRef) {
    setLastScanRef(artifactScan);
    if (artifactScan) {
      setSelectedIds(new Set(artifactScan.recommendedIds));
    } else {
      setSelectedIds(new Set());
    }
  }

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps.filter((a) => {
      if (!showSystem && a.isSystemComponent) return false;
      if (!q) return true;
      const hay = `${a.name} ${a.publisher ?? ""} ${a.installLocation ?? ""}`.toLowerCase();
      return hay.includes(q);
    });
  }, [apps, showSystem, search]);

  const groupedArtifacts = useMemo(() => {
    if (!artifactScan) return [];
    const map = new Map<string, ScanItem[]>();
    for (const item of artifactScan.items) {
      const cat = item.category || "Other";
      const list = map.get(cat) ?? [];
      list.push(item);
      map.set(cat, list);
    }
    const keys = [...map.keys()].sort((a, b) => {
      const ia = CATEGORY_ORDER.indexOf(a);
      const ib = CATEGORY_ORDER.indexOf(b);
      if (ia === -1 && ib === -1) return a.localeCompare(b);
      if (ia === -1) return 1;
      if (ib === -1) return -1;
      return ia - ib;
    });
    return keys.map((k) => ({ category: k, items: map.get(k)! }));
  }, [artifactScan]);

  const selectedItems = useMemo(() => {
    if (!artifactScan) return [];
    return artifactScan.items
      .filter((it) => selectedIds.has(it.id) && it.action !== "None")
      .sort((a, b) => actionRank(a.action) - actionRank(b.action));
  }, [artifactScan, selectedIds]);

  const selectedBytes = useMemo(
    () => selectedItems.reduce((acc, it) => acc + it.bytes, 0),
    [selectedItems],
  );

  const selectableCount = useMemo(
    () =>
      artifactScan
        ? artifactScan.items.filter((it) => it.action !== "None").length
        : 0,
    [artifactScan],
  );

  const toggleOne = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const bundledSet = useMemo(
    () => new Set(selectedBundledIds.map((s) => s.toLowerCase())),
    [selectedBundledIds],
  );

  const selectedBundledApps = useMemo(() => {
    if (!artifactScan) return [];
    return artifactScan.bundledApps
      .filter((b) => bundledSet.has(b.app.id.toLowerCase()))
      .map((b) => b.app);
  }, [artifactScan, bundledSet]);

  const busy = executing || stoppingProcesses;

  const hasRunning = Boolean(artifactScan && artifactScan.runningProcesses.length > 0);
  const needsAdminWarning = Boolean(
    !isElevated &&
      (selectedItems.some((i) => i.needs_admin) ||
        artifactScan?.items.some((i) => i.action === "Service")),
  );

  const handleCleanClick = () => {
    if (selectedItems.length === 0) return;
    if (!dryRun && hasRunning) {
      setStopModalMode("stop_and_clean");
      return;
    }
    if (!dryRun) {
      const ok = window.confirm(
        t(locale, "uninstall.confirmClean", {
          count: selectedItems.length,
          size: formatBytes(selectedBytes),
        }),
      );
      if (!ok) return;
    }
    onExecuteClean(selectedItems, dryRun);
  };

  return (
    <div className="main-container">
      <div className="view-header">
        <div>
          <h2>{t(locale, "uninstall.title")}</h2>
          <p>{t(locale, "uninstall.desc")}</p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={onRefreshApps}
          disabled={!isTauriEnv || appsLoading || executing}
        >
          <RefreshIcon size={14} className={appsLoading ? "spin" : undefined} />
          {t(locale, "uninstall.refreshBtn")}
        </button>
      </div>

      <div className="uninstall-layout">
        <section className="panel uninstall-list-panel">
          <input
            type="text"
            className="search-input"
            placeholder={t(locale, "uninstall.searchPlaceholder")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div className="toolbar-row" style={{ fontSize: 12 }}>
            <label className="switch-row">
              <input
                type="checkbox"
                checked={showSystem}
                onChange={(e) => setShowSystem(e.target.checked)}
              />
              <span>{t(locale, "uninstall.showSystem")}</span>
            </label>
            <span className="pill pill-neutral tabular">
              {t(locale, "uninstall.appCount", { count: filteredApps.length })}
            </span>
          </div>
          {appsDurationMs !== null && (
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {formatDuration(appsDurationMs)}
            </div>
          )}

          {apps.length === 0 ? (
            <div className="empty-state">{t(locale, "uninstall.emptyApps")}</div>
          ) : filteredApps.length === 0 ? (
            <div className="empty-state">{t(locale, "uninstall.noAppMatches")}</div>
          ) : (
            <div className="uninstall-apps-scroll">
              {filteredApps.map((app) => {
                const active = selectedApp?.id === app.id;
                return (
                  <button
                    key={app.id}
                    type="button"
                    className={`app-list-item ${active ? "active" : ""}`}
                    onClick={() => onSelectApp(app)}
                    disabled={executing}
                  >
                    <div className="app-list-top">
                      <span className="app-list-name" title={app.name}>
                        {app.name}
                      </span>
                      {app.estimatedBytes > 0 && (
                        <span className="tabular" style={{ fontSize: 11.5, color: "var(--text-secondary)", flexShrink: 0 }}>
                          {formatBytes(app.estimatedBytes)}
                        </span>
                      )}
                    </div>
                    <div className="app-list-meta">
                      <span>{app.publisher ?? t(locale, "uninstall.unknownPublisher")}</span>
                      {app.version && <span className="mono">v{app.version}</span>}
                      {app.isRunning && (
                        <span className="pill pill-warn">{t(locale, "uninstall.badgeRunning")}</span>
                      )}
                      {app.isProtected && (
                        <span className="pill pill-danger">{t(locale, "uninstall.badgeProtected")}</span>
                      )}
                      {app.isSystemComponent && (
                        <span className="pill pill-neutral">{t(locale, "uninstall.badgeSystem")}</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        <div className="uninstall-detail-col">
          {!selectedApp ? (
            <section className="panel">
              <div className="empty-state">{t(locale, "uninstall.selectPrompt")}</div>
            </section>
          ) : (
            <>
              <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <h3 style={{ margin: 0, fontSize: 18 }}>{selectedApp.name}</h3>
                      {selectedApp.version && (
                        <span className="pill pill-neutral mono">v{selectedApp.version}</span>
                      )}
                      {selectedApp.isProtected && (
                        <span className="pill pill-danger">{t(locale, "uninstall.badgeProtected")}</span>
                      )}
                    </div>
                    <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 4 }}>
                      {selectedApp.publisher ?? t(locale, "uninstall.unknownPublisher")}
                      {selectedApp.installDate ? ` · ${selectedApp.installDate}` : ""}
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 4, wordBreak: "break-all" }}>
                      {selectedApp.installLocation ?? t(locale, "uninstall.noLocation")}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    {selectedApp.installLocation && isFilesystemPath(selectedApp.installLocation) && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onRevealPath(selectedApp.installLocation!)}
                      >
                        <FolderOpenIcon size={13} />
                        {t(locale, "common.reveal")}
                      </button>
                    )}
                    {os === "windows" && selectedApp.uninstallCommand && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onLaunchOfficial(selectedApp)}
                        disabled={!isTauriEnv || busy || launchingOfficial}
                      >
                        {launchingOfficial && <RefreshIcon size={13} className="spin" />}
                        {launchingOfficial
                          ? t(locale, "uninstall.officialLaunchingBtn")
                          : t(locale, "uninstall.officialBtn")}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={onRescanArtifacts}
                      disabled={!isTauriEnv || scanningArtifacts || busy}
                    >
                      <RefreshIcon size={13} className={scanningArtifacts ? "spin" : undefined} />
                      {t(locale, "uninstall.rescanBtn")}
                    </button>
                  </div>
                </div>

                {artifactScan && artifactScan.runningProcesses.length > 0 && (
                  <div className="notice-bar notice-warn" style={{ flexDirection: "column", alignItems: "stretch", gap: 10 }}>
                    <div className="notice-content">
                      <ShieldAlertIcon size={16} />
                      <div>
                        <div className="notice-title">{t(locale, "uninstall.runningWarnTitle")}</div>
                        <div className="notice-desc">
                          {t(locale, "uninstall.runningWarnDesc", {
                            procs: artifactScan.runningProcesses.join(", "),
                          })}
                        </div>
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={
                          !isTauriEnv ||
                          busy ||
                          scanningArtifacts ||
                          selectedItems.length === 0 ||
                          dryRun
                        }
                        onClick={() => setStopModalMode("stop_and_clean")}
                      >
                        <TrashIcon size={13} />
                        {stoppingProcesses
                          ? t(locale, "uninstall.stoppingBtn")
                          : t(locale, "uninstall.stopAndCleanBtn")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={!isTauriEnv || busy || scanningArtifacts}
                        onClick={() => setStopModalMode("stop_only")}
                      >
                        {stoppingProcesses
                          ? t(locale, "uninstall.stoppingBtn")
                          : t(locale, "uninstall.stopOnlyBtn")}
                      </button>
                    </div>
                  </div>
                )}

                {artifactScan && artifactScan.bundledApps.length > 0 && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    <div>
                      <div className="section-title">
                        {t(locale, "uninstall.bundledTitle", {
                          count: artifactScan.bundledApps.length,
                        })}
                      </div>
                      <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        {t(locale, "uninstall.bundledDesc")}
                      </div>
                    </div>
                    <div className="bundle-list">
                      {artifactScan.bundledApps.map((b) => {
                        const checked = bundledSet.has(b.app.id.toLowerCase());
                        return (
                          <label key={b.app.id} className="bundle-row">
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={scanningArtifacts || executing}
                              onChange={() => onToggleBundled(b.app.id)}
                            />
                            <div className="bundle-info">
                              <div className="bundle-title">
                                <span>{b.app.name}</span>
                                <span className={`pill ${b.highConfidence ? "pill-warn" : "pill-neutral"}`}>
                                  {b.highConfidence
                                    ? t(locale, "uninstall.badgeHighConf")
                                    : t(locale, "uninstall.badgeMedConf")}
                                </span>
                                {b.app.version && (
                                  <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                                    v{b.app.version}
                                  </span>
                                )}
                              </div>
                              <div className="bundle-reason">{b.reason}</div>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}

                {artifactScan && artifactScan.blockedItems.length > 0 && (
                  <div className="notice-bar notice-info">
                    <div className="notice-content">
                      <LockIcon size={15} />
                      <div style={{ minWidth: 0 }}>
                        <div className="notice-title">
                          {t(locale, "uninstall.blockedTitle", {
                            count: artifactScan.blockedItems.length,
                          })}
                        </div>
                        <div className="notice-desc">{t(locale, "uninstall.blockedDesc")}</div>
                        <div className="mono" style={{ fontSize: 11, marginTop: 4, wordBreak: "break-all" }}>
                          {artifactScan.blockedItems.slice(0, 5).join(" · ")}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </section>

              {(executing || cleanReport) && (
                <ExecutionSummary
                  locale={locale}
                  executing={executing}
                  dryRun={dryRun}
                  progress={cleanProgress}
                  report={cleanReport}
                  onOpenUndo={onOpenUndo}
                  onRescan={onRescanArtifacts}
                />
              )}

              <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="section-header" style={{ flexWrap: "wrap", gap: 8 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <h3 className="section-title">
                      {t(locale, "uninstall.artifactsTitle", {
                        count: artifactScan?.items.length ?? 0,
                      })}
                    </h3>
                    {artifactScan && (
                      <span className="pill pill-neutral tabular">
                        {formatDuration(artifactScan.durationMs)}
                      </span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        setSelectedIds(new Set(artifactScan?.recommendedIds ?? []))
                      }
                      disabled={!artifactScan || artifactScan.recommendedIds.length === 0}
                    >
                      {t(locale, "uninstall.selectRecommended")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() =>
                        setSelectedIds(
                          new Set(
                            (artifactScan?.items ?? [])
                              .filter((i) => i.action !== "None")
                              .map((i) => i.id),
                          ),
                        )
                      }
                      disabled={selectableCount === 0}
                    >
                      {t(locale, "uninstall.selectAll")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setSelectedIds(new Set())}
                      disabled={selectedIds.size === 0}
                    >
                      {t(locale, "uninstall.clearSelection")}
                    </button>
                  </div>
                </div>

                {scanningArtifacts ? (
                  <div className="empty-state">{t(locale, "uninstall.scanning")}</div>
                ) : !artifactScan || artifactScan.items.length === 0 ? (
                  <div className="empty-state">{t(locale, "uninstall.noArtifacts")}</div>
                ) : (
                  <div className="adv-list">
                    {groupedArtifacts.map((group) => (
                      <div key={group.category} className="artifact-group">
                        <div className="artifact-group-title">
                          {categoryLabel(locale, group.category)} ({group.items.length})
                        </div>
                        {group.items.map((item) => {
                          const isInfo = item.action === "None";
                          const undoable = isUndoable(item);
                          const isUserData = item.evidence_kind === "UserData";
                          const checked = selectedIds.has(item.id);
                          return (
                            <div key={item.id} className="adv-row">
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={isInfo || executing}
                                onChange={() => toggleOne(item.id)}
                                aria-label={item.desc}
                              />
                              <div className="adv-row-body">
                                <div className="adv-row-top">
                                  <span className="adv-row-title">{item.desc}</span>
                                  {item.needs_admin && (
                                    <span className="pill pill-warn">
                                      <LockIcon size={10} />
                                      {t(locale, "uninstall.badgeAdmin")}
                                    </span>
                                  )}
                                  {undoable && (
                                    <span className="pill pill-ok">
                                      <UndoIcon size={10} />
                                      {t(locale, "uninstall.badgeUndo")}
                                    </span>
                                  )}
                                  {isUserData && (
                                    <span className="pill pill-danger">
                                      <ShieldAlertIcon size={10} />
                                      {t(locale, "uninstall.badgeUserData")}
                                    </span>
                                  )}
                                  {isInfo && (
                                    <span className="pill pill-neutral">
                                      {t(locale, "adv.infoOnly")}
                                    </span>
                                  )}
                                </div>
                                <div className="adv-row-path mono">{item.path}</div>
                                <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                                  {item.evidence}
                                </div>
                              </div>
                              <div className="adv-row-right">
                                <span className="tabular" style={{ fontSize: 12.5, fontWeight: 600 }}>
                                  {item.bytes > 0 ? formatBytes(item.bytes) : "—"}
                                </span>
                                {isFilesystemPath(item.path) && (
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-sm"
                                    onClick={() => onRevealPath(item.path)}
                                    title={t(locale, "common.reveal")}
                                  >
                                    <FolderOpenIcon size={13} />
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    ))}
                  </div>
                )}

                <div className="uninstall-action-bar">
                  <div style={{ display: "flex", alignItems: "center", gap: 14, flexWrap: "wrap" }}>
                    <label className="switch-row" style={{ fontSize: 12.5 }}>
                      <input
                        type="checkbox"
                        checked={dryRun}
                        onChange={onToggleDryRun}
                        disabled={executing}
                      />
                      <span>{t(locale, "smart.dryRunLabel")}</span>
                    </label>
                    <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }} className="tabular">
                      {t(locale, "uninstall.selectedSummary", {
                        count: selectedItems.length,
                        size: formatBytes(selectedBytes),
                      })}
                    </span>
                  </div>
                  <button
                    type="button"
                    className={`btn ${dryRun ? "btn-secondary" : "btn-danger"}`}
                    onClick={handleCleanClick}
                    disabled={!isTauriEnv || busy || scanningArtifacts || selectedItems.length === 0}
                  >
                    <TrashIcon size={14} />
                    {dryRun
                      ? t(locale, "uninstall.cleanSelectedDry")
                      : t(locale, "uninstall.cleanSelectedExec")}
                  </button>
                </div>
              </section>
            </>
          )}
        </div>
      </div>

      {stopModalMode && selectedApp && artifactScan && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          onClick={() => {
            if (!stoppingProcesses) setStopModalMode(null);
          }}
        >
          <div className="decision-modal" onClick={(e) => e.stopPropagation()}>
            <div className="decision-top">
              <div className="decision-badges">
                <span className="pill pill-warn">
                  <ShieldAlertIcon size={12} />
                  {t(locale, "uninstall.badgeRunning")}
                </span>
              </div>
            </div>
            <h3 style={{ margin: 0, fontSize: 18 }}>
              {stopModalMode === "stop_and_clean"
                ? t(locale, "uninstall.stopModalTitleClean")
                : t(locale, "uninstall.stopModalTitleOnly")}
            </h3>
            <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
              {stopModalMode === "stop_and_clean"
                ? t(locale, "uninstall.stopModalDescClean", {
                    app: selectedApp.name,
                    count: selectedItems.length,
                    size: formatBytes(selectedBytes),
                  })
                : t(locale, "uninstall.stopModalDescOnly", {
                    app: selectedApp.name,
                  })}
            </p>
            <div className="adv-row" style={{ flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)" }}>
                {t(locale, "uninstall.stopModalProcsLabel")}
              </span>
              <span className="mono" style={{ fontSize: 12.5, wordBreak: "break-all" }}>
                {artifactScan.runningProcesses.join(", ")}
              </span>
            </div>
            {stopModalMode === "stop_and_clean" && (
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", display: "flex", alignItems: "center", gap: 6 }}>
                <UndoIcon size={13} />
                <span>{t(locale, "uninstall.stopModalUndoNote")}</span>
              </div>
            )}
            {needsAdminWarning && (
              <div className="notice-bar notice-info">
                <div className="notice-content">
                  <LockIcon size={14} />
                  <div className="notice-desc">{t(locale, "uninstall.stopModalAdminHint")}</div>
                </div>
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, flexWrap: "wrap", paddingTop: 6 }}>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={stoppingProcesses}
                onClick={() => setStopModalMode(null)}
              >
                {t(locale, "common.cancel")}
              </button>
              {stopModalMode === "stop_and_clean" && (
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={stoppingProcesses}
                  onClick={() => {
                    setStopModalMode(null);
                    onStopProcesses(selectedApp, selectedBundledApps);
                  }}
                >
                  {t(locale, "uninstall.stopOnlyBtn")}
                </button>
              )}
              <button
                type="button"
                className="btn btn-danger"
                disabled={stoppingProcesses}
                onClick={() => {
                  const mode = stopModalMode;
                  setStopModalMode(null);
                  if (mode === "stop_and_clean") {
                    onStopAndClean(
                      selectedApp,
                      selectedBundledApps,
                      selectedItems,
                      false,
                    );
                  } else {
                    onStopProcesses(selectedApp, selectedBundledApps);
                  }
                }}
              >
                {stopModalMode === "stop_and_clean"
                  ? t(locale, "uninstall.stopModalConfirmClean")
                  : t(locale, "uninstall.stopModalConfirmOnly")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

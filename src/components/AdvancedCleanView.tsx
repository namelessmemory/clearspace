import { useMemo, useState } from "react";
import { t, type Locale } from "../i18n";
import type { CleanReport, ScanItem } from "../types/ipc";
import { formatBytes, formatDuration, isFilesystemPath } from "../utils/format";
import {
  EyeIcon,
  FolderOpenIcon,
  LockIcon,
  RefreshIcon,
  ShieldAlertIcon,
  TrashIcon,
  UndoIcon,
} from "./Icons";

interface AdvancedCleanViewProps {
  locale: Locale;
  mode: "deep" | "residue";
  isTauriEnv: boolean;
  items: ScanItem[];
  hiddenNoiseIds: string[];
  durationMs: number | null;
  scanning: boolean;
  executing: boolean;
  dryRun: boolean;
  deepResidue: boolean;
  lastReport: CleanReport | null;
  onToggleDeepResidue: () => void;
  onScan: () => void;
  onExecute: (selected: ScanItem[], dryRun: boolean) => void;
  onIgnoreItem: (item: ScanItem) => void;
  onRevealPath: (path: string) => void;
}

type TierFilter = "all" | "safe" | "prompt" | "admin";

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

export function AdvancedCleanView({
  locale,
  mode,
  isTauriEnv,
  items,
  hiddenNoiseIds,
  durationMs,
  scanning,
  executing,
  dryRun,
  deepResidue,
  onToggleDeepResidue,
  onScan,
  onExecute,
  onIgnoreItem,
  onRevealPath,
}: AdvancedCleanViewProps) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<TierFilter>("all");
  const [showNoise, setShowNoise] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());

  const noiseSet = useMemo(() => new Set(hiddenNoiseIds), [hiddenNoiseIds]);

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((it) => {
      if (!showNoise && noiseSet.has(it.id)) return false;
      if (filter === "safe" && it.tier !== "AutoSafe") return false;
      if (filter === "prompt" && it.tier !== "PromptCard") return false;
      if (filter === "admin" && !it.needs_admin) return false;
      if (q) {
        const hay = `${it.app} ${it.desc} ${it.path} ${it.evidence}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, showNoise, noiseSet, filter, search]);

  const selectableVisible = useMemo(
    () => filteredItems.filter((it) => it.action !== "None"),
    [filteredItems],
  );

  const selectedItems = useMemo(
    () => items.filter((it) => selectedIds.has(it.id) && it.action !== "None"),
    [items, selectedIds],
  );

  const selectedBytes = useMemo(
    () => selectedItems.reduce((acc, it) => acc + it.bytes, 0),
    [selectedItems],
  );

  const toggleOne = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllVisible = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const it of selectableVisible) next.add(it.id);
      return next;
    });
  };

  const clearSelection = () => setSelectedIds(new Set());

  return (
    <div className="main-container">
      <div className="view-header">
        <div>
          <h2>
            {mode === "deep"
              ? t(locale, "adv.deepTitle")
              : t(locale, "adv.residueTitle")}
          </h2>
          <p>
            {mode === "deep"
              ? t(locale, "adv.deepDesc")
              : t(locale, "adv.residueDesc")}
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={onScan}
          disabled={!isTauriEnv || scanning || executing}
        >
          <RefreshIcon size={14} className={scanning ? "spin" : undefined} />
          {t(locale, "adv.scanBtn")}
        </button>
      </div>

      <section className="panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="toolbar-row">
          <input
            type="text"
            className="search-input"
            placeholder={t(locale, "adv.searchPlaceholder")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div className="filter-tabs" role="tablist">
            {(
              [
                ["all", t(locale, "adv.filterAll")],
                ["safe", t(locale, "adv.filterSafe")],
                ["prompt", t(locale, "adv.filterPrompt")],
                ["admin", t(locale, "adv.filterAdmin")],
              ] as Array<[TierFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={filter === key}
                className={`filter-tab ${filter === key ? "active" : ""}`}
                onClick={() => setFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="toolbar-row" style={{ fontSize: 12.5 }}>
          <div style={{ display: "flex", gap: 14, flexWrap: "wrap", alignItems: "center" }}>
            <label className="switch-row">
              <input
                type="checkbox"
                checked={showNoise}
                onChange={(e) => setShowNoise(e.target.checked)}
              />
              <span>
                {t(locale, "adv.showNoiseToggle", {
                  count: hiddenNoiseIds.length,
                })}
              </span>
            </label>
            {mode === "residue" && (
              <label className="switch-row">
                <input
                  type="checkbox"
                  checked={deepResidue}
                  onChange={onToggleDeepResidue}
                  disabled={scanning}
                />
                <span>{t(locale, "adv.deepResidueToggle")}</span>
              </label>
            )}
            {durationMs !== null && (
              <span className="pill pill-neutral tabular">
                {formatDuration(durationMs)}
              </span>
            )}
          </div>

          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={selectAllVisible}
              disabled={selectableVisible.length === 0}
            >
              {t(locale, "adv.selectAll")}
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={clearSelection}
              disabled={selectedIds.size === 0}
            >
              {t(locale, "adv.clearSelection")}
            </button>
          </div>
        </div>

        {items.length === 0 ? (
          <div className="empty-state">{t(locale, "adv.emptyHint")}</div>
        ) : filteredItems.length === 0 ? (
          <div className="empty-state">{t(locale, "adv.noMatches")}</div>
        ) : (
          <div className="adv-list">
            {filteredItems.map((item) => {
              const isInfo = item.action === "None";
              const isNoise = noiseSet.has(item.id);
              const undoable = isUndoable(item);
              const hasUserAlert = item.evidence.toLowerCase().includes("user") || item.evidence_kind === "UserData";
              const checked = selectedIds.has(item.id);

              return (
                <div key={item.id} className="adv-row">
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={isInfo}
                    onChange={() => toggleOne(item.id)}
                    aria-label={item.desc}
                  />
                  <div className="adv-row-main">
                    <div className="adv-row-title">
                      <span>{item.app}</span>
                      <span style={{ color: "var(--text-secondary)", fontWeight: 500 }}>
                        {item.desc}
                      </span>
                      {isInfo && (
                        <span className="pill pill-neutral">
                          {t(locale, "adv.infoOnly")}
                        </span>
                      )}
                      {isNoise && (
                        <span className="pill pill-neutral">
                          {t(locale, "adv.badgeNoise")}
                        </span>
                      )}
                      {item.needs_admin && (
                        <span className="pill pill-warn">
                          <LockIcon size={10} />
                          {t(locale, "adv.badgeAdmin")}
                        </span>
                      )}
                      {undoable && (
                        <span className="pill pill-ok">
                          <UndoIcon size={10} />
                          {t(locale, "adv.badgeUndo")}
                        </span>
                      )}
                      {hasUserAlert && (
                        <span className="pill pill-danger">
                          <ShieldAlertIcon size={10} />
                          {t(locale, "adv.badgeUserData")}
                        </span>
                      )}
                    </div>
                    {item.path && (
                      <div className="adv-row-sub mono">{item.path}</div>
                    )}
                    {item.evidence && (
                      <div className="adv-row-sub">{item.evidence}</div>
                    )}
                  </div>
                  <div className="adv-row-side">
                    <span className="tabular" style={{ fontWeight: 650, fontSize: 13 }}>
                      {formatBytes(item.bytes)}
                    </span>
                    {item.path && isFilesystemPath(item.path) && (
                      <button
                        type="button"
                        className="btn-icon"
                        title={t(locale, "common.reveal")}
                        onClick={() => onRevealPath(item.path)}
                      >
                        <FolderOpenIcon size={14} />
                      </button>
                    )}
                    {!isInfo && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => onIgnoreItem(item)}
                      >
                        {t(locale, "common.ignore")}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="action-strip">
        <div style={{ fontSize: 13.5, fontWeight: 600 }} className="tabular">
          {t(locale, "adv.selectedSummary", {
            count: selectedItems.length,
            size: formatBytes(selectedBytes),
          })}
        </div>
        <div className="action-strip-btns">
          <button
            type="button"
            className="btn btn-secondary"
            disabled={selectedItems.length === 0 || executing || scanning}
            onClick={() => onExecute(selectedItems, true)}
          >
            <EyeIcon size={14} />
            {t(locale, "adv.cleanSelectedDry")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={selectedItems.length === 0 || executing || scanning}
            onClick={() => onExecute(selectedItems, dryRun)}
          >
            <TrashIcon size={14} />
            {dryRun
              ? t(locale, "adv.cleanSelectedDry")
              : t(locale, "adv.cleanSelectedExec")}
          </button>
        </div>
      </div>
    </div>
  );
}

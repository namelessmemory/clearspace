import { useCallback, useEffect, useMemo, useState } from "react";
import {
  checkPermissions,
  executePlan,
  getDiagnostics,
  getDriveInfo,
  getPolicy,
  ignoreItem,
  isTauriRuntime,
  launchAppUninstaller,
  listInstalledApps,
  listUndoSessions,
  onCleanProgress,
  onScanProgress,
  requestPermissionAction,
  restoreUndoSession,
  revealPath,
  scanAdvanced,
  scanAppArtifacts,
  scanSmart,
  stopAppProcesses,
  updatePolicy,
} from "./api/tauri";
import { AboutPrivacyView } from "./components/AboutPrivacyView";
import { AdvancedCleanView } from "./components/AdvancedCleanView";
import { AppUninstallerView } from "./components/AppUninstallerView";
import { DecisionCardModal } from "./components/DecisionCardModal";
import { DryRunDrawer } from "./components/DryRunDrawer";
import { Sidebar } from "./components/Sidebar";
import { SmartCleanView } from "./components/SmartCleanView";
import { UndoCenterView } from "./components/UndoCenterView";
import { t, type Locale } from "./i18n";
import type {
  AppArtifactScanResult,
  AppDiagnostics,
  CleanProgressEvent,
  CleanReport,
  DriveInfo,
  InstalledApp,
  NavTab,
  PermissionsResponse,
  PolicyMutationRequest,
  PolicySettings,
  ScanItem,
  ScanProgressEvent,
  SmartScanResponse,
  ThemeMode,
  UndoReport,
  UndoSession,
} from "./types/ipc";

function getInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem("clearspace-theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore storage errors
  }
  if (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "dark";
  }
  return "light";
}

function getInitialLocale(): Locale {
  try {
    const saved = window.localStorage.getItem("clearspace-locale");
    if (saved === "zh-CN" || saved === "en-US") return saved;
  } catch {
    // ignore storage errors
  }
  return navigator.language.toLowerCase().startsWith("en") ? "en-US" : "zh-CN";
}

export default function App() {
  const isTauriEnv = isTauriRuntime();
  const [locale, setLocale] = useState<Locale>(getInitialLocale);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [activeTab, setActiveTab] = useState<NavTab>("smart");
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [infoBanner, setInfoBanner] = useState<string | null>(null);

  // Environment state
  const [permissions, setPermissions] = useState<PermissionsResponse | null>(null);
  const [permBusy, setPermBusy] = useState(false);
  const [permMessage, setPermMessage] = useState<string | null>(null);
  const [drives, setDrives] = useState<DriveInfo[]>([]);
  const [drivesLoading, setDrivesLoading] = useState(false);
  const [diagnostics, setDiagnostics] = useState<AppDiagnostics | null>(null);

  // Smart Clean state
  const [dryRun, setDryRun] = useState(false);
  const [includeDeep, setIncludeDeep] = useState(true);
  const [includeResidue, setIncludeResidue] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgressEvent | null>(null);
  const [scanResult, setScanResult] = useState<SmartScanResponse | null>(null);

  // Decision Card Wizard state
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardIndex, setWizardIndex] = useState(0);
  const [wizardBusy, setWizardBusy] = useState(false);
  const [confirmedCardIndices, setConfirmedCardIndices] = useState<Set<number>>(
    () => new Set(),
  );
  const [skippedCardIndices, setSkippedCardIndices] = useState<Set<number>>(
    () => new Set(),
  );
  const [ignoredCardIndices, setIgnoredCardIndices] = useState<Set<number>>(
    () => new Set(),
  );

  // Drawer & Execution state
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [cleanProgress, setCleanProgress] = useState<CleanProgressEvent | null>(null);
  const [cleanReport, setCleanReport] = useState<CleanReport | null>(null);

  // Advanced tabs state
  const [deepItems, setDeepItems] = useState<ScanItem[]>([]);
  const [deepNoiseIds, setDeepNoiseIds] = useState<string[]>([]);
  const [deepDuration, setDeepDuration] = useState<number | null>(null);
  const [residueItems, setResidueItems] = useState<ScanItem[]>([]);
  const [residueNoiseIds, setResidueNoiseIds] = useState<string[]>([]);
  const [residueDuration, setResidueDuration] = useState<number | null>(null);
  const [deepResidue, setDeepResidue] = useState(false);

  // Undo & Policy state
  const [undoSessions, setUndoSessions] = useState<UndoSession[]>([]);
  const [undoLoading, setUndoLoading] = useState(false);
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [lastUndoReport, setLastUndoReport] = useState<UndoReport | null>(null);
  const [policy, setPolicy] = useState<PolicySettings | null>(null);

  // App Uninstaller state
  const [installedApps, setInstalledApps] = useState<InstalledApp[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appsDurationMs, setAppsDurationMs] = useState<number | null>(null);
  const [appsLoadedOnce, setAppsLoadedOnce] = useState(false);
  const [selectedApp, setSelectedApp] = useState<InstalledApp | null>(null);
  const [artifactScan, setArtifactScan] = useState<AppArtifactScanResult | null>(null);
  const [scanningArtifacts, setScanningArtifacts] = useState(false);
  const [selectedBundledIds, setSelectedBundledIds] = useState<string[]>([]);
  const [stoppingProcesses, setStoppingProcesses] = useState(false);
  const [launchingOfficial, setLaunchingOfficial] = useState(false);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem("clearspace-theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = locale;
    try {
      window.localStorage.setItem("clearspace-locale", locale);
    } catch {
      // ignore
    }
  }, [locale]);

  const showError = useCallback((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    setErrorBanner(msg);
  }, []);

  const refreshDrives = useCallback(async () => {
    if (!isTauriEnv) return;
    setDrivesLoading(true);
    try {
      const list = await getDriveInfo();
      setDrives(list);
    } catch (err) {
      showError(err);
    } finally {
      setDrivesLoading(false);
    }
  }, [isTauriEnv, showError]);

  const refreshUndoAndPolicy = useCallback(async () => {
    if (!isTauriEnv) return;
    setUndoLoading(true);
    try {
      const [sessions, pol] = await Promise.all([
        listUndoSessions(),
        getPolicy(),
      ]);
      setUndoSessions(sessions);
      setPolicy(pol);
    } catch (err) {
      showError(err);
    } finally {
      setUndoLoading(false);
    }
  }, [isTauriEnv, showError]);

  // Initial load + streaming event subscriptions
  useEffect(() => {
    if (!isTauriEnv) return;

    void (async () => {
      try {
        const [perms, diag] = await Promise.all([
          checkPermissions(),
          getDiagnostics(),
        ]);
        setPermissions(perms);
        setDiagnostics(diag);
      } catch (err) {
        showError(err);
      }
      await Promise.all([refreshDrives(), refreshUndoAndPolicy()]);
    })();

    let unlistenScan: (() => void) | null = null;
    let unlistenClean: (() => void) | null = null;
    let disposed = false;

    void onScanProgress((ev) => {
      if (!disposed) setScanProgress(ev);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenScan = fn;
    });

    void onCleanProgress((ev) => {
      if (!disposed) setCleanProgress(ev);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenClean = fn;
    });

    return () => {
      disposed = true;
      unlistenScan?.();
      unlistenClean?.();
    };
  }, [isTauriEnv, refreshDrives, refreshUndoAndPolicy, showError]);

  const handleRequestPermission = useCallback(async () => {
    setPermBusy(true);
    setPermMessage(null);
    setErrorBanner(null);
    try {
      const res = await requestPermissionAction();
      setPermMessage(res.message);
      const perms = await checkPermissions();
      setPermissions(perms);
    } catch (err) {
      showError(err);
    } finally {
      setPermBusy(false);
    }
  }, [showError]);

  const handleStartSmartScan = useCallback(async () => {
    setScanning(true);
    setScanProgress(null);
    setErrorBanner(null);
    setInfoBanner(null);
    setCleanReport(null);
    setConfirmedCardIndices(new Set());
    setSkippedCardIndices(new Set());
    setIgnoredCardIndices(new Set());
    setWizardOpen(false);
    setWizardIndex(0);
    setDrawerOpen(false);

    try {
      const res = await scanSmart({
        includeDeep,
        includeResidue,
        residueDeep: deepResidue,
      });
      setScanResult(res);

      // Keep Advanced tabs populated with the latest Smart Scan results
      const noiseIds = res.hiddenNoiseItems.map((it) => it.id);
      setDeepItems(res.deepItems);
      setDeepNoiseIds(
        res.deepItems.filter((it) => noiseIds.includes(it.id)).map((it) => it.id),
      );
      setDeepDuration(res.durationMs);
      setResidueItems(res.residueItems);
      setResidueNoiseIds(
        res.residueItems
          .filter((it) => noiseIds.includes(it.id))
          .map((it) => it.id),
      );
      setResidueDuration(res.durationMs);

      if (res.plan.prompt_cards.length > 0) {
        setWizardIndex(0);
        setWizardOpen(true);
      } else if (res.plan.auto_safe.length > 0) {
        setDrawerOpen(true);
      }
    } catch (err) {
      showError(err);
    } finally {
      setScanning(false);
    }
  }, [includeDeep, includeResidue, deepResidue, showError]);

  const confirmedItems = useMemo(() => {
    if (!scanResult) return [];
    const out: ScanItem[] = [];
    for (const idx of confirmedCardIndices) {
      const card = scanResult.plan.prompt_cards[idx];
      if (card) out.push(...card.items);
    }
    return out;
  }, [scanResult, confirmedCardIndices]);

  const runExecute = useCallback(
    async (items: ScanItem[], useDryRun: boolean) => {
      if (items.length === 0) return;
      setExecuting(true);
      setCleanProgress(null);
      setErrorBanner(null);
      setDrawerOpen(false);
      setWizardOpen(false);
      try {
        const report = await executePlan(items, useDryRun);
        setCleanReport(report);
        setActiveTab("smart");
        if (!useDryRun) {
          await Promise.all([refreshDrives(), refreshUndoAndPolicy()]);
        }
      } catch (err) {
        showError(err);
      } finally {
        setExecuting(false);
      }
    },
    [refreshDrives, refreshUndoAndPolicy, showError],
  );

  const cards = scanResult?.plan.prompt_cards ?? [];

  const advanceWizard = (nextIdx: number) => {
    if (nextIdx >= cards.length) {
      setWizardOpen(false);
      setDrawerOpen(true);
    } else {
      setWizardIndex(nextIdx);
    }
  };

  const handleCardClean = () => {
    setConfirmedCardIndices((prev) => {
      const next = new Set(prev);
      next.add(wizardIndex);
      return next;
    });
    setSkippedCardIndices((prev) => {
      const next = new Set(prev);
      next.delete(wizardIndex);
      return next;
    });
    advanceWizard(wizardIndex + 1);
  };

  const handleCardSkip = () => {
    setSkippedCardIndices((prev) => {
      const next = new Set(prev);
      next.add(wizardIndex);
      return next;
    });
    setConfirmedCardIndices((prev) => {
      const next = new Set(prev);
      next.delete(wizardIndex);
      return next;
    });
    advanceWizard(wizardIndex + 1);
  };

  const handleCardIgnore = async () => {
    const card = cards[wizardIndex];
    if (!card || card.items.length === 0) return;
    setWizardBusy(true);
    setErrorBanner(null);
    try {
      for (const item of card.items) {
        await ignoreItem(item);
      }
      setIgnoredCardIndices((prev) => {
        const next = new Set(prev);
        next.add(wizardIndex);
        return next;
      });
      setInfoBanner(t(locale, "card.ignoreSuccess"));
      await refreshUndoAndPolicy();
      advanceWizard(wizardIndex + 1);
    } catch (err) {
      showError(err);
    } finally {
      setWizardBusy(false);
    }
  };

  const handleCardSkipRest = () => {
    setSkippedCardIndices((prev) => {
      const next = new Set(prev);
      for (let i = wizardIndex; i < cards.length; i += 1) {
        if (!confirmedCardIndices.has(i) && !ignoredCardIndices.has(i)) {
          next.add(i);
        }
      }
      return next;
    });
    setWizardOpen(false);
    setDrawerOpen(true);
  };

  const handleAdvancedScan = useCallback(
    async (mode: "deep" | "residue") => {
      setScanning(true);
      setScanProgress(null);
      setErrorBanner(null);
      try {
        const res = await scanAdvanced(mode, deepResidue);
        if (mode === "deep") {
          setDeepItems(res.items);
          setDeepNoiseIds(res.hiddenNoiseIds);
          setDeepDuration(res.durationMs);
        } else {
          setResidueItems(res.items);
          setResidueNoiseIds(res.hiddenNoiseIds);
          setResidueDuration(res.durationMs);
        }
      } catch (err) {
        showError(err);
      } finally {
        setScanning(false);
      }
    },
    [deepResidue, showError],
  );

  const handleIgnoreAdvancedItem = useCallback(
    async (item: ScanItem) => {
      setErrorBanner(null);
      try {
        await ignoreItem(item);
        setDeepItems((prev) => prev.filter((x) => x.id !== item.id));
        setResidueItems((prev) => prev.filter((x) => x.id !== item.id));
        setInfoBanner(t(locale, "card.ignoreSuccess"));
        await refreshUndoAndPolicy();
      } catch (err) {
        showError(err);
      }
    },
    [locale, refreshUndoAndPolicy, showError],
  );

  const handleRevealPath = useCallback(
    async (path: string) => {
      setErrorBanner(null);
      try {
        await revealPath(path);
      } catch (err) {
        showError(err);
      }
    },
    [showError],
  );

  const handleRestoreSession = useCallback(
    async (sessionId: string) => {
      setRestoringId(sessionId);
      setErrorBanner(null);
      try {
        const report = await restoreUndoSession(sessionId);
        setLastUndoReport(report);
        await Promise.all([refreshUndoAndPolicy(), refreshDrives()]);
      } catch (err) {
        showError(err);
      } finally {
        setRestoringId(null);
      }
    },
    [refreshDrives, refreshUndoAndPolicy, showError],
  );

  const handleMutatePolicy = useCallback(
    async (req: PolicyMutationRequest) => {
      setErrorBanner(null);
      try {
        const next = await updatePolicy(req);
        setPolicy(next);
      } catch (err) {
        showError(err);
      }
    },
    [showError],
  );

  const refreshInstalledApps = useCallback(async () => {
    if (!isTauriEnv) return;
    setAppsLoading(true);
    setErrorBanner(null);
    try {
      const resp = await listInstalledApps();
      setInstalledApps(resp.apps);
      setAppsDurationMs(resp.durationMs);
      setAppsLoadedOnce(true);
    } catch (err) {
      showError(err);
    } finally {
      setAppsLoading(false);
    }
  }, [isTauriEnv, showError]);

  useEffect(() => {
    if (activeTab === "uninstall" && isTauriEnv && !appsLoadedOnce && !appsLoading) {
      void refreshInstalledApps();
    }
  }, [activeTab, isTauriEnv, appsLoadedOnce, appsLoading, refreshInstalledApps]);

  const runScanArtifacts = useCallback(
    async (app: InstalledApp, bundledIds: string[]) => {
      if (!isTauriEnv) return;
      setScanningArtifacts(true);
      setErrorBanner(null);
      try {
        const res = await scanAppArtifacts(app, bundledIds.length > 0, bundledIds);
        setArtifactScan(res);
      } catch (err) {
        showError(err);
      } finally {
        setScanningArtifacts(false);
      }
    },
    [isTauriEnv, showError],
  );

  const handleSelectApp = useCallback(
    async (app: InstalledApp) => {
      setSelectedApp(app);
      setArtifactScan(null);
      setCleanReport(null);
      setSelectedBundledIds([]);
      if (!isTauriEnv) return;
      setScanningArtifacts(true);
      setErrorBanner(null);
      try {
        const res = await scanAppArtifacts(app, true, []);
        setArtifactScan(res);
        setSelectedBundledIds(
          res.bundledApps.filter((b) => b.highConfidence).map((b) => b.app.id),
        );
      } catch (err) {
        showError(err);
      } finally {
        setScanningArtifacts(false);
      }
    },
    [isTauriEnv, showError],
  );

  const handleToggleBundled = useCallback(
    (bundledId: string) => {
      if (!selectedApp) return;
      const next = selectedBundledIds.includes(bundledId)
        ? selectedBundledIds.filter((id) => id !== bundledId)
        : [...selectedBundledIds, bundledId];
      setSelectedBundledIds(next);
      void runScanArtifacts(selectedApp, next);
    },
    [selectedApp, selectedBundledIds, runScanArtifacts],
  );

  const handleLaunchOfficial = useCallback(
    async (app: InstalledApp) => {
      setLaunchingOfficial(true);
      setErrorBanner(null);
      setInfoBanner(null);
      try {
        await launchAppUninstaller(app);
        setInfoBanner(
          t(locale, "uninstall.officialLaunchedMsg", { app: app.name }),
        );
      } catch (err) {
        showError(err);
      } finally {
        setLaunchingOfficial(false);
      }
    },
    [locale, showError],
  );

  const handleUninstallExecute = useCallback(
    async (items: ScanItem[], isDry: boolean) => {
      await runExecute(items, isDry);
      if (!isDry) {
        await refreshInstalledApps();
        if (selectedApp) {
          void runScanArtifacts(selectedApp, selectedBundledIds);
        }
      }
    },
    [runExecute, refreshInstalledApps, selectedApp, selectedBundledIds, runScanArtifacts],
  );

  const handleStopAppProcesses = useCallback(
    async (app: InstalledApp, bundledApps: InstalledApp[]) => {
      setStoppingProcesses(true);
      setErrorBanner(null);
      setInfoBanner(null);
      try {
        const res = await stopAppProcesses(app, bundledApps);
        if (res.stillRunning.length > 0) {
          const detail = res.failed.length > 0 ? ` (${res.failed.join("; ")})` : "";
          setErrorBanner(
            t(locale, "uninstall.stopStillRunningErr", {
              procs: `${res.stillRunning.join(", ")}${detail}`,
            }),
          );
        } else if (res.stoppedNames.length > 0) {
          setInfoBanner(
            t(locale, "uninstall.stopDoneMsg", {
              procs: res.stoppedNames.join(", "),
            }),
          );
        } else {
          setInfoBanner(t(locale, "uninstall.stopNoneMsg"));
        }
        await refreshInstalledApps();
        await runScanArtifacts(app, selectedBundledIds);
      } catch (err) {
        showError(err);
      } finally {
        setStoppingProcesses(false);
      }
    },
    [locale, refreshInstalledApps, runScanArtifacts, selectedBundledIds, showError],
  );

  const handleStopAndCleanApp = useCallback(
    async (
      app: InstalledApp,
      bundledApps: InstalledApp[],
      items: ScanItem[],
      isDry: boolean,
    ) => {
      setStoppingProcesses(true);
      setErrorBanner(null);
      setInfoBanner(null);
      try {
        const res = await stopAppProcesses(app, bundledApps);
        if (res.stillRunning.length > 0) {
          const detail = res.failed.length > 0 ? ` (${res.failed.join("; ")})` : "";
          setErrorBanner(
            t(locale, "uninstall.stopStillRunningErr", {
              procs: `${res.stillRunning.join(", ")}${detail}`,
            }),
          );
          await refreshInstalledApps();
          await runScanArtifacts(app, selectedBundledIds);
          return;
        }
        if (res.stoppedNames.length > 0) {
          setInfoBanner(
            t(locale, "uninstall.stopDoneMsg", {
              procs: res.stoppedNames.join(", "),
            }),
          );
        }
      } catch (err) {
        showError(err);
        return;
      } finally {
        setStoppingProcesses(false);
      }
      await handleUninstallExecute(items, isDry);
    },
    [
      locale,
      refreshInstalledApps,
      runScanArtifacts,
      selectedBundledIds,
      handleUninstallExecute,
      showError,
    ],
  );

  const activeUndoCount = useMemo(
    () => undoSessions.filter((s) => !s.undone && s.entries.some((e) => e.undoable)).length,
    [undoSessions],
  );

  const appVersion = diagnostics?.appVersion ?? __APP_VERSION__;

  return (
    <div className="desktop-shell">
      <Sidebar
        locale={locale}
        theme={theme}
        activeTab={activeTab}
        appVersion={appVersion}
        undoCount={activeUndoCount}
        residueCount={residueItems.filter((i) => i.action !== "None").length}
        onSelectTab={setActiveTab}
        onToggleLocale={() =>
          setLocale((prev) => (prev === "zh-CN" ? "en-US" : "zh-CN"))
        }
        onToggleTheme={() =>
          setTheme((prev) => (prev === "light" ? "dark" : "light"))
        }
      />

      <main className="main-area">
        {!isTauriEnv && (
          <div className="notice-bar notice-warn" role="status">
            <div className="notice-content">
              <div className="notice-desc">{t(locale, "common.browserNotice")}</div>
            </div>
          </div>
        )}

        {errorBanner && (
          <div className="notice-bar notice-danger" role="alert">
            <div className="notice-content">
              <div>
                <strong>{t(locale, "error.generic")}: </strong>
                {errorBanner}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setErrorBanner(null)}
            >
              {t(locale, "common.close")}
            </button>
          </div>
        )}

        {infoBanner && (
          <div className="notice-bar notice-info" role="status">
            <div className="notice-content">
              <div>{infoBanner}</div>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setInfoBanner(null)}
            >
              {t(locale, "common.close")}
            </button>
          </div>
        )}

        {activeTab === "smart" && (
          <SmartCleanView
            locale={locale}
            isTauriEnv={isTauriEnv}
            drives={drives}
            drivesLoading={drivesLoading}
            permissions={permissions}
            permBusy={permBusy}
            permMessage={permMessage}
            dryRun={dryRun}
            includeDeep={includeDeep}
            includeResidue={includeResidue}
            scanning={scanning}
            scanProgress={scanProgress}
            scanResult={scanResult}
            confirmedItems={confirmedItems}
            skippedCardCount={skippedCardIndices.size}
            ignoredCardCount={ignoredCardIndices.size}
            executing={executing}
            cleanProgress={cleanProgress}
            cleanReport={cleanReport}
            onRefreshDrives={() => void refreshDrives()}
            onRequestPermission={() => void handleRequestPermission()}
            onToggleDryRun={() => setDryRun((prev) => !prev)}
            onToggleIncludeDeep={() => setIncludeDeep((prev) => !prev)}
            onToggleIncludeResidue={() => setIncludeResidue((prev) => !prev)}
            onStartScan={() => void handleStartSmartScan()}
            onOpenWizard={() => {
              setWizardIndex(0);
              setWizardOpen(true);
            }}
            onOpenDrawer={() => setDrawerOpen(true)}
            onExecuteNow={() => {
              const items = [
                ...(scanResult?.plan.auto_safe ?? []),
                ...confirmedItems,
              ];
              void runExecute(items, dryRun);
            }}
            onNavigate={setActiveTab}
          />
        )}

        {activeTab === "deep" && (
          <AdvancedCleanView
            locale={locale}
            mode="deep"
            isTauriEnv={isTauriEnv}
            items={deepItems}
            hiddenNoiseIds={deepNoiseIds}
            durationMs={deepDuration}
            scanning={scanning}
            executing={executing}
            dryRun={dryRun}
            deepResidue={deepResidue}
            lastReport={cleanReport}
            onToggleDeepResidue={() => setDeepResidue((prev) => !prev)}
            onScan={() => void handleAdvancedScan("deep")}
            onExecute={(sel, isDry) => void runExecute(sel, isDry)}
            onIgnoreItem={(it) => void handleIgnoreAdvancedItem(it)}
            onRevealPath={(p) => void handleRevealPath(p)}
          />
        )}

        {activeTab === "residue" && (
          <AdvancedCleanView
            locale={locale}
            mode="residue"
            isTauriEnv={isTauriEnv}
            items={residueItems}
            hiddenNoiseIds={residueNoiseIds}
            durationMs={residueDuration}
            scanning={scanning}
            executing={executing}
            dryRun={dryRun}
            deepResidue={deepResidue}
            lastReport={cleanReport}
            onToggleDeepResidue={() => setDeepResidue((prev) => !prev)}
            onScan={() => void handleAdvancedScan("residue")}
            onExecute={(sel, isDry) => void runExecute(sel, isDry)}
            onIgnoreItem={(it) => void handleIgnoreAdvancedItem(it)}
            onRevealPath={(p) => void handleRevealPath(p)}
          />
        )}

        {activeTab === "uninstall" && (
          <AppUninstallerView
            locale={locale}
            isTauriEnv={isTauriEnv}
            os={permissions?.os ?? diagnostics?.os ?? "windows"}
            isElevated={permissions?.isElevated ?? false}
            apps={installedApps}
            appsLoading={appsLoading}
            appsDurationMs={appsDurationMs}
            selectedApp={selectedApp}
            artifactScan={artifactScan}
            scanningArtifacts={scanningArtifacts}
            stoppingProcesses={stoppingProcesses}
            launchingOfficial={launchingOfficial}
            selectedBundledIds={selectedBundledIds}
            executing={executing}
            dryRun={dryRun}
            cleanProgress={cleanProgress}
            cleanReport={cleanReport}
            onRefreshApps={() => void refreshInstalledApps()}
            onSelectApp={(app) => void handleSelectApp(app)}
            onToggleBundled={handleToggleBundled}
            onRescanArtifacts={() => {
              if (selectedApp) {
                void runScanArtifacts(selectedApp, selectedBundledIds);
              }
            }}
            onLaunchOfficial={(app) => void handleLaunchOfficial(app)}
            onStopProcesses={(app, bundled) => void handleStopAppProcesses(app, bundled)}
            onStopAndClean={(app, bundled, items, isDry) =>
              void handleStopAndCleanApp(app, bundled, items, isDry)
            }
            onToggleDryRun={() => setDryRun((prev) => !prev)}
            onExecuteClean={(items, isDry) => void handleUninstallExecute(items, isDry)}
            onRevealPath={(p) => void handleRevealPath(p)}
            onOpenUndo={() => setActiveTab("undo")}
          />
        )}

        {activeTab === "undo" && (
          <UndoCenterView
            locale={locale}
            isTauriEnv={isTauriEnv}
            sessions={undoSessions}
            policy={policy}
            loading={undoLoading}
            restoringId={restoringId}
            lastReport={lastUndoReport}
            onRefresh={() => void refreshUndoAndPolicy()}
            onRestoreSession={(sid) => void handleRestoreSession(sid)}
            onMutatePolicy={(req) => void handleMutatePolicy(req)}
          />
        )}

        {activeTab === "about" && (
          <AboutPrivacyView
            locale={locale}
            appVersion={appVersion}
            diagnostics={diagnostics}
            onOpenDataDir={(p) => void handleRevealPath(p)}
          />
        )}
      </main>

      {wizardOpen && cards.length > 0 && (
        <DecisionCardModal
          locale={locale}
          cards={cards}
          index={wizardIndex}
          busy={wizardBusy}
          onCleanItem={handleCardClean}
          onSkip={handleCardSkip}
          onIgnore={() => void handleCardIgnore()}
          onSkipRestAndStart={handleCardSkipRest}
          onClose={() => setWizardOpen(false)}
          onRevealPath={(p) => void handleRevealPath(p)}
        />
      )}

      <DryRunDrawer
        locale={locale}
        open={drawerOpen}
        dryRun={dryRun}
        safeItems={scanResult?.plan.auto_safe ?? []}
        confirmedItems={confirmedItems}
        runningApps={scanResult?.plan.running_apps ?? []}
        busy={executing}
        onClose={() => setDrawerOpen(false)}
        onConfirmExecute={() => {
          const items = [
            ...(scanResult?.plan.auto_safe ?? []),
            ...confirmedItems,
          ];
          void runExecute(items, dryRun);
        }}
        onRevealPath={(p) => void handleRevealPath(p)}
      />
    </div>
  );
}

import { useCallback, useEffect, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { Locale, t } from "./i18n";

interface PingResponse {
  message: string;
  appVersion: string;
  os: string;
  isAdmin: boolean;
  fullDiskAccess: boolean;
}

type ConnectionState =
  | { kind: "pending" }
  | { kind: "connected"; data: PingResponse }
  | { kind: "browser" }
  | { kind: "error"; detail: string };

export default function App() {
  const [locale, setLocale] = useState<Locale>("zh-CN");
  const [state, setState] = useState<ConnectionState>({ kind: "pending" });

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const sendPing = useCallback(async () => {
    if (!isTauri()) {
      setState({ kind: "browser" });
      return;
    }

    setState({ kind: "pending" });
    try {
      const data = await invoke<PingResponse>("ping");
      setState({ kind: "connected", data });
    } catch (err) {
      setState({
        kind: "error",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }, []);

  useEffect(() => {
    void sendPing();
  }, [sendPing]);

  const toggleLocale = () => {
    setLocale((prev) => (prev === "zh-CN" ? "en-US" : "zh-CN"));
  };

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" width="28" height="28">
              <rect width="32" height="32" rx="8" fill="#0f766e" />
              <path
                d="M16 6l2.4 6.6L25 15l-6.6 2.4L16 24l-2.4-6.6L7 15l6.6-2.4z"
                fill="#f0fdfa"
              />
            </svg>
          </div>
          <div>
            <div className="brand-row">
              <h1>{t(locale, "app.name")}</h1>
              <span className="pill pill-offline">
                {t(locale, "app.badgeOffline")}
              </span>
            </div>
            <p className="subtitle">{t(locale, "app.subtitle")}</p>
          </div>
        </div>
        <button className="btn-secondary" onClick={toggleLocale}>
          {t(locale, "lang.toggle")}
        </button>
      </header>

      <main className="app-main">
        <section className="card">
          <div className="card-header">
            <div>
              <span className="pill pill-milestone">
                {t(locale, "app.milestone")}
              </span>
              <h2>{t(locale, "ipc.title")}</h2>
            </div>
            <button className="btn-primary" onClick={() => void sendPing()}>
              {t(locale, "ipc.buttonPing")}
            </button>
          </div>

          <div
            className={`status-banner status-${state.kind}`}
            role="status"
            aria-live="polite"
          >
            {state.kind === "pending" && t(locale, "ipc.statusPending")}
            {state.kind === "connected" && t(locale, "ipc.statusConnected")}
            {state.kind === "browser" && t(locale, "ipc.statusBrowserMode")}
            {state.kind === "error" &&
              `${t(locale, "ipc.statusError")}: ${state.detail}`}
          </div>

          {state.kind === "connected" && (
            <dl className="info-grid">
              <div>
                <dt>{t(locale, "ipc.labelMessage")}</dt>
                <dd className="mono">{state.data.message}</dd>
              </div>
              <div>
                <dt>{t(locale, "ipc.labelVersion")}</dt>
                <dd className="mono">{state.data.appVersion}</dd>
              </div>
              <div>
                <dt>{t(locale, "ipc.labelOs")}</dt>
                <dd className="mono">{state.data.os}</dd>
              </div>
              <div>
                <dt>{t(locale, "ipc.labelAdmin")}</dt>
                <dd>
                  {state.data.isAdmin
                    ? t(locale, "common.yes")
                    : t(locale, "common.no")}
                </dd>
              </div>
              <div>
                <dt>{t(locale, "ipc.labelFda")}</dt>
                <dd>
                  {state.data.fullDiskAccess
                    ? t(locale, "common.yes")
                    : t(locale, "common.no")}
                </dd>
              </div>
            </dl>
          )}
        </section>
      </main>
    </div>
  );
}

import { t, type Locale } from "../i18n";
import type { AppDiagnostics } from "../types/ipc";
import { FolderOpenIcon, ShieldIcon } from "./Icons";

interface AboutPrivacyViewProps {
  locale: Locale;
  appVersion: string;
  diagnostics: AppDiagnostics | null;
  onOpenDataDir: (path: string) => void;
}

export function AboutPrivacyView({
  locale,
  appVersion,
  diagnostics,
  onOpenDataDir,
}: AboutPrivacyViewProps) {
  const layers = [
    {
      num: "1",
      title: t(locale, "about.layer1Title"),
      desc: t(locale, "about.layer1Desc"),
    },
    {
      num: "2",
      title: t(locale, "about.layer2Title"),
      desc: t(locale, "about.layer2Desc"),
    },
    {
      num: "3",
      title: t(locale, "about.layer3Title"),
      desc: t(locale, "about.layer3Desc"),
    },
    {
      num: "4",
      title: t(locale, "about.layer4Title"),
      desc: t(locale, "about.layer4Desc"),
    },
    {
      num: "5",
      title: t(locale, "about.layer5Title"),
      desc: t(locale, "about.layer5Desc"),
    },
  ];

  return (
    <div className="main-container">
      <div className="view-header">
        <div>
          <h2>{t(locale, "about.title")}</h2>
        </div>
        <span className="pill pill-accent mono">v{appVersion}</span>
      </div>

      <section className="pledge-card">
        <h3>
          <ShieldIcon size={20} />
          {t(locale, "about.pledgeTitle")}
        </h3>
        <p>{t(locale, "about.pledgeBody")}</p>
      </section>

      <section className="panel">
        <div className="section-header">
          <h3 className="section-title">{t(locale, "about.safetyTitle")}</h3>
        </div>
        <div className="layers-grid">
          {layers.map((layer) => (
            <div key={layer.num} className="layer-card">
              <div className="layer-num">{layer.num}</div>
              <h4>{layer.title}</h4>
              <p>{layer.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {diagnostics && (
        <section className="panel">
          <div className="section-header">
            <h3 className="section-title">{t(locale, "about.diagTitle")}</h3>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onOpenDataDir(diagnostics.dataDir)}
            >
              <FolderOpenIcon size={13} />
              {t(locale, "about.openDataDirBtn")}
            </button>
          </div>
          <dl className="diag-grid" style={{ margin: 0 }}>
            <div className="diag-box">
              <dt>{t(locale, "about.diagVersion")}</dt>
              <dd className="mono">v{diagnostics.appVersion}</dd>
            </div>
            <div className="diag-box">
              <dt>{t(locale, "about.diagOs")}</dt>
              <dd className="mono">{diagnostics.os}</dd>
            </div>
            <div className="diag-box">
              <dt>{t(locale, "about.diagRules")}</dt>
              <dd className="tabular">{diagnostics.rulesLoaded}</dd>
            </div>
            <div className="diag-box">
              <dt>{t(locale, "about.diagSource")}</dt>
              <dd className="mono">{diagnostics.ruleSource}</dd>
            </div>
            <div className="diag-box" style={{ gridColumn: "1 / -1" }}>
              <dt>{t(locale, "about.diagDataDir")}</dt>
              <dd className="mono">{diagnostics.dataDir}</dd>
            </div>
          </dl>
        </section>
      )}
    </div>
  );
}

import { t, type Locale } from "../i18n";
import type { NavTab, ThemeMode } from "../types/ipc";
import {
  GlobeIcon,
  InfoIcon,
  LayersIcon,
  MoonIcon,
  PackageIcon,
  ShieldIcon,
  SparklesIcon,
  SunIcon,
  TrashIcon,
  UndoIcon,
} from "./Icons";

interface SidebarProps {
  locale: Locale;
  theme: ThemeMode;
  activeTab: NavTab;
  appVersion: string;
  undoCount: number;
  residueCount: number;
  onSelectTab: (tab: NavTab) => void;
  onToggleLocale: () => void;
  onToggleTheme: () => void;
}

export function Sidebar({
  locale,
  theme,
  activeTab,
  appVersion,
  undoCount,
  residueCount,
  onSelectTab,
  onToggleLocale,
  onToggleTheme,
}: SidebarProps) {
  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }> = [
    {
      id: "smart",
      label: t(locale, "nav.smart"),
      icon: <SparklesIcon size={16} />,
    },
    {
      id: "deep",
      label: t(locale, "nav.deep"),
      icon: <LayersIcon size={16} />,
    },
    {
      id: "residue",
      label: t(locale, "nav.residue"),
      icon: <TrashIcon size={16} />,
      badge: residueCount > 0 ? residueCount : undefined,
    },
    {
      id: "uninstall",
      label: t(locale, "nav.uninstall"),
      icon: <PackageIcon size={16} />,
    },
    {
      id: "undo",
      label: t(locale, "nav.undo"),
      icon: <UndoIcon size={16} />,
      badge: undoCount > 0 ? undoCount : undefined,
    },
    {
      id: "about",
      label: t(locale, "nav.about"),
      icon: <InfoIcon size={16} />,
    },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <svg viewBox="0 0 32 32" width="32" height="32" aria-hidden="true">
          <rect width="32" height="32" rx="9" fill="#0d9488" />
          <path
            d="M16 6l2.5 6.8L25 15.2l-6.5 2.4L16 24.4l-2.5-6.8L7 15.2l6.5-2.4z"
            fill="#f0fdfa"
          />
        </svg>
        <div className="sidebar-brand-text">
          <h1>{t(locale, "app.name")}</h1>
          <span className="sidebar-offline-pill">
            <ShieldIcon size={10} />
            {t(locale, "app.badgeOffline")}
          </span>
        </div>
      </div>

      <nav className="sidebar-nav" aria-label="Main navigation">
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${activeTab === item.id ? "active" : ""}`}
            onClick={() => onSelectTab(item.id)}
          >
            {item.icon}
            <span className="nav-label">{item.label}</span>
            {item.badge !== undefined && (
              <span className="nav-badge tabular">{item.badge}</span>
            )}
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-controls">
          <button
            type="button"
            className="sidebar-ctrl-btn"
            onClick={onToggleTheme}
            title={theme === "light" ? t(locale, "theme.toDark") : t(locale, "theme.toLight")}
          >
            {theme === "light" ? <MoonIcon size={13} /> : <SunIcon size={13} />}
            <span>
              {theme === "light"
                ? t(locale, "theme.toDark")
                : t(locale, "theme.toLight")}
            </span>
          </button>
          <button
            type="button"
            className="sidebar-ctrl-btn"
            onClick={onToggleLocale}
          >
            <GlobeIcon size={13} />
            <span>{t(locale, "lang.toggle")}</span>
          </button>
        </div>
        <div className="sidebar-version mono">v{appVersion}</div>
      </div>
    </aside>
  );
}

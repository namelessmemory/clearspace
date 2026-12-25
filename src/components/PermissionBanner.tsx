import { t, type Locale } from "../i18n";
import type { PermissionsResponse } from "../types/ipc";
import { formatBytes } from "../utils/format";
import { LockIcon, ShieldIcon } from "./Icons";

interface PermissionBannerProps {
  locale: Locale;
  permissions: PermissionsResponse | null;
  lockedCount: number;
  lockedBytes: number;
  busy: boolean;
  message: string | null;
  onRequestAction: () => void;
}

export function PermissionBanner({
  locale,
  permissions,
  lockedCount,
  lockedBytes,
  busy,
  message,
  onRequestAction,
}: PermissionBannerProps) {
  if (!permissions) return null;

  const isMac = permissions.os === "macos";
  const granted = isMac ? permissions.hasFullDiskAccess : permissions.isElevated;

  // Keep banner compact when granted unless there is feedback to show.
  const variant = granted ? "notice-ok" : "notice-warn";
  const title = isMac
    ? granted
      ? t(locale, "perm.fdaOk")
      : t(locale, "perm.fdaMissing")
    : granted
      ? t(locale, "perm.adminOk")
      : t(locale, "perm.adminMissing");

  const desc = isMac
    ? granted
      ? t(locale, "perm.fdaOkDesc")
      : t(locale, "perm.fdaMissingDesc")
    : granted
      ? t(locale, "perm.adminOkDesc")
      : t(locale, "perm.adminMissingDesc");

  const buttonLabel = isMac
    ? t(locale, "perm.openSettingsBtn")
    : t(locale, "perm.elevateBtn");

  return (
    <div className={`notice-bar ${variant}`} role="status">
      <div className="notice-content">
        {granted ? <ShieldIcon size={17} /> : <LockIcon size={17} />}
        <div>
          <div className="notice-title">{title}</div>
          <div className="notice-desc">
            {desc}
            {!granted && lockedCount > 0 && (
              <>
                {" "}
                <strong>
                  {t(locale, "perm.lockedHint", {
                    count: lockedCount,
                    size: formatBytes(lockedBytes),
                  })}
                </strong>
              </>
            )}
            {message && (
              <div style={{ marginTop: 4, fontWeight: 600 }}>{message}</div>
            )}
          </div>
        </div>
      </div>

      {!granted && (
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={onRequestAction}
          disabled={busy}
        >
          {buttonLabel}
        </button>
      )}
    </div>
  );
}

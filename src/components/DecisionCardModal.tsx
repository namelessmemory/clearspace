import { useState } from "react";
import { t, type Locale } from "../i18n";
import type { DecisionCard } from "../types/ipc";
import {
  copyText,
  extractPrimaryPath,
  formatBytes,
  isFilesystemPath,
} from "../utils/format";
import {
  CheckIcon,
  CopyIcon,
  FolderOpenIcon,
  ShieldAlertIcon,
  UndoIcon,
  XIcon,
} from "./Icons";

interface DecisionCardModalProps {
  locale: Locale;
  cards: DecisionCard[];
  index: number;
  busy: boolean;
  onCleanItem: () => void;
  onSkip: () => void;
  onIgnore: () => void;
  onSkipRestAndStart: () => void;
  onClose: () => void;
  onRevealPath: (path: string) => void;
}

function cardKindLabel(locale: Locale, kind: string): string {
  switch (kind) {
    case "heavy_cache":
      return t(locale, "card.kindHeavyCache");
    case "recycle_bin":
      return t(locale, "card.kindRecycleBin");
    case "winsxs":
      return t(locale, "card.kindWinsxs");
    case "tm_snapshots":
      return t(locale, "card.kindTmSnapshots");
    case "residue_warn":
      return t(locale, "card.kindResidueWarn");
    case "residue_folder":
      return t(locale, "card.kindResidueFolder");
    default:
      return kind;
  }
}

export function DecisionCardModal({
  locale,
  cards,
  index,
  busy,
  onCleanItem,
  onSkip,
  onIgnore,
  onSkipRestAndStart,
  onClose,
  onRevealPath,
}: DecisionCardModalProps) {
  const [copied, setCopied] = useState(false);

  const card = cards[index];
  if (!card) return null;

  const primaryPath = extractPrimaryPath(card.path);
  const canReveal = isFilesystemPath(primaryPath);
  const sizeLabel =
    card.bytes > 0
      ? formatBytes(card.bytes)
      : t(locale, "card.refSize");

  const handleCopy = async () => {
    const ok = await copyText(card.path);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    }
  };

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-labelledby="decision-card-title"
    >
      <div className="decision-modal">
        <div className="decision-top">
          <div className="decision-badges">
            <span className="pill pill-accent tabular">
              {t(locale, "card.badge", {
                current: index + 1,
                total: cards.length,
              })}
            </span>
            <span
              className={`pill ${
                card.warning ? "pill-danger" : "pill-neutral"
              }`}
            >
              {cardKindLabel(locale, card.kind)}
            </span>
          </div>
          <button
            type="button"
            className="btn-icon"
            onClick={onClose}
            aria-label={t(locale, "common.close")}
          >
            <XIcon size={17} />
          </button>
        </div>

        <div className="decision-stepper" aria-hidden="true">
          {cards.map((_, i) => (
            <div
              key={i}
              className={`stepper-dot ${
                i < index ? "done" : i === index ? "active" : ""
              }`}
            />
          ))}
        </div>

        <div className="decision-heading">
          <h3 id="decision-card-title">{card.title}</h3>
          <span className="size-capsule tabular">
            {sizeLabel}
            {card.kind === "winsxs" && card.bytes > 0 && (
              <span style={{ fontSize: 11, fontWeight: 500 }}>
                ({t(locale, "card.refSize")})
              </span>
            )}
          </span>
        </div>

        {card.path && (
          <div className="path-box">
            <div className="path-box-header">
              <span>{t(locale, "card.pathLabel")}</span>
              <div className="path-box-actions">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleCopy()}
                >
                  {copied ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                  {copied ? t(locale, "common.copied") : t(locale, "common.copy")}
                </button>
                {canReveal && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => onRevealPath(primaryPath)}
                  >
                    <FolderOpenIcon size={12} />
                    {t(locale, "common.reveal")}
                  </button>
                )}
              </div>
            </div>
            <p className="path-text mono">{card.path}</p>
          </div>
        )}

        <div className="impact-box">
          <div className="impact-box-label">{t(locale, "card.impactLabel")}</div>
          <div className="impact-box-text">{card.impact}</div>
        </div>

        {card.warning && (
          <div className="warning-banner-red" role="alert">
            <ShieldAlertIcon size={18} />
            <div>
              <strong>{t(locale, "card.warningTitle")}: </strong>
              {card.warning}
            </div>
          </div>
        )}

        <div className={`undo-indicator ${card.undoable ? "yes" : "no"}`}>
          <UndoIcon size={14} />
          <span>
            {card.undoable
              ? t(locale, "card.undoYes")
              : t(locale, "card.undoNo")}
          </span>
        </div>

        <div className="decision-actions">
          <button
            type="button"
            className={card.warning ? "btn btn-danger" : "btn btn-primary"}
            onClick={onCleanItem}
            disabled={busy}
          >
            {t(locale, "card.btnClean")}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onSkip}
            disabled={busy}
          >
            {t(locale, "card.btnSkip")}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onIgnore}
            disabled={busy || !card.can_ignore}
          >
            {t(locale, "card.btnIgnore")}
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={onSkipRestAndStart}
            disabled={busy}
            style={{ border: "1px solid var(--border)" }}
          >
            {t(locale, "card.btnSkipRest")}
          </button>
        </div>
      </div>
    </div>
  );
}

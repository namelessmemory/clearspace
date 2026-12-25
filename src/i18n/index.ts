import zhCN from "./zh-CN.json";
import enUS from "./en-US.json";

export type Locale = "zh-CN" | "en-US";
export type MessageKey = keyof typeof zhCN;

// Compile-time key parity verification between zh-CN and en-US.
const _enCheck: typeof zhCN = enUS;
const _zhCheck: typeof enUS = zhCN;
void _enCheck;
void _zhCheck;

export const messages: Record<Locale, Record<MessageKey, string>> = {
  "zh-CN": zhCN,
  "en-US": enUS,
};

export function t(locale: Locale, key: MessageKey): string {
  return messages[locale][key];
}

import fs from "node:fs";
import path from "node:path";

const jsonFiles = [
  "package.json",
  "rules/windows.json",
  "rules/macos.json",
  "rules/dev_common.json",
  "src-tauri/tauri.conf.json",
  "src-tauri/capabilities/default.json",
  "src/i18n/zh-CN.json",
  "src/i18n/en-US.json",
];

const VALID_KINDS = new Set(["SafeCache", "Rebuildable", "Expired"]);
const VALID_ITEM_TYPES = new Set(["path", "chromium", "firefox", "jetbrains"]);
const KNOWN_TOKENS = new Set([
  "{LOCAL}",
  "{ROAMING}",
  "{PROFILE}",
  "{WIN}",
  "{PROGRAMDATA}",
  "{PF}",
  "{PF86}",
  "{DOCS}",
  "{TEMP}",
  "{HOME}",
  "{LIB_CACHES}",
  "{LIB_LOGS}",
  "{LIB_APP_SUPPORT}",
  "{LIB_PREFS}",
]);
const KERNEL_PROTECTED = [
  "wechat files",
  "xwechat_files",
  "tencent files",
  "telegram desktop",
  "whatsapp",
  "$recycle.bin",
  ".trash",
  "keychains",
  "cookies",
  "login data",
  "bookmarks",
  "local storage",
  "cachestorage",
];

let hasError = false;
const parsed = new Map();

for (const relPath of jsonFiles) {
  const fullPath = path.resolve(relPath);
  try {
    const raw = fs.readFileSync(fullPath, "utf8");
    const data = JSON.parse(raw);
    parsed.set(relPath, data);
    const extra = Array.isArray(data.rules) ? ` (${data.rules.length} rules)` : "";
    console.log(`OK ${relPath}${extra}`);
  } catch (err) {
    hasError = true;
    console.error(`FAIL ${relPath}: ${err.message}`);
  }
}

function validateRulePack(relPath, pack) {
  if (!pack || pack.version !== 2) {
    hasError = true;
    console.error(`FAIL ${relPath}: expected version 2`);
    return;
  }
  const seenKeys = new Set();
  const seenItems = new Set();
  for (const rule of pack.rules ?? []) {
    const key = String(rule.key ?? "").trim();
    if (!key) {
      hasError = true;
      console.error(`FAIL ${relPath}: empty rule key`);
      continue;
    }
    const keyLower = key.toLowerCase();
    if (seenKeys.has(keyLower)) {
      hasError = true;
      console.error(`FAIL ${relPath}: duplicate rule key '${key}'`);
    }
    seenKeys.add(keyLower);
    if (!String(rule.app ?? "").trim() || !String(rule.desc ?? "").trim()) {
      hasError = true;
      console.error(`FAIL ${relPath} (${key}): empty app or desc`);
    }
    if (!VALID_KINDS.has(rule.kind)) {
      hasError = true;
      console.error(`FAIL ${relPath} (${key}): invalid kind '${rule.kind}'`);
    }
    if (!Array.isArray(rule.items) || rule.items.length === 0) {
      hasError = true;
      console.error(`FAIL ${relPath} (${key}): items must be a non-empty array`);
      continue;
    }
    for (const item of rule.items) {
      const itemType = String(item.type ?? "").toLowerCase();
      if (!VALID_ITEM_TYPES.has(itemType)) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): invalid item type '${item.type}'`);
      }
      const rawPath = String(item.path ?? "").trim();
      if (!rawPath) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): empty item path`);
        continue;
      }
      const tokens = rawPath.match(/\{[^}]*\}/g) ?? [];
      for (const tok of tokens) {
        if (!KNOWN_TOKENS.has(tok)) {
          hasError = true;
          console.error(`FAIL ${relPath} (${key}): unknown token '${tok}' in '${rawPath}'`);
        }
      }
      const stripped = rawPath.replace(/\{[^}]*\}/g, "");
      if (stripped.includes("{") || stripped.includes("}")) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): unclosed brace in '${rawPath}'`);
      }
      const oldDays = Number(item.old_days ?? 0);
      const whole = Boolean(item.whole);
      if (rule.kind === "Expired" && (!(oldDays > 0) || whole)) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): Expired rule requires old_days > 0 and whole == false`);
      }
      if (oldDays > 0 && whole) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): cannot combine old_days > 0 with whole == true`);
      }
      const normPath = rawPath.toLowerCase().replaceAll("\\", "/");
      for (const bad of KERNEL_PROTECTED) {
        const needle = bad.replaceAll("\\", "/");
        if (normPath.includes(`/${needle}/`) || normPath.endsWith(`/${needle}`) || normPath === needle) {
          hasError = true;
          console.error(`FAIL ${relPath} (${key}): kernel-protected path segment '${bad}' in '${rawPath}'`);
        }
      }
      const dedup = `${itemType}|${normPath}|${String(item.filter ?? "").toLowerCase()}|${Boolean(item.top_only)}|${whole}|${oldDays}`;
      if (seenItems.has(dedup)) {
        hasError = true;
        console.error(`FAIL ${relPath} (${key}): duplicate item '${rawPath}'`);
      }
      seenItems.add(dedup);
    }
  }
}

function validateMergedSet(label, packs) {
  const seenKeys = new Set();
  const seenItems = new Set();
  for (const pack of packs) {
    if (!pack) continue;
    for (const rule of pack.rules ?? []) {
      const k = String(rule.key ?? "").trim().toLowerCase();
      if (seenKeys.has(k)) {
        hasError = true;
        console.error(`FAIL merged ${label}: duplicate rule key '${rule.key}'`);
      }
      seenKeys.add(k);
      for (const item of rule.items ?? []) {
        const normPath = String(item.path ?? "").trim().toLowerCase().replaceAll("\\", "/");
        const dedup = `${String(item.type ?? "").toLowerCase()}|${normPath}|${String(item.filter ?? "").toLowerCase()}|${Boolean(item.top_only)}|${Boolean(item.whole)}|${Number(item.old_days ?? 0)}`;
        if (seenItems.has(dedup)) {
          hasError = true;
          console.error(`FAIL merged ${label}: duplicate item '${item.path}' in rule '${rule.key}'`);
        }
        seenItems.add(dedup);
      }
    }
  }
  console.log(`OK rule pack audit: ${label} (${seenKeys.size} unique rules, ${seenItems.size} unique items)`);
}

for (const rp of ["rules/windows.json", "rules/macos.json", "rules/dev_common.json"]) {
  validateRulePack(rp, parsed.get(rp));
}
validateMergedSet("windows+dev_common", [
  parsed.get("rules/windows.json"),
  parsed.get("rules/dev_common.json"),
]);
validateMergedSet("macos+dev_common", [
  parsed.get("rules/macos.json"),
  parsed.get("rules/dev_common.json"),
]);

const zh = parsed.get("src/i18n/zh-CN.json");
const en = parsed.get("src/i18n/en-US.json");

if (zh && en) {
  const zhKeys = new Set(Object.keys(zh));
  const enKeys = new Set(Object.keys(en));
  const missingInEn = [...zhKeys].filter((k) => !enKeys.has(k));
  const missingInZh = [...enKeys].filter((k) => !zhKeys.has(k));

  if (missingInEn.length > 0 || missingInZh.length > 0) {
    hasError = true;
    if (missingInEn.length > 0) {
      console.error(`FAIL i18n parity: missing in en-US.json: ${missingInEn.join(", ")}`);
    }
    if (missingInZh.length > 0) {
      console.error(`FAIL i18n parity: missing in zh-CN.json: ${missingInZh.join(", ")}`);
    }
  } else {
    console.log(`OK i18n key parity (${zhKeys.size} keys)`);
  }
}

const pkg = parsed.get("package.json");
const tauriConf = parsed.get("src-tauri/tauri.conf.json");

function extractTomlPackageVersion(relPath, sectionName) {
  try {
    const raw = fs.readFileSync(path.resolve(relPath), "utf8");
    const sectionRegex = new RegExp(`\\[${sectionName.replace(".", "\\.")}\\]([\\s\\S]*?)(?=\\n\\[|$)`);
    const match = raw.match(sectionRegex);
    if (!match) return null;
    const body = match[1];
    const verMatch = body.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (verMatch) return verMatch[1];
    if (/^\s*version\.workspace\s*=\s*true/m.test(body)) return "@workspace";
    return null;
  } catch (err) {
    hasError = true;
    console.error(`FAIL ${relPath}: ${err.message}`);
    return null;
  }
}

const pkgVersion = pkg?.version;
const tauriVersion = tauriConf?.version;
const rootCargoVersion = extractTomlPackageVersion("Cargo.toml", "workspace.package");
const tauriCargoVersion = extractTomlPackageVersion("src-tauri/Cargo.toml", "package");
const resolvedTauriCargoVersion =
  tauriCargoVersion === "@workspace" ? rootCargoVersion : tauriCargoVersion;

if (!pkgVersion || !tauriVersion || !rootCargoVersion || !resolvedTauriCargoVersion) {
  hasError = true;
  console.error(
    `FAIL version parity: missing version (package.json=${pkgVersion}, tauri.conf.json=${tauriVersion}, Cargo.toml=${rootCargoVersion}, src-tauri/Cargo.toml=${tauriCargoVersion})`,
  );
} else if (
  pkgVersion !== tauriVersion ||
  pkgVersion !== rootCargoVersion ||
  pkgVersion !== resolvedTauriCargoVersion
) {
  hasError = true;
  console.error(
    `FAIL version parity: mismatch (package.json=${pkgVersion}, tauri.conf.json=${tauriVersion}, Cargo.toml=${rootCargoVersion}, src-tauri/Cargo.toml=${resolvedTauriCargoVersion})`,
  );
} else {
  console.log(`OK version parity (${pkgVersion})`);
}

if (hasError) {
  process.exit(1);
}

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

if (hasError) {
  process.exit(1);
}

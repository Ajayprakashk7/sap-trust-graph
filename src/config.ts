import { readFileSync } from "node:fs";
import { DEFAULT_CONFIG, type BaselineEntry, type Config, type FailOn } from "./types.js";
import { RULES } from "./rules.js";

const FAIL_ON: FailOn[] = ["never", "caution", "exposed", "incomplete"];
const KNOWN_KEYS = new Set(["dormantDays", "referenceDate", "failOn", "anonymise", "anonymize", "salt", "excludeRules"]);
const isDate = (s: unknown): s is string =>
  typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s));

export function validateConfig(raw: unknown): Config {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw))
    throw new Error("config must be a JSON object");
  const obj = raw as Record<string, unknown>;
  for (const k of Object.keys(obj)) if (!KNOWN_KEYS.has(k)) throw new Error(`unknown config key: ${k}`);
  const cfg: Config = {
    ...DEFAULT_CONFIG,
    referenceDate: new Date().toISOString().slice(0, 10),
  };
  if (obj.dormantDays !== undefined) {
    if (typeof obj.dormantDays !== "number" || !Number.isInteger(obj.dormantDays) || obj.dormantDays <= 0 || obj.dormantDays > 3650)
      throw new Error("config.dormantDays must be an integer between 1 and 3650");
    cfg.dormantDays = obj.dormantDays;
  }
  if (obj.referenceDate !== undefined) {
    if (!isDate(obj.referenceDate)) throw new Error("config.referenceDate must be YYYY-MM-DD");
    cfg.referenceDate = obj.referenceDate;
  }
  if (obj.failOn !== undefined) {
    if (!FAIL_ON.includes(obj.failOn as FailOn)) throw new Error(`config.failOn must be one of ${FAIL_ON.join("|")}`);
    cfg.failOn = obj.failOn as FailOn;
  }
  const anon = obj.anonymise ?? obj.anonymize;
  if (anon !== undefined) {
    if (typeof anon !== "boolean") throw new Error("config.anonymise must be a boolean");
    cfg.anonymise = anon;
  }
  if (obj.salt !== undefined) {
    if (typeof obj.salt !== "string" || obj.salt.length < 1) throw new Error("config.salt must be a non-empty string");
    cfg.salt = obj.salt;
  }
  if (obj.excludeRules !== undefined) {
    if (!Array.isArray(obj.excludeRules) || obj.excludeRules.some((r) => typeof r !== "string"))
      throw new Error("config.excludeRules must be an array of rule ids");
    const valid = new Set(RULES.map((r) => r.id));
    for (const r of obj.excludeRules as string[]) {
      if (!valid.has(r)) throw new Error(`config.excludeRules: unknown rule id ${r}`);
      if (r === "TG000") throw new Error("config.excludeRules: TG000 (missing input) cannot be excluded");
    }
    cfg.excludeRules = obj.excludeRules as string[];
  }
  return cfg;
}
export function loadConfigFile(path: string): Config {
  return validateConfig(JSON.parse(readFileSync(path, "utf8")));
}
export function validateBaseline(raw: unknown): BaselineEntry[] {
  const arr = Array.isArray(raw) ? raw : (raw as { accepted?: unknown })?.accepted;
  if (!Array.isArray(arr)) throw new Error("baseline must be an array or {accepted:[...]}");
  return arr.map((e, i) => {
    const o = e as Record<string, unknown>;
    if (typeof o.ruleId !== "string" || !RULES.some((r) => r.id === o.ruleId))
      throw new Error(`baseline[${i}].ruleId is missing or unknown`);
    if (!o.fingerprint && !o.subject) throw new Error(`baseline[${i}] needs fingerprint or subject`);
    if (typeof o.reason !== "string" || !o.reason) throw new Error(`baseline[${i}].reason is required`);
    if (typeof o.acceptedBy !== "string" || !o.acceptedBy) throw new Error(`baseline[${i}].acceptedBy is required`);
    if (!isDate(o.expires)) throw new Error(`baseline[${i}].expires must be YYYY-MM-DD`);
    return {
      ruleId: o.ruleId, fingerprint: o.fingerprint as string | undefined,
      subject: o.subject as string | undefined, reason: o.reason,
      acceptedBy: o.acceptedBy, expires: o.expires,
    };
  });
}
export function loadBaselineFile(path: string): BaselineEntry[] {
  return validateBaseline(JSON.parse(readFileSync(path, "utf8")));
}

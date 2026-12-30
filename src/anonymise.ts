import { createHash } from "node:crypto";
import type { AnalysisResult, Landscape } from "./types.js";

/** Stable salted-hash anonymisation. Same identifier + salt => same pseudonym. */
export function pseudonym(prefix: string, value: string, salt: string): string {
  const h = createHash("sha256").update(`${salt}|${prefix}|${value.toUpperCase()}`).digest("hex").slice(0, 10);
  return `${prefix}-${h}`;
}
export function identifierMap(ls: Landscape, salt: string): Map<string, string> {
  const map = new Map<string, string>();
  const add = (prefix: string, v: string): void => {
    if (v && v.length >= 2 && !map.has(v)) map.set(v, pseudonym(prefix, v, salt));
  };
  for (const s of ls.systems) { add("SYS", s.sid); add("HOST", s.host); }
  for (const r of ls.rfc) { add("SYS", r.sourceSid); add("SYS", r.targetSid); add("DEST", r.destName); add("USER", r.storedUser); }
  for (const t of ls.trust) { add("SYS", t.trustingSid); add("SYS", t.trustedSid); }
  for (const g of ls.gateway) {
    add("SYS", g.sid);
    for (const k of ["HOST", "ACCESS", "USER", "TP"]) if (g.params[k] && g.params[k] !== "*") add(k, g.params[k]);
  }
  for (const s of ls.icf) { add("SYS", s.sid); add("SVC", s.servicePath); }
  for (const g of ls.agr1251) add("ROLE", g.role);
  for (const a of ls.agrUsers) { add("USER", a.user); add("ROLE", a.role); }
  for (const u of ls.usr02) { add("SYS", u.sid); add("USER", u.user); }
  return map;
}
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
export function anonymiseResult(result: AnalysisResult, ls: Landscape, salt: string): AnalysisResult {
  const map = identifierMap(ls, salt);
  // Longest first so service paths/hosts are replaced before contained SIDs.
  const entries = [...map.entries()].sort((a, b) => b[0].length - a[0].length);
  const patterns = entries.map(([from, to]) => ({
    re: new RegExp(`(?<![A-Za-z0-9_])${escapeRe(from)}(?![A-Za-z0-9_])`, "g"), to,
  }));
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") {
      let s = v;
      for (const p of patterns) s = s.replace(p.re, p.to);
      return s;
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object")
      return Object.fromEntries(Object.entries(v).map(([k, val]) => [k, walk(val)]));
    return v;
  };
  const out = walk(JSON.parse(JSON.stringify(result))) as AnalysisResult;
  out.anonymised = true;
  return out;
}

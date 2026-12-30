import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { hasColumn, parseBool, parseCsv, pick } from "./csv.js";
import type { Env, GatewayLine, InputEvidence, Landscape, LoadedLandscape } from "./types.js";

export const REQUIRED_INPUTS = [
  "systems", "rfcdes", "trust", "gateway", "icf", "agr1251", "agr_users", "usr02",
] as const;

const ALIASES: Record<string, Record<string, string[]>> = {
  systems: { sid: ["sid", "system", "system_id", "systemid"], client: ["client", "mandt"], env: ["env", "environment", "landscape", "tier"], host: ["host", "hostname", "server", "application_server"] },
  rfcdes: { sourceSid: ["source_sid", "source", "from_sid", "sid"], destName: ["dest_name", "destination", "rfcdes", "rfc_destination", "name"], targetSid: ["target_sid", "target", "to_sid"], targetClient: ["target_client", "client", "mandt"], trusted: ["trusted", "trust", "trusted_system"], storedUser: ["stored_user", "user", "username", "logon_user"], userType: ["user_type", "stored_user_type", "type", "ustyp"], logonSecurity: ["logon_security", "security", "snc", "logon", "auth_method"] },
  trust: { trustingSid: ["trusting_sid", "trusting", "trusting_system"], trustedSid: ["trusted_sid", "trusted", "trusted_system"], client: ["client", "mandt"], valid: ["valid", "active", "validity"] },
  gateway: { sid: ["sid", "system"], reginfo: ["reginfo", "reginfo_line"], secinfo: ["secinfo", "secinfo_line"], kind: ["kind", "type", "file"], line: ["line", "rule", "entry"] },
  icf: { sid: ["sid", "system"], servicePath: ["service_path", "path", "service", "icf_path"], active: ["active", "activated"], anonymous: ["anonymous", "anon", "anonymous_logon"], authRequired: ["auth_required", "authentication_required", "auth", "logon_required"] },
  agr1251: { role: ["role", "agr_name", "agrname"], object: ["object", "auth_object", "authorization_object"], field: ["field", "auth_field"], low: ["low", "von", "value", "value_from"], high: ["high", "bis", "value_to"] },
  agr_users: { user: ["user", "username", "bname"], role: ["role", "agr_name", "agrname"], sid: ["sid", "system"] },
  usr02: { sid: ["sid", "system"], user: ["user", "username", "bname"], type: ["type", "user_type", "ustyp"], locked: ["locked", "lock", "uflag", "lock_status"], lastLogon: ["last_logon", "last_login", "trdat", "lastlogon"] },
};
const ESSENTIAL: Record<string, string[]> = {
  systems: ["sid", "env"], rfcdes: ["sourceSid", "targetSid"], trust: ["trustingSid", "trustedSid"],
  gateway: ["sid"], icf: ["sid", "servicePath"], agr1251: ["role", "object"],
  agr_users: ["user", "role"], usr02: ["sid", "user"],
};

function sha256(buf: Buffer): string { return createHash("sha256").update(buf).digest("hex"); }
function envOf(v: string): Env {
  const s = v.trim().toUpperCase();
  if (["DEV", "DEVELOPMENT", "D"].includes(s)) return "DEV";
  if (["QAS", "QA", "QUALITY", "TEST", "Q"].includes(s)) return "QAS";
  if (["PRD", "PROD", "PRODUCTION", "P"].includes(s)) return "PRD";
  if (["SBX", "SANDBOX", "S"].includes(s)) return "SBX";
  return "UNKNOWN";
}
export function parseGatewayLine(sid: string, kind: "reginfo" | "secinfo", raw: string): GatewayLine | null {
  const line = raw.trim();
  if (!line || line.startsWith("#")) return null;
  const tokens = line.split(/\s+/);
  const action = /^[PD]$/i.test(tokens[0]) ? tokens[0].toUpperCase() : "";
  const params: Record<string, string> = {};
  for (const t of tokens) {
    const m = t.match(/^([A-Za-z_]+)=(.*)$/);
    if (m) params[m[1].toUpperCase()] = m[2];
  }
  return { sid: sid.toUpperCase(), kind, line, action, params };
}

function readTable(dir: string, name: string, inputs: InputEvidence[], warnings: string[]):
  Array<Record<string, unknown>> | null {
  for (const ext of ["csv", "json"]) {
    const path = join(dir, `${name}.${ext}`);
    if (!existsSync(path)) continue;
    const buf = readFileSync(path);
    if (buf.length === 0) { warnings.push(`${name}.${ext} is empty`); return null; }
    let rows: Array<Record<string, unknown>>;
    if (ext === "csv") rows = parseCsv(buf.toString("utf8"));
    else {
      const parsed: unknown = JSON.parse(buf.toString("utf8"));
      const arr = Array.isArray(parsed) ? parsed
        : (parsed as { rows?: unknown; data?: unknown }).rows ?? (parsed as { data?: unknown }).data;
      if (!Array.isArray(arr)) throw new Error(`${name}.json must be an array or {rows:[...]}`);
      rows = arr as Array<Record<string, unknown>>;
    }
    inputs.push({ name: `${name}.${ext}`, sha256: sha256(buf), bytes: buf.length, rows: rows.length });
    for (const field of ESSENTIAL[name] ?? []) {
      if (!hasColumn(rows, ALIASES[name][field])) warnings.push(`${name}.${ext}: missing essential column for ${field}`);
    }
    return rows;
  }
  return null;
}

function gatewayTxtFiles(dir: string): Array<{ path: string; rel: string; sid: string; kind: "reginfo" | "secinfo" }> {
  const out: Array<{ path: string; rel: string; sid: string; kind: "reginfo" | "secinfo" }> = [];
  const walk = (d: string, rel: string, depth: number): void => {
    if (depth > 2 || !existsSync(d)) return;
    for (const entry of readdirSync(d)) {
      const p = join(d, entry), r = rel ? `${rel}/${entry}` : entry;
      if (statSync(p).isDirectory()) { walk(p, r, depth + 1); continue; }
      const m = entry.toLowerCase().match(/^(?:([a-z0-9]{3})[-_])?(reginfo|secinfo)(?:\..*)?$/);
      if (!m) continue;
      const parent = basename(d);
      const sid = (m[1] ?? (/^[A-Za-z0-9]{3}$/.test(parent) && parent.toLowerCase() !== "gateway" ? parent : "UNKNOWN")).toUpperCase();
      out.push({ path: p, rel: r, sid, kind: m[2] as "reginfo" | "secinfo" });
    }
  };
  walk(dir, "", 0);
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function loadLandscape(dir: string): LoadedLandscape {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new Error(`input folder not found: ${dir}`);
  const inputs: InputEvidence[] = [], warnings: string[] = [], missing: string[] = [];
  const tables: Record<string, Array<Record<string, unknown>> | null> = {};
  for (const name of REQUIRED_INPUTS) {
    if (name === "gateway") continue;
    tables[name] = readTable(dir, name, inputs, warnings);
    if (tables[name] === null) missing.push(name);
  }
  // gateway: csv/json table OR reginfo/secinfo txt exports
  const gwRows = readTable(dir, "gateway", inputs, warnings);
  const gateway: GatewayLine[] = [];
  if (gwRows) {
    for (const r of gwRows) {
      const sid = pick(r, ALIASES.gateway.sid).toUpperCase() || "UNKNOWN";
      const reg = pick(r, ALIASES.gateway.reginfo), sec = pick(r, ALIASES.gateway.secinfo);
      const kind = pick(r, ALIASES.gateway.kind).toLowerCase(), line = pick(r, ALIASES.gateway.line);
      if (reg) { const g = parseGatewayLine(sid, "reginfo", reg); if (g) gateway.push(g); }
      if (sec) { const g = parseGatewayLine(sid, "secinfo", sec); if (g) gateway.push(g); }
      if (line && (kind.includes("reg") || kind.includes("sec"))) {
        const g = parseGatewayLine(sid, kind.includes("reg") ? "reginfo" : "secinfo", line);
        if (g) gateway.push(g);
      }
    }
  }
  const txts = gatewayTxtFiles(dir);
  for (const t of txts) {
    const buf = readFileSync(t.path);
    const lines = buf.toString("utf8").split(/\r?\n/);
    let n = 0;
    for (const l of lines) { const g = parseGatewayLine(t.sid, t.kind, l); if (g) { gateway.push(g); n++; } }
    inputs.push({ name: t.rel, sha256: sha256(buf), bytes: buf.length, rows: n });
  }
  if (!gwRows && txts.length === 0) missing.push("gateway");

  const P = (table: string, r: Record<string, unknown>, field: string): string => pick(r, ALIASES[table][field]);
  const landscape: Landscape = {
    systems: (tables.systems ?? []).map((r) => ({
      sid: P("systems", r, "sid").toUpperCase(), client: P("systems", r, "client"),
      env: envOf(P("systems", r, "env")), host: P("systems", r, "host"),
    })).filter((s) => s.sid),
    rfc: (tables.rfcdes ?? []).map((r) => ({
      sourceSid: P("rfcdes", r, "sourceSid").toUpperCase(), destName: P("rfcdes", r, "destName"),
      targetSid: P("rfcdes", r, "targetSid").toUpperCase(), targetClient: P("rfcdes", r, "targetClient"),
      trusted: parseBool(P("rfcdes", r, "trusted")), storedUser: P("rfcdes", r, "storedUser").toUpperCase(),
      userType: P("rfcdes", r, "userType"), logonSecurity: P("rfcdes", r, "logonSecurity"),
    })).filter((r) => r.sourceSid && r.targetSid),
    trust: (tables.trust ?? []).map((r) => ({
      trustingSid: P("trust", r, "trustingSid").toUpperCase(), trustedSid: P("trust", r, "trustedSid").toUpperCase(),
      client: P("trust", r, "client"), valid: parseBool(P("trust", r, "valid") || "Y"),
    })).filter((r) => r.trustingSid && r.trustedSid),
    gateway,
    icf: (tables.icf ?? []).map((r) => ({
      sid: P("icf", r, "sid").toUpperCase(), servicePath: P("icf", r, "servicePath"),
      active: parseBool(P("icf", r, "active")), anonymous: parseBool(P("icf", r, "anonymous")),
      authRequired: parseBool(P("icf", r, "authRequired")),
    })).filter((r) => r.sid && r.servicePath),
    agr1251: (tables.agr1251 ?? []).map((r) => ({
      role: P("agr1251", r, "role").toUpperCase(), object: P("agr1251", r, "object").toUpperCase(),
      field: P("agr1251", r, "field").toUpperCase(), low: P("agr1251", r, "low"), high: P("agr1251", r, "high"),
    })).filter((r) => r.role && r.object),
    agrUsers: (tables.agr_users ?? []).map((r) => ({
      user: P("agr_users", r, "user").toUpperCase(), role: P("agr_users", r, "role").toUpperCase(),
      sid: P("agr_users", r, "sid").toUpperCase(),
    })).filter((r) => r.user && r.role),
    usr02: (tables.usr02 ?? []).map((r) => {
      const lockRaw = P("usr02", r, "locked");
      return {
        sid: P("usr02", r, "sid").toUpperCase(), user: P("usr02", r, "user").toUpperCase(),
        type: P("usr02", r, "type"),
        locked: parseBool(lockRaw) || (/^\d+$/.test(lockRaw) && lockRaw !== "0"),
        lastLogon: P("usr02", r, "lastLogon"),
      };
    }).filter((r) => r.sid && r.user),
  };
  inputs.sort((a, b) => a.name.localeCompare(b.name));
  return { landscape, inputs, missingInputs: missing.sort(), warnings };
}

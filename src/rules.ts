import { createHash } from "node:crypto";
import { daysBetween, isDialogType, parseSapDate } from "./csv.js";
import { TRUST_EDGES, envMap, shortestPath } from "./graph.js";
import type { Config, Finding, Graph, Landscape, Severity } from "./types.js";

export interface RuleMeta { id: string; title: string; remediation: string; }
export const RULES: RuleMeta[] = [
  { id: "TG000", title: "Missing input — result is UNKNOWN, never SAFE", remediation: "Export the missing table/file and re-run. Do not treat an incomplete landscape as contained." },
  { id: "TG001", title: "PRD reachable from DEV/SBX via trust or stored logon", remediation: "Remove trusted/stored-logon RFC from DEV/SBX toward PRD. Use a dedicated communication user with SNC, or route via QAS with change control." },
  { id: "TG002", title: "Transitive trust chain into PRD", remediation: "Break the chain: trust is transitive in effect. Remove at least one trusted/stored-logon hop so no non-PRD system reaches PRD." },
  { id: "TG003", title: "Wildcard S_RFC grant", remediation: "Replace RFC_NAME=* / ACTVT=* with the specific function groups and activity 16 only, per SU24/role design." },
  { id: "TG004", title: "S_RFC grant held on a path toward PRD", remediation: "Remove the S_RFC grant from users in systems that can reach PRD, or break the RFC/trust path into PRD." },
  { id: "TG005", title: "Gateway reginfo allows any program (TP=*)", remediation: "Restrict reginfo to named TP programs from named hosts: P TP=<program> HOST=<host> ACCESS=<host>; end with D TP=*." },
  { id: "TG006", title: "Gateway reginfo allows any host/access (HOST=* or ACCESS=*)", remediation: "Pin HOST and ACCESS to the specific application/gateway hosts that may register programs." },
  { id: "TG007", title: "Gateway secinfo allows any user (USER=*)", remediation: "Restrict secinfo to named users: P USER=<user> HOST=<host>; end with D USER=*." },
  { id: "TG008", title: "Gateway secinfo allows any host (HOST=*)", remediation: "Pin secinfo HOST to the specific hosts allowed to start programs via the gateway." },
  { id: "TG009", title: "Anonymous active ICF service on PRD", remediation: "Deactivate the service or require authentication in SICF; anonymous PRD services must be explicitly justified and WAF-protected." },
  { id: "TG010", title: "Active ICF service without authentication", remediation: "Set logon/authentication required in SICF, or deactivate the service if unused." },
  { id: "TG011", title: "Stored dialog user in RFC destination to PRD", remediation: "Replace the stored dialog user with a restricted communication/system user, or remove stored logon and use trusted/SNC logon." },
  { id: "TG012", title: "Trusted RFC without logon security / SNC", remediation: "Enable SNC (or equivalent logon security) on the RFC destination and the trust relationship; do not rely on network position." },
  { id: "TG013", title: "Dormant user holds wildcard S_RFC", remediation: "Lock/remove the dormant user or remove the wildcard role; review last-logon and validity for all privileged users." },
  { id: "TG014", title: "RFC/trust target is an external or unknown system", remediation: "Identify the target, add it to the system inventory with its environment, or delete the destination/trust if obsolete." },
  { id: "TG015", title: "Trust valid for all clients (*)", remediation: "Restrict trust validity to the specific client(s) required in SMT1/SMT2." },
  { id: "TG016", title: "Wildcard S_ICF grant", remediation: "Replace ICF_VALUE=* with the specific ICF services the role needs." },
];
const meta = (id: string): RuleMeta => RULES.find((r) => r.id === id)!;
export const fingerprintOf = (ruleId: string, subject: string): string =>
  createHash("sha256").update(`${ruleId}|${subject}`).digest("hex").slice(0, 16);

function finding(ruleId: string, severity: Severity, subject: string, evidence: string[], chain?: string[]): Finding {
  const m = meta(ruleId);
  return {
    ruleId, severity, title: m.title, subject, evidence,
    evidenceChain: chain ?? evidence, remediation: m.remediation,
    fingerprint: fingerprintOf(ruleId, subject), status: "active",
  };
}
const sevForEnv = (env: string | undefined, prd: Severity, other: Severity): Severity => env === "PRD" ? prd : other;

export function evaluateRules(ls: Landscape, graph: Graph, missing: string[], config: Config): Finding[] {
  const out: Finding[] = [];
  const envs = envMap(ls);
  const known = new Set(envs.keys());
  const prdSids = ls.systems.filter((s) => s.env === "PRD").map((s) => s.sid);
  const uniqPrd = [...new Set(prdSids)];

  for (const m of missing)
    out.push(finding("TG000", "unknown", m, [`input '${m}' was not found in the export folder`],
      [`missing input: ${m}`, "verdict forced to INCOMPLETE"]));

  // TG001 / TG002 — trust/stored-logon reachability into PRD
  const nonPrd = [...new Set(ls.systems.filter((s) => s.env !== "PRD").map((s) => s.sid))];
  for (const sid of nonPrd) {
    for (const prd of uniqPrd) {
      const path = shortestPath(graph, `system:${sid}`, `system:${prd}`, TRUST_EDGES);
      if (!path) continue;
      const chain = path.join(" -> ");
      if (envs.get(sid) === "DEV" || envs.get(sid) === "SBX")
        out.push(finding("TG001", "critical", `${sid}->${prd}`,
          [`${sid} (${envs.get(sid)}) reaches ${prd} (PRD) via trusted/stored-logon RFC`], [chain]));
      if (path.length >= 3) // at least one intermediate system (2+ hops)
        out.push(finding("TG002", "critical", `${sid}->${prd}`,
          [`transitive chain ${chain} (${path.length - 2} intermediate hop(s))`], [chain]));
    }
  }

  // Role grant analysis (TG003, TG004, TG013, TG016)
  const wildcardRfcRoles = new Map<string, string[]>();
  const specificRfcRoles = new Map<string, string[]>();
  const wildcardIcfRoles = new Map<string, string[]>();
  for (const g of ls.agr1251) {
    const ev = `agr1251 ${g.role} ${g.object} ${g.field} low=${g.low} high=${g.high}`;
    if (g.object === "S_RFC" && ((g.field === "RFC_NAME" && g.low === "*") || (g.field === "ACTVT" && g.low === "*"))) {
      if (!wildcardRfcRoles.has(g.role)) wildcardRfcRoles.set(g.role, []);
      wildcardRfcRoles.get(g.role)!.push(ev);
    }
    if (g.object === "S_RFC" && g.field === "RFC_NAME" && g.low && g.low !== "*") {
      if (!specificRfcRoles.has(g.role)) specificRfcRoles.set(g.role, []);
      specificRfcRoles.get(g.role)!.push(ev);
    }
    if (g.object === "S_ICF" && g.low === "*") {
      if (!wildcardIcfRoles.has(g.role)) wildcardIcfRoles.set(g.role, []);
      wildcardIcfRoles.get(g.role)!.push(ev);
    }
  }
  for (const [role, ev] of wildcardRfcRoles)
    out.push(finding("TG003", "high", role, ev, [`role:${role}`, ...ev]));
  for (const [role, ev] of wildcardIcfRoles)
    out.push(finding("TG016", "high", role, ev, [`role:${role}`, ...ev]));

  const userSystems = new Map<string, Set<string>>();
  for (const u of ls.usr02) {
    if (!userSystems.has(u.user)) userSystems.set(u.user, new Set());
    userSystems.get(u.user)!.add(u.sid);
  }
  for (const a of ls.agrUsers) if (a.sid) {
    if (!userSystems.has(a.user)) userSystems.set(a.user, new Set());
    userSystems.get(a.user)!.add(a.sid);
  }
  const reachesPrd = (sid: string): string | null => {
    for (const prd of uniqPrd) {
      if (sid === prd) continue;
      const p = shortestPath(graph, `system:${sid}`, `system:${prd}`, TRUST_EDGES);
      if (p) return p.join(" -> ");
    }
    return null;
  };
  for (const [role, ev] of specificRfcRoles) {
    const holders = ls.agrUsers.filter((a) => a.role === role).map((a) => a.user);
    for (const user of [...new Set(holders)]) {
      for (const sid of userSystems.get(user) ?? []) {
        if (envs.get(sid) === "PRD") continue;
        const chain = reachesPrd(sid);
        if (chain) {
          out.push(finding("TG004", "high", `${user}:${role}:${sid}`,
            [...ev, `user ${user} holds ${role} and exists in ${sid} (${envs.get(sid) ?? "UNKNOWN"})`],
            [`user:${user}`, `role:${role}`, chain]));
          break;
        }
      }
    }
  }
  // TG013 dormant + wildcard
  for (const u of ls.usr02) {
    const roles = ls.agrUsers.filter((a) => a.user === u.user && wildcardRfcRoles.has(a.role)).map((a) => a.role);
    if (!roles.length || u.locked) continue;
    const last = parseSapDate(u.lastLogon);
    const dormant = !last || daysBetween(last, config.referenceDate) > config.dormantDays;
    if (dormant)
      out.push(finding("TG013", "critical", `${u.sid}:${u.user}`,
        [`usr02 ${u.sid}/${u.user} last_logon=${u.lastLogon || "(never)"} (>${config.dormantDays}d before ${config.referenceDate} or never)`,
         `holds wildcard S_RFC role(s): ${roles.join(", ")}`],
        [`user:${u.user}`, ...roles.map((r) => `role:${r}`), "S_RFC wildcard"]));
  }

  // Gateway TG005-TG008 (per system, permit rules only)
  const gwBy = new Map<string, string[]>();
  const pushGw = (rule: string, sid: string, ev: string): void => {
    const k = `${rule}|${sid}`; if (!gwBy.has(k)) gwBy.set(k, []); gwBy.get(k)!.push(ev);
  };
  for (const g of ls.gateway) {
    if (g.action === "D") continue;
    const ev = `gateway ${g.sid} ${g.kind}: ${g.line}`;
    if (g.kind === "reginfo") {
      if (g.params.TP === "*") pushGw("TG005", g.sid, ev);
      if (g.params.HOST === "*" || g.params.ACCESS === "*") pushGw("TG006", g.sid, ev);
    } else {
      if (g.params.USER === "*") pushGw("TG007", g.sid, ev);
      if (g.params.HOST === "*") pushGw("TG008", g.sid, ev);
    }
  }
  for (const [k, ev] of gwBy) {
    const [rule, sid] = k.split("|");
    out.push(finding(rule, sevForEnv(envs.get(sid), "critical", "high"), sid, ev,
      ["external:INTERNET", ...ev, `system:${sid}`]));
  }

  // ICF TG009/TG010
  for (const s of ls.icf) {
    if (!s.active) continue;
    const ev = [`icf.csv ${s.sid} (${envs.get(s.sid) ?? "UNKNOWN"}) ${s.servicePath} active=Y anonymous=${s.anonymous ? "Y" : "N"} auth_required=${s.authRequired ? "Y" : "N"}`];
    if (s.anonymous && envs.get(s.sid) === "PRD")
      out.push(finding("TG009", "critical", `${s.sid}:${s.servicePath}`, ev,
        ["external:INTERNET", `service:${s.sid}:${s.servicePath}`, `system:${s.sid}`]));
    if (!s.authRequired)
      out.push(finding("TG010", sevForEnv(envs.get(s.sid), "high", "medium"), `${s.sid}:${s.servicePath}`, ev,
        ["external:INTERNET", `service:${s.sid}:${s.servicePath}`, `system:${s.sid}`]));
  }

  // RFC TG011/TG012/TG014
  for (const r of ls.rfc) {
    const dest = r.destName || `${r.sourceSid}->${r.targetSid}`;
    const ev = [`rfcdes ${dest}: ${r.sourceSid} (${envs.get(r.sourceSid) ?? "UNKNOWN"}) -> ${r.targetSid} (${envs.get(r.targetSid) ?? "UNKNOWN"}) trusted=${r.trusted ? "Y" : "N"} stored_user=${r.storedUser || "(none)"} user_type=${r.userType || "(blank)"} logon_security=${r.logonSecurity || "(blank)"}`];
    if (r.storedUser && isDialogType(r.userType) && envs.get(r.targetSid) === "PRD")
      out.push(finding("TG011", "critical", dest, ev, [`system:${r.sourceSid}`, dest, `user:${r.storedUser}`, `system:${r.targetSid}`]));
    const sec = r.logonSecurity.trim().toLowerCase();
    if (r.trusted && (!sec || ["none", "no", "n", "off", "disabled"].includes(sec)))
      out.push(finding("TG012", sevForEnv(envs.get(r.targetSid), "critical", "high"), dest, ev,
        [`system:${r.sourceSid}`, dest, `system:${r.targetSid}`]));
    if (!known.has(r.targetSid))
      out.push(finding("TG014", r.trusted || r.storedUser ? "high" : "medium", `${dest}:${r.targetSid}`, ev,
        [`system:${r.sourceSid}`, dest, `external:${r.targetSid}`]));
    if (!known.has(r.sourceSid))
      out.push(finding("TG014", "medium", `${dest}:source:${r.sourceSid}`, ev,
        [`external:${r.sourceSid}`, dest, `system:${r.targetSid}`]));
  }
  // Trust TG014/TG015
  for (const t of ls.trust) {
    const ev = [`trust.csv: ${t.trustingSid} trusts ${t.trustedSid} client=${t.client || "(blank)"} valid=${t.valid ? "Y" : "N"}`];
    if (t.valid && t.client.trim() === "*")
      out.push(finding("TG015", sevForEnv(envs.get(t.trustingSid), "high", "medium"),
        `${t.trustedSid}->${t.trustingSid}`, ev, [`system:${t.trustedSid}`, "trust client=*", `system:${t.trustingSid}`]));
    for (const sid of [t.trustingSid, t.trustedSid])
      if (!known.has(sid))
        out.push(finding("TG014", "medium", `trust:${sid}`, ev, [`external:${sid}`]));
  }

  const filtered = out.filter((f) => !config.excludeRules.includes(f.ruleId));
  const seen = new Map<string, Finding>();
  for (const f of filtered) if (!seen.has(f.fingerprint)) seen.set(f.fingerprint, f);
  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
  return [...seen.values()].sort((a, b) =>
    order[a.severity] - order[b.severity] || a.ruleId.localeCompare(b.ruleId) || a.subject.localeCompare(b.subject));
}

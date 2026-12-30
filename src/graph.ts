import type { BlastRadius, DangerousPath, Env, Graph, GraphEdge, GraphNode, Landscape } from "./types.js";

export const DANGEROUS_EDGES = new Set([
  "trusted-rfc", "stored-logon-rfc", "gateway-register", "gateway-start",
  "icf-anonymous", "icf-no-auth", "service-in-system",
]);
export const TRUST_EDGES = new Set(["trusted-rfc", "stored-logon-rfc"]);

export function envMap(ls: Landscape): Map<string, Env> {
  const m = new Map<string, Env>();
  for (const s of ls.systems) if (!m.has(s.sid)) m.set(s.sid, s.env);
  return m;
}
export const isPermissiveReginfo = (p: Record<string, string>): boolean =>
  p.TP === "*" || p.HOST === "*" || p.ACCESS === "*";
export const isPermissiveSecinfo = (p: Record<string, string>): boolean =>
  p.USER === "*" || p.HOST === "*";

export function buildGraph(ls: Landscape): Graph {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const envs = envMap(ls);
  const addNode = (n: GraphNode): string => { if (!nodes.has(n.id)) nodes.set(n.id, n); return n.id; };
  const addEdge = (from: string, to: string, type: string, label: string, evidence: string): void => {
    const id = `${from}|${to}|${type}|${label}`;
    if (!edges.has(id)) edges.set(id, { id, from, to, type, label, evidence });
  };
  const systemNode = (sid: string): string => {
    if (envs.has(sid)) return addNode({ id: `system:${sid}`, type: "system", label: sid, sid, env: envs.get(sid) });
    return addNode({ id: `external:${sid}`, type: "external", label: sid, sid, env: "UNKNOWN" });
  };
  addNode({ id: "external:INTERNET", type: "external", label: "INTERNET", env: "UNKNOWN" });
  for (const s of ls.systems) {
    addNode({ id: `system:${s.sid}`, type: "system", label: s.sid, sid: s.sid, env: s.env });
    if (s.client) {
      addNode({ id: `client:${s.sid}:${s.client}`, type: "client", label: `${s.sid}/${s.client}`, sid: s.sid, env: s.env });
      addEdge(`system:${s.sid}`, `client:${s.sid}:${s.client}`, "system-has-client", s.client, `systems.csv ${s.sid} client ${s.client}`);
      addEdge(`client:${s.sid}:${s.client}`, `system:${s.sid}`, "client-in-system", s.client, `systems.csv ${s.sid} client ${s.client}`);
    }
  }
  for (const r of ls.rfc) {
    const from = systemNode(r.sourceSid), to = systemNode(r.targetSid);
    const dest = r.destName || `${r.sourceSid}->${r.targetSid}`;
    if (r.trusted) addEdge(from, to, "trusted-rfc", dest,
      `rfcdes ${dest}: ${r.sourceSid} -> ${r.targetSid}${r.targetClient ? "/" + r.targetClient : ""} trusted=Y logon_security=${r.logonSecurity || "(blank)"}`);
    if (r.storedUser) addEdge(from, to, "stored-logon-rfc", dest,
      `rfcdes ${dest}: ${r.sourceSid} -> ${r.targetSid} stored_user=${r.storedUser} user_type=${r.userType || "(blank)"}`);
  }
  for (const t of ls.trust) {
    if (!t.valid) continue;
    // Trusting system accepts logons from the trusted system: movement is trusted -> trusting.
    addEdge(systemNode(t.trustedSid), systemNode(t.trustingSid), "trusted-rfc",
      `trust:${t.trustedSid}->${t.trustingSid}`,
      `trust.csv: ${t.trustingSid} trusts ${t.trustedSid} client=${t.client || "(blank)"} valid=Y`);
  }
  for (const g of ls.gateway) {
    if (g.action === "D") continue; // deny rule grants nothing
    const to = systemNode(g.sid);
    if (g.kind === "reginfo" && isPermissiveReginfo(g.params))
      addEdge("external:INTERNET", to, "gateway-register", g.line, `gateway ${g.sid} reginfo: ${g.line}`);
    if (g.kind === "secinfo" && isPermissiveSecinfo(g.params))
      addEdge("external:INTERNET", to, "gateway-start", g.line, `gateway ${g.sid} secinfo: ${g.line}`);
  }
  for (const s of ls.icf) {
    const svc = addNode({ id: `service:${s.sid}:${s.servicePath}`, type: "service", label: s.servicePath, sid: s.sid, env: envs.get(s.sid) ?? "UNKNOWN" });
    addEdge(svc, systemNode(s.sid), "service-in-system", s.servicePath, `icf.csv ${s.sid} ${s.servicePath}`);
    if (s.active && s.anonymous)
      addEdge("external:INTERNET", svc, "icf-anonymous", s.servicePath, `icf.csv ${s.sid} ${s.servicePath} active=Y anonymous=Y`);
    else if (s.active && !s.authRequired)
      addEdge("external:INTERNET", svc, "icf-no-auth", s.servicePath, `icf.csv ${s.sid} ${s.servicePath} active=Y auth_required=N`);
  }
  for (const u of ls.usr02) {
    const user = addNode({ id: `user:${u.user}`, type: "user", label: u.user, sid: u.sid });
    addEdge(user, systemNode(u.sid), "user-in-system", u.sid,
      `usr02 ${u.sid}/${u.user} type=${u.type || "(blank)"} locked=${u.locked ? "Y" : "N"} last_logon=${u.lastLogon || "(never)"}`);
  }
  for (const a of ls.agrUsers) {
    const user = addNode({ id: `user:${a.user}`, type: "user", label: a.user });
    const role = addNode({ id: `role:${a.role}`, type: "role", label: a.role });
    addEdge(user, role, "user-has-role", a.role, `agr_users ${a.user} -> ${a.role}${a.sid ? " in " + a.sid : ""}`);
    if (a.sid) addEdge(user, systemNode(a.sid), "user-in-system", a.sid, `agr_users ${a.user} in ${a.sid}`);
  }
  for (const g of ls.agr1251) {
    if (g.object !== "S_RFC" && g.object !== "S_ICF") continue;
    const role = addNode({ id: `role:${g.role}`, type: "role", label: g.role });
    const cap = addNode({ id: `service:capability:${g.object}:${g.field}=${g.low}`, type: "service", label: `${g.object} ${g.field}=${g.low}` });
    addEdge(role, cap, "role-grants", `${g.object} ${g.field}=${g.low}${g.high ? ".." + g.high : ""}`,
      `agr1251 ${g.role} ${g.object} ${g.field} low=${g.low} high=${g.high}`);
  }
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...edges.values()].sort((a, b) => a.id.localeCompare(b.id)),
  };
}

function adjacency(graph: Graph, types?: Set<string>): Map<string, GraphEdge[]> {
  const adj = new Map<string, GraphEdge[]>();
  for (const e of graph.edges) {
    if (types && !types.has(e.type)) continue;
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from)!.push(e);
  }
  return adj;
}
/** BFS shortest path (node ids) or null. */
export function shortestPath(graph: Graph, from: string, to: string, types?: Set<string>): string[] | null {
  if (from === to) return [from];
  const adj = adjacency(graph, types);
  const prev = new Map<string, string>([[from, ""]]);
  const queue = [from];
  while (queue.length) {
    const cur = queue.shift()!;
    for (const e of adj.get(cur) ?? []) {
      if (prev.has(e.to)) continue;
      prev.set(e.to, cur);
      if (e.to === to) {
        const path = [to]; let p = cur;
        while (p) { path.unshift(p); p = prev.get(p)!; }
        return path;
      }
      queue.push(e.to);
    }
  }
  return null;
}
export function reachable(graph: Graph, from: string, types?: Set<string>): Set<string> {
  const adj = adjacency(graph, types);
  const seen = new Set([from]); const queue = [from];
  while (queue.length) {
    const cur = queue.shift()!;
    for (const e of adj.get(cur) ?? []) if (!seen.has(e.to)) { seen.add(e.to); queue.push(e.to); }
  }
  return seen;
}
export function resolveNode(graph: Graph, spec: string): string | null {
  const s = spec.trim();
  if (graph.nodes.some((n) => n.id === s)) return s;
  const upper = s.toUpperCase();
  for (const candidate of [`system:${upper}`, `user:${upper}`, `role:${upper}`, `external:${upper}`])
    if (graph.nodes.some((n) => n.id === candidate)) return candidate;
  const m = s.match(/^(user|role|system|external):(.+)$/i);
  if (m) {
    const id = `${m[1].toLowerCase()}:${m[2].toUpperCase()}`;
    if (graph.nodes.some((n) => n.id === id)) return id;
  }
  return null;
}
export function blastRadius(graph: Graph, fromSpec: string): BlastRadius {
  const from = resolveNode(graph, fromSpec);
  if (!from) throw new Error(`node not found: ${fromSpec} (try a SID, user:NAME, role:NAME or a node id)`);
  const reach = reachable(graph, from);
  const byType: Record<string, number> = {};
  const systems: string[] = [];
  let prdReachable = false; let best: string[] | null = null;
  for (const id of reach) {
    const node = graph.nodes.find((n) => n.id === id);
    if (node) byType[node.type] = (byType[node.type] ?? 0) + 1;
    if (node?.type === "system") {
      systems.push(id);
      if (node.env === "PRD" && id !== from) {
        prdReachable = true;
        const p = shortestPath(graph, from, id);
        if (p && (!best || p.length < best.length)) best = p;
      }
    }
  }
  return { from, reachable: [...reach].sort(), systems: systems.sort(), prdReachable, shortestPathToPrd: best, byType };
}
/** Shortest dangerous-edge path from every non-PRD system/external node to each PRD system. */
export function dangerousPathsToPrd(graph: Graph): DangerousPath[] {
  const prd = graph.nodes.filter((n) => n.type === "system" && n.env === "PRD");
  const sources = graph.nodes.filter((n) =>
    (n.type === "system" && n.env !== "PRD") || n.type === "external");
  const out: DangerousPath[] = [];
  for (const src of sources) for (const dst of prd) {
    const path = shortestPath(graph, src.id, dst.id, DANGEROUS_EDGES);
    if (!path || path.length < 2) continue;
    const edgeTypes: string[] = [];
    for (let i = 0; i + 1 < path.length; i++) {
      const e = graph.edges.find((x) => x.from === path[i] && x.to === path[i + 1] && DANGEROUS_EDGES.has(x.type));
      edgeTypes.push(e?.type ?? "?");
    }
    out.push({ from: src.id, to: dst.id, hops: path.length - 1, path, edgeTypes });
  }
  return out.sort((a, b) => a.hops - b.hops || a.from.localeCompare(b.from));
}

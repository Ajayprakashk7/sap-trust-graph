import { anonymiseResult } from "./anonymise.js";
import { validateConfig } from "./config.js";
import { blastRadius, buildGraph, dangerousPathsToPrd } from "./graph.js";
import { loadLandscape } from "./loader.js";
import { evaluateRules } from "./rules.js";
import { VERSION, type AnalysisResult, type BaselineEntry, type Config, type FailOn, type Finding, type SnapshotDiff, type Verdict } from "./types.js";

export interface AnalyzeOptions {
  config?: Partial<Config> & Record<string, unknown>;
  baseline?: BaselineEntry[];
  from?: string;
}
export function verdictFor(findings: Finding[], incomplete: boolean): Verdict {
  if (incomplete) return "INCOMPLETE"; // missing input is never SAFE/CONTAINED
  if (findings.some((f) => f.severity === "critical")) return "EXPOSED";
  if (findings.length > 0) return "CAUTION";
  return "CONTAINED";
}
export function exitCodeFor(verdict: Verdict, failOn: FailOn): number {
  if (failOn === "never") return 0;
  if (verdict === "CONTAINED") return 0;
  if (verdict === "CAUTION") return failOn === "caution" ? 1 : 0;
  if (verdict === "EXPOSED") return failOn === "incomplete" ? 0 : 2;
  return 2; // INCOMPLETE always fails closed unless failOn=never
}
function applyBaseline(findings: Finding[], baseline: BaselineEntry[], referenceDate: string):
  { active: Finding[]; accepted: Finding[] } {
  const active: Finding[] = [], accepted: Finding[] = [];
  for (const f of findings) {
    const entry = baseline.find((b) => b.ruleId === f.ruleId &&
      (b.fingerprint === f.fingerprint || (b.subject !== undefined && b.subject === f.subject)));
    if (entry && f.ruleId !== "TG000") {
      if (entry.expires >= referenceDate) {
        accepted.push({ ...f, status: "accepted", baselineNote: `accepted by ${entry.acceptedBy} until ${entry.expires}: ${entry.reason}` });
        continue;
      }
      active.push({ ...f, baselineNote: `baseline acceptance expired ${entry.expires} (accepted by ${entry.acceptedBy}) — finding re-fired` });
      continue;
    }
    active.push(f);
  }
  return { active, accepted };
}

export function analyzeLandscape(dir: string, options: AnalyzeOptions = {}): AnalysisResult {
  const config = validateConfig(options.config ?? {});
  const loaded = loadLandscape(dir);
  const ls = loaded.landscape;
  const graph = buildGraph(ls);
  const all = evaluateRules(ls, graph, loaded.missingInputs, config);
  const { active, accepted } = applyBaseline(all, options.baseline ?? [], config.referenceDate);
  const incomplete = loaded.missingInputs.length > 0;
  const count = (sev: string): number => active.filter((f) => f.severity === sev).length;
  const paths = dangerousPathsToPrd(graph);
  let result: AnalysisResult = {
    tool: "sap-trust-graph", version: VERSION,
    generatedAt: new Date().toISOString(), referenceDate: config.referenceDate,
    verdict: verdictFor(active, incomplete), incomplete,
    missingInputs: loaded.missingInputs, warnings: loaded.warnings,
    inputs: loaded.inputs,
    summary: {
      systems: new Set(ls.systems.map((s) => s.sid)).size,
      nodes: graph.nodes.length, edges: graph.edges.length, findings: active.length,
      critical: count("critical"), high: count("high"), medium: count("medium"),
      low: count("low"), unknown: count("unknown"), accepted: accepted.length,
      dangerousPathsToPrd: paths.length,
    },
    systems: ls.systems, graph, findings: active, acceptedFindings: accepted,
    dangerousPaths: paths,
    blastRadius: options.from ? blastRadius(graph, options.from) : null,
    anonymised: false,
  };
  if (config.anonymise) result = anonymiseResult(result, ls, config.salt);
  return result;
}

export function diffResults(before: AnalysisResult, after: AnalysisResult): SnapshotDiff {
  const edgeKey = (e: AnalysisResult["graph"]["edges"][number]): string => `${e.from}|${e.to}|${e.type}|${e.label}`;
  const beforeF = new Set(before.findings.map((f) => f.fingerprint));
  const afterF = new Set(after.findings.map((f) => f.fingerprint));
  const beforeE = new Set(before.graph.edges.map(edgeKey));
  const afterE = new Set(after.graph.edges.map(edgeKey));
  const beforeN = new Set(before.graph.nodes.map((n) => n.id));
  const afterN = new Set(after.graph.nodes.map((n) => n.id));
  return {
    verdictBefore: before.verdict, verdictAfter: after.verdict,
    newFindings: after.findings.filter((f) => !beforeF.has(f.fingerprint)),
    removedFindings: before.findings.filter((f) => !afterF.has(f.fingerprint)),
    newEdges: after.graph.edges.filter((e) => !beforeE.has(edgeKey(e))),
    removedEdges: before.graph.edges.filter((e) => !afterE.has(edgeKey(e))),
    newNodes: after.graph.nodes.map((n) => n.id).filter((id) => !beforeN.has(id)),
    removedNodes: before.graph.nodes.map((n) => n.id).filter((id) => !afterN.has(id)),
  };
}
export function diffSnapshots(beforeDir: string, afterDir: string, options: AnalyzeOptions = {}): SnapshotDiff {
  return diffResults(analyzeLandscape(beforeDir, options), analyzeLandscape(afterDir, options));
}

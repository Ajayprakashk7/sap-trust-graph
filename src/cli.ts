#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyzeLandscape, diffResults, exitCodeFor } from "./analyze.js";
import { loadBaselineFile, loadConfigFile, validateConfig } from "./config.js";
import { blastRadius, buildGraph, dangerousPathsToPrd } from "./graph.js";
import { loadLandscape } from "./loader.js";
import { renderDiffMarkdown, renderHtml, renderMarkdown } from "./report.js";
import { RULES } from "./rules.js";
import { VERSION, type AnalysisResult, type Config } from "./types.js";

const HELP = `sap-trust-graph ${VERSION} — offline defensive SAP trust/RFC/gateway/ICF evidence graph.
Never connects to, probes, or exploits any SAP system. Exports in, evidence out.

Usage:
  sap-trust-graph analyze <export-folder> [options]
  sap-trust-graph graph <export-folder> [--from SID|user:NAME|role:NAME]
  sap-trust-graph diff <old-folder|old-report.json> <new-folder|new-report.json> [--out DIR] [--fail-on-new]
  sap-trust-graph rules
  sap-trust-graph validate-config <config.json>
  sap-trust-graph --help | --version

Analyze options:
  --out DIR            write report files to DIR (default: print Markdown to stdout)
  --name NAME          report base name (default: sap-trust-graph-report)
  --format LIST        md,html,json (default: md,html,json when --out, else md)
  --json               print JSON result to stdout
  --anonymise          stable salted-hash anonymisation of SIDs/users/roles/hosts/paths
  --salt TEXT          anonymisation salt
  --from SPEC          blast radius from SID, user:NAME, role:NAME or node id
  --baseline FILE      accepted-risk baseline JSON (expired entries re-fire)
  --write-baseline FILE  write current findings as a baseline template (review before use)
  --config FILE        config JSON (dormantDays, referenceDate, failOn, anonymise, salt, excludeRules)
  --reference-date YYYY-MM-DD
  --fail-on never|caution|exposed|incomplete

Exit codes: 0 CONTAINED (or below --fail-on threshold) · 1 CAUTION · 2 EXPOSED / INCOMPLETE / error.
Missing input => verdict INCOMPLETE, never SAFE.
`;

function parseArgs(argv: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [], flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 0) flags.set(a.slice(2, eq), a.slice(eq + 1));
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) flags.set(a.slice(2), argv[++i]);
      else flags.set(a.slice(2), true);
    } else positional.push(a);
  }
  return { positional, flags };
}
const str = (flags: Map<string, string | true>, k: string): string | undefined =>
  typeof flags.get(k) === "string" ? flags.get(k) as string : undefined;

function configFrom(flags: Map<string, string | true>): Config {
  const base: Record<string, unknown> = str(flags, "config")
    ? { ...loadConfigFile(str(flags, "config")!) } : {};
  if (flags.has("anonymise") || flags.has("anonymize")) base.anonymise = true;
  if (str(flags, "salt")) base.salt = str(flags, "salt");
  if (str(flags, "reference-date")) base.referenceDate = str(flags, "reference-date");
  if (str(flags, "fail-on")) base.failOn = str(flags, "fail-on");
  if (str(flags, "dormant-days")) base.dormantDays = Number(str(flags, "dormant-days"));
  return validateConfig(base);
}
function loadResultOrFolder(path: string, config: Config): AnalysisResult {
  if (existsSync(path) && statSync(path).isFile() && path.endsWith(".json")) {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as AnalysisResult;
    if (parsed.tool !== "sap-trust-graph" || !parsed.graph || !Array.isArray(parsed.findings))
      throw new Error(`${path} is not a sap-trust-graph JSON report`);
    return parsed;
  }
  return analyzeLandscape(path, { config: { ...config } });
}

function main(argv: string[]): number {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0];
  if (!cmd || cmd === "help" || flags.has("help")) { console.log(HELP); return 0; }
  if (cmd === "version" || flags.has("version")) { console.log(VERSION); return 0; }
  if (cmd === "rules") {
    for (const r of RULES) console.log(`${r.id}  ${r.title}\n      Remediation: ${r.remediation}`);
    return 0;
  }
  if (cmd === "validate-config") {
    if (!positional[1]) throw new Error("validate-config needs a config file");
    console.log(JSON.stringify(loadConfigFile(positional[1]), null, 2));
    return 0;
  }
  if (cmd === "analyze") {
    const dir = positional[1];
    if (!dir) throw new Error("analyze needs an export folder");
    const config = configFrom(flags);
    const baseline = str(flags, "baseline") ? loadBaselineFile(str(flags, "baseline")!) : undefined;
    const result = analyzeLandscape(dir, { config: { ...config }, baseline, from: str(flags, "from") });
    if (str(flags, "write-baseline")) {
      const entries = result.findings.filter((f) => f.ruleId !== "TG000").map((f) => ({
        ruleId: f.ruleId, fingerprint: f.fingerprint, subject: f.subject,
        reason: "TODO: justify acceptance", acceptedBy: "TODO",
        expires: config.referenceDate,
      }));
      writeFileSync(str(flags, "write-baseline")!, JSON.stringify({ accepted: entries }, null, 2) + "\n");
    }
    const out = str(flags, "out");
    if (out) {
      mkdirSync(out, { recursive: true });
      const name = str(flags, "name") ?? "sap-trust-graph-report";
      const formats = (str(flags, "format") ?? "md,html,json").split(",").map((s) => s.trim().toLowerCase());
      for (const f of formats) {
        if (f === "md") writeFileSync(join(out, `${name}.md`), renderMarkdown(result));
        else if (f === "html") writeFileSync(join(out, `${name}.html`), renderHtml(result));
        else if (f === "json") writeFileSync(join(out, `${name}.json`), JSON.stringify(result, null, 2) + "\n");
        else throw new Error(`unknown format: ${f} (use md,html,json)`);
      }
      console.log(`${result.verdict} — ${result.summary.findings} finding(s), ${result.summary.dangerousPathsToPrd} dangerous path(s) to PRD. Reports in ${out}/`);
    } else if (flags.has("json")) console.log(JSON.stringify(result, null, 2));
    else console.log(renderMarkdown(result));
    return exitCodeFor(result.verdict, config.failOn);
  }
  if (cmd === "graph") {
    const dir = positional[1];
    if (!dir) throw new Error("graph needs an export folder");
    const loaded = loadLandscape(dir);
    const graph = buildGraph(loaded.landscape);
    const from = str(flags, "from");
    console.log(JSON.stringify({
      missingInputs: loaded.missingInputs, graph,
      dangerousPaths: dangerousPathsToPrd(graph),
      blastRadius: from ? blastRadius(graph, from) : null,
    }, null, 2));
    return loaded.missingInputs.length ? 2 : 0;
  }
  if (cmd === "diff") {
    const [, beforePath, afterPath] = positional;
    if (!beforePath || !afterPath) throw new Error("diff needs <old> <new> (folders or JSON reports)");
    const config = configFrom(flags);
    const diff = diffResults(loadResultOrFolder(beforePath, config), loadResultOrFolder(afterPath, config));
    const out = str(flags, "out");
    if (out) {
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, "sap-trust-graph-diff.md"), renderDiffMarkdown(diff));
      writeFileSync(join(out, "sap-trust-graph-diff.json"), JSON.stringify(diff, null, 2) + "\n");
      console.log(`Verdict ${diff.verdictBefore} -> ${diff.verdictAfter}; ${diff.newFindings.length} new finding(s), ${diff.newEdges.length} new edge(s). Diff in ${out}/`);
    } else if (flags.has("json")) console.log(JSON.stringify(diff, null, 2));
    else console.log(renderDiffMarkdown(diff));
    if (flags.has("fail-on-new") && (diff.newFindings.length || diff.newEdges.length)) return 1;
    return 0;
  }
  throw new Error(`unknown command: ${cmd} (try --help)`);
}
try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 2;
}

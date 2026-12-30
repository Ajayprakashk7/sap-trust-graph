import type { AnalysisResult, Finding, SnapshotDiff } from "./types.js";

const esc = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const mdCell = (s: string): string => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

function findingMd(f: Finding): string {
  return [
    `#### ${f.ruleId} · ${f.severity.toUpperCase()} · ${f.title}`,
    ``,
    `- Subject: \`${f.subject}\` · fingerprint \`${f.fingerprint}\`${f.baselineNote ? ` · ${f.baselineNote}` : ""}`,
    `- Evidence: ${f.evidence.map((e) => `\`${mdCell(e)}\``).join("; ")}`,
    `- Evidence chain: ${f.evidenceChain.join(" → ")}`,
    `- Remediation: ${f.remediation}`,
    ``,
  ].join("\n");
}
export function renderMarkdown(r: AnalysisResult): string {
  const s = r.summary;
  const lines: string[] = [
    `# sap-trust-graph evidence report`,
    ``,
    `**Verdict: ${r.verdict}**${r.incomplete ? ` — missing input(s): ${r.missingInputs.join(", ")}. An incomplete landscape is never SAFE.` : ""}`,
    ``,
    `Generated ${r.generatedAt} · reference date ${r.referenceDate} · tool v${r.version}${r.anonymised ? " · anonymised (stable salted hashes)" : ""}`,
    ``,
    `Offline defensive analysis of exports only. This tool never connects to, probes, or exploits any SAP system.`,
    ``,
    `## Summary`,
    ``,
    `| Metric | Value |`,
    `|---|---|`,
    `| Systems | ${s.systems} |`,
    `| Graph nodes / edges | ${s.nodes} / ${s.edges} |`,
    `| Active findings | ${s.findings} (critical ${s.critical}, high ${s.high}, medium ${s.medium}, low ${s.low}, unknown ${s.unknown}) |`,
    `| Accepted (baseline, unexpired) | ${s.accepted} |`,
    `| Dangerous paths to PRD | ${s.dangerousPathsToPrd} |`,
    ``,
    `## Systems`,
    ``,
    `| SID | Client | Env | Host |`,
    `|---|---|---|---|`,
    ...r.systems.map((x) => `| ${mdCell(x.sid)} | ${mdCell(x.client)} | ${x.env} | ${mdCell(x.host)} |`),
    ``,
    `## Shortest dangerous paths to PRD`,
    ``,
    ...(r.dangerousPaths.length
      ? r.dangerousPaths.map((p) => `- ${p.path.join(" → ")} (${p.hops} hop(s); ${p.edgeTypes.join(", ")})`)
      : ["- None found from the supplied exports."]),
    ``,
  ];
  if (r.blastRadius) {
    const b = r.blastRadius;
    lines.push(`## Blast radius from \`${b.from}\``, ``,
      `- Reachable nodes: ${b.reachable.length} (${Object.entries(b.byType).map(([k, v]) => `${k} ${v}`).join(", ")})`,
      `- Reachable systems: ${b.systems.join(", ") || "none"}`,
      `- PRD reachable: ${b.prdReachable ? "YES" : "no"}${b.shortestPathToPrd ? ` — shortest: ${b.shortestPathToPrd.join(" → ")}` : ""}`,
      ``);
  }
  lines.push(`## Findings`, ``);
  if (r.findings.length) {
    lines.push(`| Rule | Severity | Subject | Title |`, `|---|---|---|---|`,
      ...r.findings.map((f) => `| ${f.ruleId} | ${f.severity} | ${mdCell(f.subject)} | ${mdCell(f.title)} |`), ``);
    for (const f of r.findings) lines.push(findingMd(f));
  } else lines.push(`No active findings from the supplied exports.`, ``);
  if (r.acceptedFindings.length) {
    lines.push(`## Accepted risk (baseline)`, ``);
    for (const f of r.acceptedFindings) lines.push(findingMd(f));
  }
  if (r.warnings.length) lines.push(`## Warnings`, ``, ...r.warnings.map((w) => `- ${w}`), ``);
  lines.push(`## Input evidence (SHA-256)`, ``, `| File | Bytes | Rows | SHA-256 |`, `|---|---|---|---|`,
    ...r.inputs.map((i) => `| ${mdCell(i.name)} | ${i.bytes} | ${i.rows} | \`${i.sha256}\` |`), ``,
    `Verdicts: EXPOSED = critical finding present · CAUTION = non-critical findings · CONTAINED = no findings and complete inputs · INCOMPLETE = missing input, never SAFE.`, ``);
  return lines.join("\n");
}

export function renderHtml(r: AnalysisResult): string {
  const s = r.summary;
  const colour = { EXPOSED: "#b91c1c", CAUTION: "#b45309", CONTAINED: "#15803d", INCOMPLETE: "#6d28d9" }[r.verdict];
  const findingRows = r.findings.map((f) =>
    `<tr><td>${esc(f.ruleId)}</td><td>${esc(f.severity)}</td><td>${esc(f.subject)}</td><td>${esc(f.title)}<br><small>${esc(f.evidenceChain.join(" → "))}</small><br><small>Remediation: ${esc(f.remediation)}</small></td></tr>`).join("\n");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>sap-trust-graph — ${esc(r.verdict)}</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}.verdict{font-size:1.6rem;font-weight:700;color:${colour}}code{background:#f3f4f6;padding:.1rem .3rem}</style></head>
<body><h1>sap-trust-graph evidence report</h1>
<p class="verdict">Verdict: ${esc(r.verdict)}</p>
<p>Generated ${esc(r.generatedAt)} · reference date ${esc(r.referenceDate)}${r.anonymised ? " · anonymised" : ""}. Offline analysis of exports only — never connects to, probes, or exploits any SAP system.</p>
${r.incomplete ? `<p><strong>Missing input(s): ${esc(r.missingInputs.join(", "))}. An incomplete landscape is never SAFE.</strong></p>` : ""}
<h2>Summary</h2><p>Systems ${s.systems} · nodes ${s.nodes} · edges ${s.edges} · findings ${s.findings} (critical ${s.critical}, high ${s.high}, medium ${s.medium}, low ${s.low}, unknown ${s.unknown}) · accepted ${s.accepted} · dangerous paths to PRD ${s.dangerousPathsToPrd}</p>
<h2>Shortest dangerous paths to PRD</h2>
${r.dangerousPaths.length ? `<ul>${r.dangerousPaths.map((p) => `<li>${esc(p.path.join(" → "))} (${p.hops} hop(s))</li>`).join("")}</ul>` : "<p>None found from the supplied exports.</p>"}
${r.blastRadius ? `<h2>Blast radius from ${esc(r.blastRadius.from)}</h2><p>Reachable nodes ${r.blastRadius.reachable.length}; systems ${esc(r.blastRadius.systems.join(", ") || "none")}; PRD reachable: ${r.blastRadius.prdReachable ? "YES" : "no"}${r.blastRadius.shortestPathToPrd ? ` — ${esc(r.blastRadius.shortestPathToPrd.join(" → "))}` : ""}</p>` : ""}
<h2>Findings</h2>
${r.findings.length ? `<table><tr><th>Rule</th><th>Severity</th><th>Subject</th><th>Detail</th></tr>${findingRows}</table>` : "<p>No active findings.</p>"}
<h2>Input evidence (SHA-256)</h2>
<table><tr><th>File</th><th>Bytes</th><th>Rows</th><th>SHA-256</th></tr>
${r.inputs.map((i) => `<tr><td>${esc(i.name)}</td><td>${i.bytes}</td><td>${i.rows}</td><td><code>${esc(i.sha256)}</code></td></tr>`).join("\n")}
</table></body></html>\n`;
}

export function renderDiffMarkdown(d: SnapshotDiff): string {
  const lines = [
    `# sap-trust-graph snapshot diff`, ``,
    `Verdict: **${d.verdictBefore} → ${d.verdictAfter}**`, ``,
    `## New findings (${d.newFindings.length})`, ``,
    ...(d.newFindings.length ? d.newFindings.map((f) => `- ${f.ruleId} ${f.severity} ${f.subject} — ${f.title}`) : ["- none"]),
    ``, `## Removed findings (${d.removedFindings.length})`, ``,
    ...(d.removedFindings.length ? d.removedFindings.map((f) => `- ${f.ruleId} ${f.severity} ${f.subject} — ${f.title}`) : ["- none"]),
    ``, `## New edges (${d.newEdges.length})`, ``,
    ...(d.newEdges.length ? d.newEdges.map((e) => `- ${e.from} → ${e.to} [${e.type}] ${e.label}`) : ["- none"]),
    ``, `## Removed edges (${d.removedEdges.length})`, ``,
    ...(d.removedEdges.length ? d.removedEdges.map((e) => `- ${e.from} → ${e.to} [${e.type}] ${e.label}`) : ["- none"]),
    ``, `New nodes: ${d.newNodes.join(", ") || "none"}`, `Removed nodes: ${d.removedNodes.join(", ") || "none"}`, ``,
  ];
  return lines.join("\n");
}

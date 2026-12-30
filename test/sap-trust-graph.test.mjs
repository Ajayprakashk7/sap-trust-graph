import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  analyzeLandscape, blastRadius, buildGraph, diffSnapshots, exitCodeFor,
  loadLandscape, parseCsv, parseGatewayLine, renderHtml, renderMarkdown,
  shortestPath, validateBaseline, validateConfig, RULES,
} from "../dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dirty = join(root, "examples/dirty");
const clean = join(root, "examples/clean");
const REF = { referenceDate: "2026-12-30" };
const cli = (...args) => spawnSync(process.execPath, [join(root, "dist/cli.js"), ...args], { encoding: "utf8" });
function tempCopy(src = dirty) {
  const dir = mkdtempSync(join(tmpdir(), "stg-"));
  cpSync(src, dir, { recursive: true });
  return dir;
}
const rulesOf = (r) => new Set(r.findings.map((f) => f.ruleId));

// --- verdicts & fixtures ---
test("dirty landscape is EXPOSED with critical paths", () => {
  const r = analyzeLandscape(dirty, { config: REF });
  assert.equal(r.verdict, "EXPOSED");
  assert.ok(r.summary.critical >= 10);
  assert.ok(r.dangerousPaths.length >= 3);
});
test("clean landscape is CONTAINED with zero findings", () => {
  const r = analyzeLandscape(clean, { config: REF });
  assert.equal(r.verdict, "CONTAINED");
  assert.equal(r.findings.length, 0);
  assert.equal(r.dangerousPaths.length, 0);
});
test("every rule TG001-TG016 fires on the dirty fixture", () => {
  const got = rulesOf(analyzeLandscape(dirty, { config: REF }));
  for (let i = 1; i <= 16; i++) assert.ok(got.has(`TG${String(i).padStart(3, "0")}`), `TG${i}`);
});
test("RULES catalogue has TG000-TG016 with remediation", () => {
  assert.equal(RULES.length, 17);
  for (const r of RULES) assert.ok(r.remediation.length > 20);
});
test("findings carry evidence chain, remediation, fingerprint", () => {
  for (const f of analyzeLandscape(dirty, { config: REF }).findings) {
    assert.ok(f.evidence.length && f.evidenceChain.length && f.remediation && f.fingerprint.length === 16);
  }
});
test("input evidence has SHA-256 hashes for all 8 inputs", () => {
  const r = analyzeLandscape(dirty, { config: REF });
  assert.equal(r.inputs.length, 8);
  for (const i of r.inputs) assert.match(i.sha256, /^[0-9a-f]{64}$/);
});

// --- graph / BFS ---
test("BFS shortest path DEV->QAS->PRD", () => {
  const g = buildGraph(loadLandscape(dirty).landscape);
  assert.deepEqual(shortestPath(g, "system:D01", "system:P01"),
    ["system:D01", "system:Q01", "system:P01"]);
});
test("BFS returns null when unreachable (clean DEV to PRD via trust edges)", () => {
  const r = analyzeLandscape(clean, { config: REF, from: "D01" });
  assert.equal(r.blastRadius.prdReachable, false);
});
test("blast radius from SID reaches PRD on dirty", () => {
  const g = buildGraph(loadLandscape(dirty).landscape);
  const b = blastRadius(g, "S01");
  assert.equal(b.prdReachable, true);
  assert.ok(b.systems.includes("system:P01"));
});
test("blast radius from user:NAME follows user->system->PRD and role", () => {
  const g = buildGraph(loadLandscape(dirty).landscape);
  const b = blastRadius(g, "user:DEV_USER");
  assert.equal(b.prdReachable, true);
  assert.ok(b.reachable.includes("role:Z_PRD_RFC"));
  assert.deepEqual(b.shortestPathToPrd, ["user:DEV_USER", "system:D01", "system:Q01", "system:P01"]);
});
test("blast radius unknown node throws", () => {
  const g = buildGraph(loadLandscape(dirty).landscape);
  assert.throws(() => blastRadius(g, "ZZZ"), /not found/);
});
test("graph has all node types and key edge types", () => {
  const g = buildGraph(loadLandscape(dirty).landscape);
  const nt = new Set(g.nodes.map((n) => n.type));
  for (const t of ["system", "client", "user", "role", "service", "external"]) assert.ok(nt.has(t), t);
  const et = new Set(g.edges.map((e) => e.type));
  for (const t of ["trusted-rfc", "stored-logon-rfc", "gateway-register", "gateway-start",
    "icf-anonymous", "role-grants", "user-has-role", "user-in-system"]) assert.ok(et.has(t), t);
});
test("external INTERNET reaches PRD in dirty dangerous paths", () => {
  const r = analyzeLandscape(dirty, { config: REF });
  assert.ok(r.dangerousPaths.some((p) => p.from === "external:INTERNET" && p.to === "system:P01"));
});

// --- individual rules via mutation ---
test("TG001/TG002 disappear when trust+stored paths to PRD are removed", () => {
  const dir = tempCopy();
  writeFileSync(join(dir, "rfcdes.csv"),
    "source_sid,dest_name,target_sid,target_client,trusted,stored_user,user_type,logon_security\nD01,X,Q01,100,N,,,SNC\n");
  writeFileSync(join(dir, "trust.csv"), "trusting_sid,trusted_sid,client,valid\nQ01,D01,100,Y\n");
  const got = rulesOf(analyzeLandscape(dir, { config: REF }));
  assert.ok(!got.has("TG001") && !got.has("TG002") && !got.has("TG011"));
  rmSync(dir, { recursive: true, force: true });
});
test("TG003 fires on ACTVT=* alone", () => {
  const dir = tempCopy(clean);
  writeFileSync(join(dir, "agr1251.csv"), "role,object,field,low,high\nZ_X,S_RFC,ACTVT,*,\n");
  assert.ok(rulesOf(analyzeLandscape(dir, { config: REF })).has("TG003"));
  rmSync(dir, { recursive: true, force: true });
});
test("TG005-TG008 do not fire on deny (D) gateway rules", () => {
  const dir = tempCopy(clean); // clean gateway already contains D TP=* lines
  const got = rulesOf(analyzeLandscape(dir, { config: REF }));
  for (const id of ["TG005", "TG006", "TG007", "TG008"]) assert.ok(!got.has(id));
  rmSync(dir, { recursive: true, force: true });
});
test("gateway txt exports (P01-reginfo.txt) are loaded", () => {
  const dir = tempCopy(clean);
  rmSync(join(dir, "gateway.csv"));
  writeFileSync(join(dir, "P01-reginfo.txt"), "# comment\nP TP=* HOST=app01 ACCESS=app01\nD TP=*\n");
  writeFileSync(join(dir, "P01-secinfo.txt"), "P USER=BASIS HOST=app01\n");
  const r = analyzeLandscape(dir, { config: REF });
  assert.ok(!r.missingInputs.includes("gateway"));
  assert.ok(rulesOf(r).has("TG005"));
  rmSync(dir, { recursive: true, force: true });
});
test("parseGatewayLine parses params and deny action", () => {
  const g = parseGatewayLine("P01", "reginfo", "D TP=* HOST=*");
  assert.equal(g.action, "D"); assert.equal(g.params.TP, "*");
});
test("TG009 requires PRD; TG010 fires on DEV no-auth", () => {
  const got = analyzeLandscape(dirty, { config: REF }).findings;
  assert.ok(got.some((f) => f.ruleId === "TG010" && f.subject.startsWith("D01")));
  assert.ok(!got.some((f) => f.ruleId === "TG009" && f.subject.startsWith("D01")));
});
test("TG013 does not fire for locked dormant user", () => {
  const dir = tempCopy();
  const usr = readFileSync(join(dir, "usr02.csv"), "utf8").replace("DORMANT_USER,DIALOG,N", "DORMANT_USER,DIALOG,Y");
  writeFileSync(join(dir, "usr02.csv"), usr);
  assert.ok(!rulesOf(analyzeLandscape(dir, { config: REF })).has("TG013"));
  rmSync(dir, { recursive: true, force: true });
});
test("TG013 respects dormantDays config", () => {
  const r = analyzeLandscape(dirty, { config: { ...REF, dormantDays: 3650 } });
  assert.ok(!rulesOf(r).has("TG013"));
});
test("TG014 fires for unknown trust system", () => {
  const dir = tempCopy(clean);
  writeFileSync(join(dir, "trust.csv"), "trusting_sid,trusted_sid,client,valid\nP01,Z99,100,Y\n");
  assert.ok(rulesOf(analyzeLandscape(dir, { config: REF })).has("TG014"));
  rmSync(dir, { recursive: true, force: true });
});

// --- missing input / INCOMPLETE ---
test("missing input => INCOMPLETE, TG000, never CONTAINED", () => {
  const dir = tempCopy(clean);
  rmSync(join(dir, "icf.csv"));
  const r = analyzeLandscape(dir, { config: REF });
  assert.equal(r.verdict, "INCOMPLETE");
  assert.deepEqual(r.missingInputs, ["icf"]);
  assert.ok(rulesOf(r).has("TG000"));
  rmSync(dir, { recursive: true, force: true });
});
test("empty folder => INCOMPLETE with all inputs missing", () => {
  const dir = mkdtempSync(join(tmpdir(), "stg-empty-"));
  const r = analyzeLandscape(dir, { config: REF });
  assert.equal(r.verdict, "INCOMPLETE");
  assert.equal(r.missingInputs.length, 8);
  rmSync(dir, { recursive: true, force: true });
});
test("TG000 cannot be excluded via config", () => {
  assert.throws(() => validateConfig({ excludeRules: ["TG000"] }), /cannot be excluded/);
});

// --- CSV / headers / JSON ---
test("CSV parser handles quotes, embedded commas and escaped quotes", () => {
  const rows = parseCsv('a,b\n"hello, ""world""",2\nplain,3\n');
  assert.equal(rows[0].a, 'hello, "world"');
  assert.equal(rows[1].b, "3");
});
test("CSV parser handles semicolon delimiter and CRLF", () => {
  const rows = parseCsv("a;b\r\n1;2\r\n");
  assert.equal(rows[0].b, "2");
});
test("flexible case-insensitive headers and aliases", () => {
  const dir = tempCopy(clean);
  writeFileSync(join(dir, "systems.csv"),
    "System_ID,MANDT,Environment,Hostname\nD01,100,DEV,dev01\nQ01,100,QAS,qas01\nP01,100,PRD,prd01\n");
  assert.equal(analyzeLandscape(dir, { config: REF }).verdict, "CONTAINED");
  rmSync(dir, { recursive: true, force: true });
});
test("JSON inputs are accepted instead of CSV", () => {
  const dir = tempCopy(clean);
  rmSync(join(dir, "systems.csv"));
  writeFileSync(join(dir, "systems.json"), JSON.stringify([
    { sid: "D01", client: "100", env: "DEV", host: "dev01" },
    { sid: "Q01", client: "100", env: "QAS", host: "qas01" },
    { sid: "P01", client: "100", env: "PRD", host: "prd01" },
  ]));
  assert.equal(analyzeLandscape(dir, { config: REF }).verdict, "CONTAINED");
  rmSync(dir, { recursive: true, force: true });
});

// --- anonymiser ---
test("anonymiser leaks no identifiers", () => {
  const r = analyzeLandscape(dirty, { config: { ...REF, anonymise: true } });
  const text = JSON.stringify(r) + renderMarkdown(r) + renderHtml(r);
  for (const leak of ["D01", "Q01", "P01", "S01", "X99", "DORMANT_USER", "DEV_USER",
    "BASIS_USER", "Z_ALL_RFC", "Z_PRD_RFC", "Z_ICF_ALL", "dev01", "prd01",
    "Q01_TO_P01", "SBX_USER", "PRD_DIALOG", "/sap/bc/soap"])
    assert.ok(!text.includes(leak), `leaked ${leak}`);
  assert.equal(r.anonymised, true);
  assert.equal(r.verdict, "EXPOSED");
});
test("anonymiser is stable for same salt, differs for other salt", () => {
  const a = analyzeLandscape(dirty, { config: { ...REF, anonymise: true, salt: "one" } });
  const b = analyzeLandscape(dirty, { config: { ...REF, anonymise: true, salt: "one" } });
  const c = analyzeLandscape(dirty, { config: { ...REF, anonymise: true, salt: "two" } });
  assert.equal(a.systems[0].sid, b.systems[0].sid);
  assert.notEqual(a.systems[0].sid, c.systems[0].sid);
});

// --- baseline ---
test("unexpired baseline suppresses finding; expired re-fires", () => {
  const base = analyzeLandscape(dirty, { config: REF });
  const target = base.findings.find((f) => f.ruleId === "TG003");
  const entry = { ruleId: "TG003", fingerprint: target.fingerprint, reason: "accepted", acceptedBy: "CISO", expires: "2027-06-30" };
  const suppressed = analyzeLandscape(dirty, { config: REF, baseline: [entry] });
  assert.ok(!suppressed.findings.some((f) => f.fingerprint === target.fingerprint));
  assert.equal(suppressed.acceptedFindings.length, 1);
  const expired = analyzeLandscape(dirty, { config: REF, baseline: [{ ...entry, expires: "2026-01-01" }] });
  const refired = expired.findings.find((f) => f.fingerprint === target.fingerprint);
  assert.ok(refired && /expired/.test(refired.baselineNote));
});
test("baseline validation rejects missing reason/expiry", () => {
  assert.throws(() => validateBaseline([{ ruleId: "TG003", subject: "X" }]), /reason|acceptedBy|expires/);
  assert.throws(() => validateBaseline([{ ruleId: "NOPE", subject: "X", reason: "r", acceptedBy: "a", expires: "2027-01-01" }]), /ruleId/);
});

// --- diff ---
test("diff clean->dirty reports new findings and edges", () => {
  const d = diffSnapshots(clean, dirty, { config: REF });
  assert.equal(d.verdictBefore, "CONTAINED");
  assert.equal(d.verdictAfter, "EXPOSED");
  assert.ok(d.newFindings.length >= 16);
  assert.ok(d.newEdges.length > 0);
  assert.equal(d.removedFindings.length, 0);
});
test("diff identical snapshots is empty", () => {
  const d = diffSnapshots(clean, clean, { config: REF });
  assert.equal(d.newFindings.length + d.newEdges.length + d.removedFindings.length, 0);
});

// --- config validation ---
test("config validation rejects bad values and unknown keys", () => {
  assert.throws(() => validateConfig({ dormantDays: -1 }), /dormantDays/);
  assert.throws(() => validateConfig({ referenceDate: "30-12-2026" }), /referenceDate/);
  assert.throws(() => validateConfig({ failOn: "sometimes" }), /failOn/);
  assert.throws(() => validateConfig({ bogus: 1 }), /unknown config key/);
  assert.throws(() => validateConfig({ excludeRules: ["TG999"] }), /unknown rule/);
});
test("exit codes map verdicts 0/1/2 and honour fail-on", () => {
  assert.equal(exitCodeFor("CONTAINED", "caution"), 0);
  assert.equal(exitCodeFor("CAUTION", "caution"), 1);
  assert.equal(exitCodeFor("EXPOSED", "caution"), 2);
  assert.equal(exitCodeFor("INCOMPLETE", "caution"), 2);
  assert.equal(exitCodeFor("EXPOSED", "never"), 0);
  assert.equal(exitCodeFor("CAUTION", "exposed"), 0);
});

// --- CLI ---
test("CLI analyze dirty exits 2, clean exits 0", () => {
  assert.equal(cli("analyze", dirty, "--reference-date", "2026-12-30").status, 2);
  assert.equal(cli("analyze", clean, "--reference-date", "2026-12-30").status, 0);
});
test("CLI analyze --fail-on never exits 0 even when EXPOSED", () => {
  assert.equal(cli("analyze", dirty, "--fail-on", "never").status, 0);
});
test("CLI missing input exits 2 with INCOMPLETE", () => {
  const dir = tempCopy(clean);
  rmSync(join(dir, "trust.csv"));
  const res = cli("analyze", dir);
  assert.equal(res.status, 2);
  assert.match(res.stdout, /INCOMPLETE/);
  rmSync(dir, { recursive: true, force: true });
});
test("CLI --out writes md/html/json reports", () => {
  const out = mkdtempSync(join(tmpdir(), "stg-out-"));
  const res = cli("analyze", dirty, "--out", out, "--name", "r", "--fail-on", "never", "--reference-date", "2026-12-30");
  assert.equal(res.status, 0);
  for (const ext of ["md", "html", "json"]) assert.ok(existsSync(join(out, `r.${ext}`)), ext);
  assert.match(readFileSync(join(out, "r.html"), "utf8"), /EXPOSED/);
  assert.equal(JSON.parse(readFileSync(join(out, "r.json"), "utf8")).verdict, "EXPOSED");
  rmSync(out, { recursive: true, force: true });
});
test("CLI graph --from user:NAME prints blast radius JSON", () => {
  const res = cli("graph", dirty, "--from", "user:DEV_USER");
  assert.equal(res.status, 0);
  assert.equal(JSON.parse(res.stdout).blastRadius.prdReachable, true);
});
test("CLI diff --fail-on-new exits 1 when new findings appear", () => {
  assert.equal(cli("diff", clean, dirty, "--fail-on-new").status, 1);
  assert.equal(cli("diff", clean, clean, "--fail-on-new").status, 0);
});
test("CLI rules and validate-config and bad command", () => {
  assert.match(cli("rules").stdout, /TG016/);
  const dir = mkdtempSync(join(tmpdir(), "stg-cfg-"));
  writeFileSync(join(dir, "c.json"), JSON.stringify({ dormantDays: 90 }));
  assert.equal(cli("validate-config", join(dir, "c.json")).status, 0);
  writeFileSync(join(dir, "c.json"), JSON.stringify({ dormantDays: -5 }));
  assert.equal(cli("validate-config", join(dir, "c.json")).status, 2);
  assert.equal(cli("frobnicate").status, 2);
  rmSync(dir, { recursive: true, force: true });
});
test("CLI CAUTION verdict exits 1", () => {
  const dir = tempCopy(clean);
  writeFileSync(join(dir, "agr1251.csv"), "role,object,field,low,high\nZ_X,S_ICF,ICF_VALUE,*,\n");
  const res = cli("analyze", dir, "--reference-date", "2026-12-30");
  assert.equal(res.status, 1);
  assert.match(res.stdout, /CAUTION/);
  rmSync(dir, { recursive: true, force: true });
});
test("HTML report escapes markup in evidence", () => {
  const dir = tempCopy(clean);
  writeFileSync(join(dir, "icf.csv"),
    'sid,service_path,active,anonymous,auth_required\nP01,"/x<script>alert(1)</script>",Y,Y,N\n');
  const html = renderHtml(analyzeLandscape(dir, { config: REF }));
  assert.ok(!html.includes("<script>alert"));
  assert.ok(html.includes("&lt;script&gt;"));
  rmSync(dir, { recursive: true, force: true });
});

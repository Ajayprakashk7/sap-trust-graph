export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export type Verdict = "EXPOSED" | "CAUTION" | "CONTAINED" | "INCOMPLETE";
export type Env = "DEV" | "QAS" | "PRD" | "SBX" | "UNKNOWN";
export type FailOn = "never" | "caution" | "exposed" | "incomplete";

export interface Config {
  dormantDays: number;
  referenceDate: string; // YYYY-MM-DD
  failOn: FailOn;
  anonymise: boolean;
  salt: string;
  excludeRules: string[];
}
export const DEFAULT_CONFIG: Omit<Config, "referenceDate"> = {
  dormantDays: 180, failOn: "caution", anonymise: false,
  salt: "sap-trust-graph", excludeRules: [],
};

export interface SystemRow { sid: string; client: string; env: Env; host: string; }
export interface RfcRow {
  sourceSid: string; destName: string; targetSid: string; targetClient: string;
  trusted: boolean; storedUser: string; userType: string; logonSecurity: string;
}
export interface TrustRow { trustingSid: string; trustedSid: string; client: string; valid: boolean; }
export interface GatewayLine { sid: string; kind: "reginfo" | "secinfo"; line: string; action: string; params: Record<string, string>; }
export interface IcfRow { sid: string; servicePath: string; active: boolean; anonymous: boolean; authRequired: boolean; }
export interface Agr1251Row { role: string; object: string; field: string; low: string; high: string; }
export interface AgrUserRow { user: string; role: string; sid: string; }
export interface Usr02Row { sid: string; user: string; type: string; locked: boolean; lastLogon: string; }

export interface Landscape {
  systems: SystemRow[]; rfc: RfcRow[]; trust: TrustRow[]; gateway: GatewayLine[];
  icf: IcfRow[]; agr1251: Agr1251Row[]; agrUsers: AgrUserRow[]; usr02: Usr02Row[];
}
export interface InputEvidence { name: string; sha256: string; bytes: number; rows: number; }
export interface LoadedLandscape {
  landscape: Landscape; inputs: InputEvidence[]; missingInputs: string[]; warnings: string[];
}

export type NodeType = "system" | "client" | "user" | "role" | "service" | "external";
export interface GraphNode { id: string; type: NodeType; label: string; sid?: string; env?: Env; }
export interface GraphEdge { id: string; from: string; to: string; type: string; label: string; evidence: string; }
export interface Graph { nodes: GraphNode[]; edges: GraphEdge[]; }

export interface Finding {
  ruleId: string; severity: Severity; title: string; subject: string;
  evidence: string[]; evidenceChain: string[]; remediation: string;
  fingerprint: string; status: "active" | "accepted";
  baselineNote?: string;
}
export interface DangerousPath { from: string; to: string; hops: number; path: string[]; edgeTypes: string[]; }
export interface BlastRadius {
  from: string; reachable: string[]; systems: string[]; prdReachable: boolean;
  shortestPathToPrd: string[] | null; byType: Record<string, number>;
}
export interface BaselineEntry {
  ruleId: string; fingerprint?: string; subject?: string;
  reason: string; acceptedBy: string; expires: string; // YYYY-MM-DD
}
export interface AnalysisResult {
  tool: string; version: string; generatedAt: string; referenceDate: string;
  verdict: Verdict; incomplete: boolean; missingInputs: string[]; warnings: string[];
  inputs: InputEvidence[];
  summary: {
    systems: number; nodes: number; edges: number; findings: number;
    critical: number; high: number; medium: number; low: number; unknown: number;
    accepted: number; dangerousPathsToPrd: number;
  };
  systems: SystemRow[]; graph: Graph; findings: Finding[]; acceptedFindings: Finding[];
  dangerousPaths: DangerousPath[]; blastRadius: BlastRadius | null;
  anonymised: boolean;
}
export interface SnapshotDiff {
  verdictBefore: Verdict; verdictAfter: Verdict;
  newFindings: Finding[]; removedFindings: Finding[];
  newEdges: GraphEdge[]; removedEdges: GraphEdge[];
  newNodes: string[]; removedNodes: string[];
}
export const VERSION = "1.0.0";

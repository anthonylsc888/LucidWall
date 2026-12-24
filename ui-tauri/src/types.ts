export type FirewallMode = "audit" | "interactive" | "bypass";
export type RuleScope = "exact" | "origin";
export type RuleAction = "allow" | "deny";
export type NavPage = "overview" | "flows" | "rules" | "settings";

export interface FirewallRule {
  id: string;
  scope: RuleScope;
  action: RuleAction;
  processName: string;
  sha256: string;
  target: string;
  port: number | null;
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  expiresLabel: string;
}

export interface FlowItem {
  id: string;
  time: string;
  lastSeen: string;
  burstCount: number;
  pid: number;
  processName: string;
  imagePath: string;
  sha256: string;
  signatureLabel: string;
  signatureTrusted: boolean;
  signatureState: "verified" | "unsigned" | "invalid" | "unknown";
  destinationIp: string;
  domain: string | null;
  port: number;
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  action: RuleAction;
  decisionSource: string;
  decisionTimeUs: number;
  riskScore: number;
  riskReasons: string[];
}

export interface EngineStatus {
  mode: FirewallMode;
  rulesCount: number;
  cacheHitRate: number;
  fastPathP95Us: number;
  degraded: boolean;
}

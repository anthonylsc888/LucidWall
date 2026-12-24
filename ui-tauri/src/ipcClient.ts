import type { EngineStatus, FirewallMode, FirewallRule, FlowItem } from "./types";

interface DaemonStatus {
  mode: FirewallMode;
  rules_count: number;
  cache_hit_rate: number;
  fast_path_p95_us: number;
  degraded: boolean;
}

interface DaemonFlowEvent {
  id: string;
  timestamp: string;
  last_seen?: string;
  burst_count?: number;
  pid: number;
  process_name: string;
  image_path: string;
  sha256: string;
  signature:
    | "unsigned"
    | "unknown"
    | { verified: { publisher: string; thumbprint: string } }
    | { invalid: { reason: string } };
  destination_ip: string;
  domain: string | null;
  port: number;
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  decision: {
    action: "allow" | "deny";
    source: string;
    decision_time_ns: number;
  };
  risk: {
    score: number;
    reasons: string[];
  };
}

interface DaemonRule {
  id: string;
  scope: "exact" | "origin";
  action: "allow" | "deny";
  sha256: string;
  target: string;
  port: number | null;
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  expires_at: string | null;
  note: string | null;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
    };
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__?.invoke);
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const invoke = window.__TAURI_INTERNALS__?.invoke;
  if (!invoke) {
    throw new Error("Tauri runtime indisponible");
  }
  return invoke<T>(cmd, args);
}

function parseSignature(sig: DaemonFlowEvent["signature"]): {
  label: string;
  trusted: boolean;
  state: FlowItem["signatureState"];
} {
  if (typeof sig === "object" && sig !== null) {
    if ("verified" in sig) {
      return {
        label: sig.verified.publisher || "Signature vérifiée",
        trusted: true,
        state: "verified",
      };
    }
    if ("invalid" in sig) {
      return {
        label: `Invalide (${sig.invalid.reason})`,
        trusted: false,
        state: "invalid",
      };
    }
  }
  if (sig === "unsigned") {
    return { label: "Non signé", trusted: false, state: "unsigned" };
  }
  return { label: "Inconnue", trusted: false, state: "unknown" };
}

export async function fetchDaemonStatus(): Promise<EngineStatus> {
  const raw = await tauriInvoke<DaemonStatus>("lw_get_status");
  return {
    mode: raw.mode,
    rulesCount: raw.rules_count,
    cacheHitRate: raw.cache_hit_rate,
    fastPathP95Us: raw.fast_path_p95_us,
    degraded: raw.degraded,
  };
}

export async function setDaemonMode(mode: FirewallMode, reason = "ui_switch"): Promise<void> {
  await tauriInvoke("lw_set_mode", { mode, reason });
}

export async function fetchDaemonFlows(limit = 150): Promise<FlowItem[]> {
  const raw = await tauriInvoke<DaemonFlowEvent[]>("lw_list_flows", { limit });
  return raw.map((f) => {
    const sig = parseSignature(f.signature);
    const ts = new Date(f.timestamp);
    const ls = f.last_seen ? new Date(f.last_seen) : ts;
    return {
      id: f.id,
      time: ts.toLocaleTimeString("fr-FR"),
      lastSeen: ls.toLocaleTimeString("fr-FR"),
      burstCount: f.burst_count ?? 1,
      pid: f.pid,
      processName: f.process_name,
      imagePath: f.image_path,
      sha256: f.sha256,
      signatureLabel: sig.label,
      signatureTrusted: sig.trusted,
      signatureState: sig.state,
      destinationIp: f.destination_ip,
      domain: f.domain,
      port: f.port,
      protocol: f.protocol,
      action: f.decision.action,
      decisionSource: f.decision.source,
      decisionTimeUs: Math.round((f.decision.decision_time_ns / 1000) * 10) / 10,
      riskScore: f.risk.score,
      riskReasons: f.risk.reasons,
    };
  });
}

export async function fetchDaemonRules(): Promise<FirewallRule[]> {
  const raw = await tauriInvoke<DaemonRule[]>("lw_list_rules");
  return raw.map((r) => ({
    id: r.id,
    scope: r.scope,
    action: r.action,
    processName: r.note ? r.note.split(" (")[0] : "Règle binaire",
    sha256: r.sha256,
    target: r.target,
    port: r.port,
    protocol: r.protocol,
    expiresLabel: r.expires_at ? new Date(r.expires_at).toLocaleString("fr-FR") : "Permanente",
  }));
}

export async function upsertDaemonRule(rule: {
  id: string;
  scope: "exact" | "origin";
  action: "allow" | "deny";
  sha256: string;
  signer_thumbprint: string | null;
  target: string;
  port: number | null;
  protocol: "TCP" | "UDP" | "ICMP" | "ANY";
  created_at: string;
  expires_at: string | null;
  note: string | null;
}): Promise<void> {
  await tauriInvoke("lw_upsert_rule", { rule });
}

export async function deleteDaemonRule(ruleId: string): Promise<void> {
  await tauriInvoke("lw_delete_rule", { ruleId });
}

const iconCache = new Map<string, string | null>();

export async function fetchAppIcon(path: string): Promise<string | null> {
  if (!isTauriRuntime() || !path || path.startsWith("<")) {
    return null;
  }
  const key = path.toLowerCase();
  if (iconCache.has(key)) {
    return iconCache.get(key) ?? null;
  }
  try {
    const dataUrl = await tauriInvoke<string | null>("lw_get_app_icon", { path });
    iconCache.set(key, dataUrl);
    return dataUrl;
  } catch {
    iconCache.set(key, null);
    return null;
  }
}

export async function fetchAutostart(): Promise<boolean> {
  if (!isTauriRuntime()) {
    return window.localStorage.getItem("lucidwall_dev_autostart") === "1";
  }
  return tauriInvoke<boolean>("lw_get_autostart");
}

export async function setAutostart(enabled: boolean): Promise<boolean> {
  if (!isTauriRuntime()) {
    window.localStorage.setItem("lucidwall_dev_autostart", enabled ? "1" : "0");
    return enabled;
  }
  return tauriInvoke<boolean>("lw_set_autostart", { enabled });
}

export async function showAlertPopup(): Promise<void> {
  if (!isTauriRuntime()) return;
  await tauriInvoke("lw_show_alert_popup");
}

export async function hideAlertPopup(): Promise<void> {
  if (!isTauriRuntime()) return;
  await tauriInvoke("lw_hide_alert_popup");
}

export async function openMainWindow(): Promise<void> {
  if (!isTauriRuntime()) return;
  await tauriInvoke("lw_open_main");
}

export async function enableWfpService(): Promise<string> {
  if (!isTauriRuntime()) {
    return "Disponible dans l’application desktop installée.";
  }
  return tauriInvoke<string>("lw_enable_wfp_service");
}

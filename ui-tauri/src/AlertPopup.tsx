import { useEffect, useState } from "react";
import { DEMO_FLOWS } from "./demoData";
import {
  fetchAppIcon,
  fetchDaemonFlows,
  hideAlertPopup,
  isTauriRuntime,
  openMainWindow,
  upsertDaemonRule,
} from "./ipcClient";
import type { FlowItem } from "./types";

function PopupAppIcon({
  path,
  name,
  risky,
}: {
  path?: string;
  name: string;
  risky: boolean;
}) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    if (!path || !isTauriRuntime() || path.startsWith("<")) return;
    let active = true;
    void fetchAppIcon(path).then((u) => {
      if (active) setSrc(u);
    });
    return () => {
      active = false;
    };
  }, [path]);

  return (
    <div className={`app-avatar ${risky ? "risky" : ""}`}>
      {src ? (
        <img src={src} alt={name} />
      ) : (
        <svg
          width="19"
          height="19"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <rect x="3" y="4" width="18" height="16" rx="3" />
          <line x1="3" y1="9" x2="21" y2="9" />
          <circle cx="6.5" cy="6.5" r="0.8" fill="currentColor" />
          <circle cx="9.5" cy="6.5" r="0.8" fill="currentColor" />
        </svg>
      )}
    </div>
  );
}

/**
 * Fenêtre popup de notification custom LucidWall (bas-droite, style LucidUI).
 * Prévisualisable en live dans le navigateur sur `http://localhost:1420/?popup=alert`.
 */
export function AlertPopup() {
  const inTauri = isTauriRuntime();
  const [alerts, setAlerts] = useState<FlowItem[]>(inTauri ? [] : [DEMO_FLOWS[0]]);
  const [handledIds, setHandledIds] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    document.body.style.background = "transparent";
    document.documentElement.style.background = "transparent";
    const root = document.getElementById("root");
    if (root) root.style.background = "transparent";
    if (!inTauri) return;

    const poll = async () => {
      try {
        const flows = await fetchDaemonFlows(50);
        const pending = flows.filter(
          (f) =>
            !f.processName.startsWith("<pid:") &&
            f.decisionSource !== "explicit_allow" &&
            f.decisionSource !== "origin_allow" &&
            f.decisionSource !== "strict_os_allow" &&
            f.decisionSource !== "loopback_self_exclude" &&
            (f.decisionSource === "cache_miss_prompt" || f.riskScore >= 35)
        );
        setAlerts(pending);
      } catch {
        // Ignore transient offline polls in popup
      }
    };

    void poll();
    const timer = window.setInterval(() => void poll(), 2000);
    return () => window.clearInterval(timer);
  }, [inTauri]);

  const current = alerts.find((a) => !handledIds.has(a.id)) ?? null;

  const decide = async (action: "allow" | "deny", scope: "exact" | "origin") => {
    if (!current) return;
    setHandledIds((prev) => new Set(prev).add(current.id));
    if (inTauri) {
      await upsertDaemonRule({
        id: crypto.randomUUID(),
        scope,
        action,
        sha256: current.sha256,
        signer_thumbprint: null,
        target: scope === "origin" ? "*" : current.destinationIp,
        port: scope === "origin" ? null : current.port,
        protocol: scope === "origin" ? "ANY" : current.protocol,
        created_at: new Date().toISOString(),
        expires_at: null,
        note: `${current.processName} (${current.domain ?? current.destinationIp})`,
      });
      await hideAlertPopup();
    }
  };

  if (!current) {
    return null;
  }

  const remaining = alerts.filter((a) => !handledIds.has(a.id)).length;

  return (
    <div className="popup-shell">
      <div className="popup-card">
        <div className="popup-head">
          <div className="popup-brand">
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.1"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            <span>LucidWall</span>
            {remaining > 1 && <span className="pill neutral">+{remaining - 1}</span>}
          </div>
          <button
            type="button"
            className="popup-close"
            onClick={() => void hideAlertPopup()}
            aria-label="Fermer"
          >
            ×
          </button>
        </div>

        <div className="popup-body">
          <PopupAppIcon
            path={current.imagePath}
            name={current.processName}
            risky={current.riskScore >= 70}
          />
          <div style={{ minWidth: 0 }}>
            <div className="app-title" style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <span>{current.processName}</span>
              <span className={`pill ${current.riskScore >= 70 ? "danger" : "warn"}`}>
                {current.riskScore >= 70 ? "Risque élevé" : "À vérifier"}
              </span>
            </div>
            <div className="app-sub" style={{ marginTop: 2 }}>
              Veut joindre <strong>{current.domain ?? current.destinationIp}</strong> (port{" "}
              {current.port})
            </div>
          </div>
        </div>

        <div className="popup-actions">
          <button
            type="button"
            className="btn primary"
            onClick={() => void decide("allow", "exact")}
          >
            Autoriser
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => void decide("allow", "origin")}
          >
            Toute l’app
          </button>
          <button
            type="button"
            className="btn danger"
            onClick={() => void decide("deny", "exact")}
          >
            Bloquer
          </button>
          <button
            type="button"
            className="btn ghost"
            onClick={() => void openMainWindow()}
          >
            Détails
          </button>
        </div>
      </div>
    </div>
  );
}

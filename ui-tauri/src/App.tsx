import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./components/ui/Dialog";
import { Select } from "./components/ui/Select";
import { Skeleton } from "./components/ui/Skeleton";
import { Switch } from "./components/ui/Switch";
import { DEMO_FLOWS, DEMO_RULES, DEMO_STATUS } from "./demoData";
import { PageScrollbar } from "./PageScrollbar";
import {
  deleteDaemonRule,
  enableWfpService,
  fetchAppIcon,
  fetchAutostart,
  fetchDaemonFlows,
  fetchDaemonRules,
  fetchDaemonStatus,
  isTauriRuntime,
  setAutostart,
  setDaemonMode,
  showAlertPopup,
  upsertDaemonRule,
} from "./ipcClient";
import type { EngineStatus, FirewallMode, FirewallRule, FlowItem, NavPage } from "./types";

const MODE_COPY: Record<FirewallMode, { title: string; desc: string; label: string }> = {
  audit: {
    label: "Observer",
    title: "Observation active",
    desc: "LucidWall surveille vos connexions sans rien bloquer. Idéal pour cartographier vos applications.",
  },
  interactive: {
    label: "Protéger",
    title: "Protection active",
    desc: "Les connexions inconnues sont mises en attente ou filtrées selon vos règles enregistrées.",
  },
  bypass: {
    label: "Pause",
    title: "Pare-feu en pause (Kill-Switch)",
    desc: "Tout le trafic passe librement. Réactivez Observer ou Protéger dès que vous êtes prêt.",
  },
};

const SOURCE_LABELS: Record<string, string> = {
  explicit_deny: "Règle bloquante exacte",
  explicit_allow: "Règle autorisée exacte",
  origin_allow: "Application autorisée",
  strict_os_allow: "Système Windows vérifié",
  loopback_self_exclude: "Boucle locale exclue",
  fail_open_mode: "Mode Observation / Pause",
  cache_miss_prompt: "En attente de décision",
};

function riskPill(score: number): { cls: string; text: string } {
  if (score >= 70) return { cls: "danger", text: `Risque élevé (${score})` };
  if (score >= 35) return { cls: "warn", text: `À vérifier (${score})` };
  return { cls: "ok", text: "Fiable" };
}

const AppIcon = memo(function AppIcon({
  path,
  name,
  risky = false,
}: {
  path?: string;
  name: string;
  risky?: boolean;
}) {
  const [src, setSrc] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(() => Boolean(path && isTauriRuntime() && !path.startsWith("<")));

  useEffect(() => {
    if (!path || !isTauriRuntime() || path.startsWith("<")) {
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    void fetchAppIcon(path).then((url) => {
      if (active) {
        setSrc(url);
        setLoading(false);
      }
    });
    return () => {
      active = false;
    };
  }, [path]);

  if (loading) {
    return <Skeleton width={40} height={40} style={{ borderRadius: 12, flexShrink: 0 }} />;
  }

  return (
    <div className={`app-avatar ${risky ? "risky" : ""}`} title={name}>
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
          aria-hidden="true"
        >
          <rect x="3" y="4" width="18" height="16" rx="3" />
          <line x1="3" y1="9" x2="21" y2="9" />
          <circle cx="6.5" cy="6.5" r="0.8" fill="currentColor" />
          <circle cx="9.5" cy="6.5" r="0.8" fill="currentColor" />
        </svg>
      )}
    </div>
  );
});

export function App() {
  const inTauri = useMemo(() => isTauriRuntime(), []);
  const [devSource, setDevSource] = useState<"demo" | "real">("demo");
  const isRealMode = inTauri || devSource === "real";

  const [page, setPage] = useState<NavPage>("overview");
  const [connected, setConnected] = useState(false);
  const [initialLoading, setInitialLoading] = useState(inTauri);
  const [status, setStatus] = useState<EngineStatus>(() => {
    if (inTauri) {
      return { mode: "audit", rulesCount: 0, cacheHitRate: 0, fastPathP95Us: 0, degraded: false };
    }
    const saved = window.localStorage.getItem("lucidwall_dev_mode");
    const mode: FirewallMode =
      saved === "interactive" || saved === "bypass" || saved === "audit" ? saved : DEMO_STATUS.mode;
    return { ...DEMO_STATUS, mode };
  });
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<{
    version: string;
    body: string;
    install: () => Promise<void>;
  } | null>(null);
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [wfpMsg, setWfpMsg] = useState<string | null>(null);
  const [flows, setFlows] = useState<FlowItem[]>(inTauri ? [] : DEMO_FLOWS);
  const [rules, setRules] = useState<FirewallRule[]>(inTauri ? [] : DEMO_RULES);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());

  const handleDevSourceChange = (next: "demo" | "real") => {
    setDevSource(next);
    setDismissedIds(new Set());
    setExpandedFlowId(null);
      if (next === "real") {
      setConnected(false);
      setInitialLoading(false);
      setStatus({ mode: "audit", rulesCount: 0, cacheHitRate: 0, fastPathP95Us: 0, degraded: false });
      setFlows([]);
      setRules([]);
    } else {
      setInitialLoading(false);
      const saved = window.localStorage.getItem("lucidwall_dev_mode");
      const mode: FirewallMode =
        saved === "interactive" || saved === "bypass" || saved === "audit" ? saved : DEMO_STATUS.mode;
      setStatus({ ...DEMO_STATUS, mode });
      setFlows(DEMO_FLOWS);
      setRules(DEMO_RULES);
    }
  };

  const [showTech, setShowTech] = useState(false);
  const [expandedFlowId, setExpandedFlowId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [flowFilter, setFlowFilter] = useState<"all" | "allow" | "deny" | "risk">("all");
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const lastSnapshotRef = useRef<{ status: string; flows: string; rules: string }>({
    status: "",
    flows: "",
    rules: "",
  });

  // Dans Tauri : ZERO donnée simulée, uniquement du polling live vers core-daemon.
  // - Pause automatique quand la fenêtre est masquée (`document.hidden`)
  // - Skip des re-renders si le snapshot n'a pas changé
  useEffect(() => {
    if (!inTauri) return;
    let cancelled = false;

    const sync = async () => {
      if (document.hidden) return;
      try {
        const [liveStatus, liveFlows, liveRules] = await Promise.all([
          fetchDaemonStatus(),
          fetchDaemonFlows(150),
          fetchDaemonRules(),
        ]);
        if (cancelled) return;
        setConnected(true);
        setInitialLoading(false);

        const sKey = `${liveStatus.mode}|${liveStatus.rulesCount}|${liveStatus.cacheHitRate}|${liveStatus.fastPathP95Us}|${liveStatus.degraded}`;
        if (sKey !== lastSnapshotRef.current.status) {
          lastSnapshotRef.current.status = sKey;
          setStatus(liveStatus);
        }

        const fKey = liveFlows
          .map(
            (f) =>
              `${f.id}:${f.burstCount}:${f.action}:${f.decisionSource}:${f.riskScore}:${f.domain ?? ""}`
          )
          .join(",");
        if (fKey !== lastSnapshotRef.current.flows) {
          lastSnapshotRef.current.flows = fKey;
          setFlows(liveFlows);
        }

        const rKey = liveRules
          .map((r) => `${r.id}:${r.action}:${r.scope}:${r.target}`)
          .join(",");
        if (rKey !== lastSnapshotRef.current.rules) {
          lastSnapshotRef.current.rules = rKey;
          setRules(liveRules);
        }
      } catch {
        if (!cancelled) {
          setConnected(false);
          setInitialLoading(false);
        }
      }
    };

    const onVisibility = () => {
      if (!document.hidden) void sync();
    };

    void sync();
    const timer = window.setInterval(() => void sync(), 2000);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [inTauri]);

  const pendingItems = useMemo(
    () =>
      flows.filter(
        (f) =>
          !dismissedIds.has(f.id) &&
          !f.processName.startsWith("<pid:") &&
          f.decisionSource !== "explicit_allow" &&
          f.decisionSource !== "origin_allow" &&
          f.decisionSource !== "strict_os_allow" &&
          f.decisionSource !== "loopback_self_exclude" &&
          (f.decisionSource === "cache_miss_prompt" || f.riskScore >= 35)
      ),
    [flows, dismissedIds]
  );

  const pathBySha = useMemo(() => {
    const map = new Map<string, string>();
    for (const f of flows) {
      if (f.sha256 && f.sha256 !== "unknown" && !f.imagePath.startsWith("<")) {
        map.set(f.sha256, f.imagePath);
      }
    }
    return map;
  }, [flows]);

  const alertedIdsRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    if (!inTauri || pendingItems.length === 0) return;
    let hasNew = false;
    for (const item of pendingItems) {
      if (!alertedIdsRef.current.has(item.id)) {
        alertedIdsRef.current.add(item.id);
        hasNew = true;
      }
    }
    if (hasNew) {
      void showAlertPopup();
    }
  }, [inTauri, pendingItems]);

  const uniqueAppsCount = useMemo(() => new Set(flows.map((f) => f.processName)).size, [flows]);

  const filteredFlows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return flows.filter((f) => {
      if (flowFilter === "allow" && f.action !== "allow") return false;
      if (flowFilter === "deny" && f.action !== "deny") return false;
      if (flowFilter === "risk" && f.riskScore < 35) return false;
      if (!q) return true;
      return (
        f.processName.toLowerCase().includes(q) ||
        f.destinationIp.toLowerCase().includes(q) ||
        (f.domain ?? "").toLowerCase().includes(q) ||
        f.sha256.toLowerCase().includes(q)
      );
    });
  }, [flows, flowFilter, search]);

  useEffect(() => {
    void fetchAutostart().then(setAutostartEnabled);
  }, [inTauri]);

  const handleModeChange = (next: FirewallMode) => {
    setStatus((prev) => ({ ...prev, mode: next }));
    if (inTauri) {
      void setDaemonMode(next);
    } else {
      window.localStorage.setItem("lucidwall_dev_mode", next);
    }
  };

  const handleAutostartChange = (enabled: boolean) => {
    setAutostartEnabled(enabled);
    void setAutostart(enabled).then(setAutostartEnabled);
  };

  const runUpdateCheck = useCallback(
    async (manual: boolean) => {
      if (!inTauri) {
        if (manual) setUpdateMsg("Disponible dans l’application desktop installée.");
        return;
      }
      if (manual) {
        setCheckingUpdate(true);
        setUpdateMsg(null);
      }
      try {
        const { check } = await import("@tauri-apps/plugin-updater");
        const update = await check();
        if (update) {
          setAvailableUpdate({
            version: update.version,
            body:
              update.body?.trim() ||
              "Une nouvelle version de LucidWall est prête à être installée.",
            install: () => update.downloadAndInstall(),
          });
          setUpdateDialogOpen(true);
          if (manual) setUpdateMsg(`Mise à jour ${update.version} disponible.`);
        } else if (manual) {
          setUpdateMsg("Vous êtes déjà sur la dernière version.");
        }
      } catch (err) {
        if (manual) {
          setUpdateMsg(
            err instanceof Error ? err.message : "Impossible de vérifier les mises à jour."
          );
        }
      } finally {
        if (manual) setCheckingUpdate(false);
      }
    },
    [inTauri]
  );

  // Vérification automatique discrète au lancement (Tauri uniquement)
  useEffect(() => {
    if (!inTauri) return;
    const t = window.setTimeout(() => void runUpdateCheck(false), 3500);
    return () => window.clearTimeout(t);
  }, [inTauri, runUpdateCheck]);

  const handleCheckUpdate = () => void runUpdateCheck(true);

  const handleInstallUpdate = async () => {
    if (!availableUpdate) return;
    setInstallingUpdate(true);
    try {
      await availableUpdate.install();
      setUpdateMsg(`Mise à jour ${availableUpdate.version} installée. Redémarrez LucidWall.`);
      setUpdateDialogOpen(false);
    } catch (err) {
      setUpdateMsg(
        err instanceof Error ? err.message : "Échec de l’installation de la mise à jour."
      );
      setUpdateDialogOpen(false);
    } finally {
      setInstallingUpdate(false);
    }
  };

  const applyDecision = useCallback((
    flow: FlowItem,
    action: "allow" | "deny",
    scope: "once" | "exact" | "origin"
  ) => {
    setDismissedIds((prev) => {
      const next = new Set(prev);
      next.add(flow.id);
      return next;
    });

    if (scope === "once") return;

    const ruleId = crypto.randomUUID();
    const target = scope === "origin" ? "*" : flow.destinationIp;
    const protocol = scope === "origin" ? "ANY" : flow.protocol;
    const port = scope === "origin" ? null : flow.port;

    setRules((prev) => [
      {
        id: ruleId,
        scope,
        action,
        processName: flow.processName,
        sha256: flow.sha256,
        target,
        port,
        protocol,
        expiresLabel: "Permanente",
      },
      ...prev,
    ]);

    setFlows((prev) =>
      prev.map((f) => {
        const matches =
          scope === "origin"
            ? f.sha256 === flow.sha256
            : f.id === flow.id ||
              (f.sha256 === flow.sha256 &&
                f.destinationIp === flow.destinationIp &&
                f.port === flow.port);
        if (!matches) return f;
        return {
          ...f,
          action,
          decisionSource: scope === "origin" ? "origin_allow" : `explicit_${action}`,
        };
      })
    );

    if (inTauri) {
      void upsertDaemonRule({
        id: ruleId,
        scope,
        action,
        sha256: flow.sha256,
        signer_thumbprint: null,
        target,
        port,
        protocol,
        created_at: new Date().toISOString(),
        expires_at: null,
        note: `${flow.processName} (${flow.domain ?? flow.destinationIp})`,
      });
    }
  }, [inTauri]);

  const handleDeleteRule = (ruleId: string) => {
    setRules((prev) => prev.filter((r) => r.id !== ruleId));
    if (inTauri) {
      void deleteDaemonRule(ruleId);
    }
  };

  const copyHash = useCallback((hash: string) => {
    void navigator.clipboard?.writeText(hash);
    setCopiedHash(hash);
    window.setTimeout(() => setCopiedHash(null), 1500);
  }, []);

  const modeInfo = MODE_COPY[status.mode];

  return (
    <div className="app-shell">
      <div className="ambient-glow" aria-hidden="true" />
      <div className="bottom-ambient-glow" aria-hidden="true" />
      <PageScrollbar />

      {/* Minimal 64px LucidUI Sidebar */}
      <aside className="sidebar" aria-label="Navigation principale">
        <div className="sidebar-group">
          <div className={`brand-mark ${status.mode}`} title="LucidWall">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </div>

          <button
            type="button"
            className={`nav-btn ${page === "overview" ? "is-active" : ""}`}
            onClick={() => setPage("overview")}
            title="Aperçu"
            aria-label="Aperçu"
          >
            <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="3" width="7" height="7" rx="2" />
              <rect x="14" y="3" width="7" height="7" rx="2" />
              <rect x="3" y="14" width="7" height="7" rx="2" />
              <rect x="14" y="14" width="7" height="7" rx="2" />
            </svg>
            {pendingItems.length > 0 && <span className="nav-badge">{pendingItems.length}</span>}
          </button>

          <button
            type="button"
            className={`nav-btn ${page === "flows" ? "is-active" : ""}`}
            onClick={() => setPage("flows")}
            title="Connexions"
            aria-label="Connexions"
          >
            <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
            </svg>
          </button>

          <button
            type="button"
            className={`nav-btn ${page === "rules" ? "is-active" : ""}`}
            onClick={() => setPage("rules")}
            title="Règles"
            aria-label="Règles"
          >
            <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <line x1="8" y1="6" x2="21" y2="6" />
              <line x1="8" y1="12" x2="21" y2="12" />
              <line x1="8" y1="18" x2="21" y2="18" />
              <circle cx="4" cy="6" r="1.2" fill="currentColor" />
              <circle cx="4" cy="12" r="1.2" fill="currentColor" />
              <circle cx="4" cy="18" r="1.2" fill="currentColor" />
            </svg>
          </button>

          <button
            type="button"
            className={`nav-btn ${page === "settings" ? "is-active" : ""}`}
            onClick={() => setPage("settings")}
            title="Réglages"
            aria-label="Réglages"
          >
            <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </button>
        </div>

        {!isRealMode && (
          <div className="sidebar-group" title="Mode démo navigateur">
            <span className="status-dot demo" />
          </div>
        )}
      </aside>

      {/* Main Content */}
      <main className="main">
        <header className="page-header">
          <div>
            <h1 className="page-title">
              {page === "overview" && "LucidWall"}
              {page === "flows" && "Connexions"}
              {page === "rules" && "Règles enregistrées"}
              {page === "settings" && "Sécurité & Réglages"}
            </h1>
            <p className="page-subtitle">
              {page === "overview" && "Voyez en un coup d’œil ce qui accède à Internet sur votre PC."}
              {page === "flows" && "Cliquez sur une connexion pour afficher les détails techniques."}
              {page === "rules" && "Chaque règle précise clairement son application et sa portée."}
              {page === "settings" && "Contrôles de secours et état du moteur local."}
            </p>
          </div>
          {!inTauri && (
            <Select
              className="env-select-wrap"
              size="sm"
              value={devSource}
              onChange={(v) => handleDevSourceChange(v as "demo" | "real")}
              options={[
                { value: "demo", label: "Démo (navigateur)" },
                { value: "real", label: "Réel (hors ligne)" },
              ]}
            />
          )}
        </header>

        {/* ========== OVERVIEW ========== */}
        {page === "overview" && (
          <>
            <section className="glass-card hero-card">
              <div className="hero-left">
                <div className={`hero-orb ${status.mode}`}>
                  <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  </svg>
                </div>
                <div>
                  <h2 className="hero-heading">{modeInfo.title}</h2>
                  <p className="hero-desc">{modeInfo.desc}</p>
                </div>
              </div>

              <div className="segmented" role="group" aria-label="Mode du pare-feu">
                {(["audit", "interactive", "bypass"] as FirewallMode[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={`seg-btn ${m} ${status.mode === m ? "active" : ""}`}
                    onClick={() => handleModeChange(m)}
                  >
                    {MODE_COPY[m].label}
                  </button>
                ))}
              </div>
            </section>

            <section className="stats-grid">
              <div className="glass-card stat-card">
                <div className="stat-label">Applications vues</div>
                {initialLoading ? (
                  <>
                    <Skeleton width={56} height={30} style={{ marginTop: 8 }} />
                    <Skeleton width={120} height={14} style={{ marginTop: 8 }} />
                  </>
                ) : (
                  <>
                    <div className="stat-value">{uniqueAppsCount}</div>
                    <div className="stat-foot">{flows.length} connexion(s) suivies</div>
                  </>
                )}
              </div>
              <div className="glass-card stat-card">
                <div className="stat-label">À vérifier</div>
                {initialLoading ? (
                  <>
                    <Skeleton width={48} height={30} style={{ marginTop: 8 }} />
                    <Skeleton width={110} height={14} style={{ marginTop: 8 }} />
                  </>
                ) : (
                  <>
                    <div className="stat-value">{pendingItems.length}</div>
                    <div className="stat-foot">
                      {pendingItems.length === 0 ? "Rien de suspect" : "Action recommandée"}
                    </div>
                  </>
                )}
              </div>
              <div className="glass-card stat-card">
                <div className="stat-label">Règles actives</div>
                {initialLoading ? (
                  <>
                    <Skeleton width={48} height={30} style={{ marginTop: 8 }} />
                    <Skeleton width={150} height={14} style={{ marginTop: 8 }} />
                  </>
                ) : (
                  <>
                    <div className="stat-value">{rules.length}</div>
                    <div className="stat-foot">Stockées localement (SQLite WAL)</div>
                  </>
                )}
              </div>
            </section>

            <button
              type="button"
              className="tech-toggle"
              onClick={() => setShowTech((v) => !v)}
            >
              {showTech ? "Masquer les métriques moteur" : "Afficher les métriques moteur"}
            </button>

            {showTech && (
              <div className="tech-strip">
                <div className="tech-item">
                  <span>Fast-Path p95</span>
                  <strong>{status.fastPathP95Us.toFixed(2)} µs</strong>
                </div>
                <div className="tech-item">
                  <span>Cache Hit Rate</span>
                  <strong>{status.cacheHitRate.toFixed(1)}%</strong>
                </div>
                <div className="tech-item">
                  <span>Mode moteur</span>
                  <strong>{status.mode}</strong>
                </div>
                <div className="tech-item">
                  <span>État</span>
                  <strong>{status.degraded ? "Dégradé" : "Nominal"}</strong>
                </div>
              </div>
            )}

            <section>
              <div className="section-head">
                <h2 className="section-title">À vérifier</h2>
                <button type="button" className="link-btn" onClick={() => setPage("flows")}>
                  Voir toutes les connexions →
                </button>
              </div>

              {initialLoading ? (
                <div className="card-stack">
                  {[0, 1].map((i) => (
                    <div className="glass-card decision-card" key={i}>
                      <div className="decision-top">
                        <div className="app-identity">
                          <Skeleton width={40} height={40} style={{ borderRadius: 12 }} />
                          <div style={{ display: "grid", gap: 6 }}>
                            <Skeleton width={160} height={16} />
                            <Skeleton width={230} height={13} />
                          </div>
                        </div>
                        <div className="btn-row">
                          <Skeleton width={76} height={32} style={{ borderRadius: 999 }} />
                          <Skeleton width={72} height={32} style={{ borderRadius: 999 }} />
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : pendingItems.length === 0 ? (
                <div className="glass-card empty-state">
                  <strong>Tout est calme</strong>
                  {isRealMode && !connected
                    ? "Démarrez core-daemon pour recevoir les vraies connexions de votre PC."
                    : "Aucune connexion inhabituelle n’attend de décision."}
                </div>
              ) : (
                <div className="card-stack">
                  {pendingItems.slice(0, 3).map((item) => {
                    const risk = riskPill(item.riskScore);
                    const expanded = expandedFlowId === item.id;
                    return (
                      <article className="glass-card decision-card" key={item.id}>
                        <div className="decision-top">
                          <div className="app-identity">
                            <AppIcon
                              path={item.imagePath}
                              name={item.processName}
                              risky={item.riskScore >= 70}
                            />
                            <div>
                              <div className="app-title">
                                {item.processName}{" "}
                                <span className={`pill ${risk.cls}`}>{risk.text}</span>
                              </div>
                              <div className="app-sub">
                                Veut joindre <strong>{item.domain ?? item.destinationIp}</strong> (port {item.port})
                                {item.burstCount > 1 ? ` · ×${item.burstCount}` : ""}
                              </div>
                            </div>
                          </div>

                          <div className="btn-row">
                            <button
                              type="button"
                              className="btn primary"
                              onClick={() => applyDecision(item, "allow", "exact")}
                            >
                              Autoriser
                            </button>
                            <button
                              type="button"
                              className="btn danger"
                              onClick={() => applyDecision(item, "deny", "exact")}
                            >
                              Bloquer
                            </button>
                            <button
                              type="button"
                              className="btn ghost"
                              onClick={() => setExpandedFlowId(expanded ? null : item.id)}
                            >
                              {expanded ? "Moins" : "Détails"}
                            </button>
                          </div>
                        </div>

                        {expanded && (
                          <FlowDetails
                            flow={item}
                            copiedHash={copiedHash}
                            onCopyHash={copyHash}
                            onDecision={applyDecision}
                          />
                        )}
                      </article>
                    );
                  })}
                </div>
              )}
            </section>
          </>
        )}

        {/* ========== FLOWS ========== */}
        {page === "flows" && (
          <section>
            <div className="toolbar">
              <input
                type="search"
                className="search-input"
                placeholder="Rechercher une app, IP ou domaine…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <div className="segmented">
                {(
                  [
                    ["all", "Toutes"],
                    ["allow", "Autorisées"],
                    ["deny", "Bloquées"],
                    ["risk", "À risque"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`seg-btn ${flowFilter === key ? "active" : ""}`}
                    onClick={() => setFlowFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {initialLoading ? (
              <div className="glass-card list-card">
                {[0, 1, 2, 3].map((i) => (
                  <div className="list-row" key={i}>
                    <div className="decision-top">
                      <div className="app-identity">
                        <Skeleton width={40} height={40} style={{ borderRadius: 12 }} />
                        <div style={{ display: "grid", gap: 6 }}>
                          <Skeleton width={140} height={15} />
                          <Skeleton width={210} height={13} />
                        </div>
                      </div>
                      <Skeleton width={80} height={24} style={{ borderRadius: 999 }} />
                    </div>
                  </div>
                ))}
              </div>
            ) : filteredFlows.length === 0 ? (
              <div className="glass-card empty-state">
                <strong>Aucune connexion affichée</strong>
                {isRealMode && !connected
                  ? "Lancez core-daemon pour observer les connexions en direct."
                  : "Essayez de modifier votre recherche ou vos filtres."}
              </div>
            ) : (
              <div className="glass-card list-card">
                {filteredFlows.map((flow) => {
                  const open = expandedFlowId === flow.id;
                  const risk = riskPill(flow.riskScore);
                  return (
                    <div className="list-row" key={flow.id}>
                      <button
                        type="button"
                        className="list-row-btn"
                        onClick={() => setExpandedFlowId(open ? null : flow.id)}
                      >
                        <div className="app-identity">
                          <AppIcon
                            path={flow.imagePath}
                            name={flow.processName}
                            risky={flow.riskScore >= 70}
                          />
                          <div>
                            <div className="app-title">
                              {flow.processName}
                              {flow.burstCount > 1 && (
                                <span className="pill neutral" style={{ marginLeft: 8 }}>
                                  ×{flow.burstCount}
                                </span>
                              )}
                            </div>
                            <div className="app-sub">
                              {flow.domain ? `${flow.domain} (${flow.destinationIp})` : flow.destinationIp} · {flow.port} {flow.protocol}
                            </div>
                          </div>
                        </div>

                        <div className="row-meta">
                          {flow.riskScore >= 35 && <span className={`pill ${risk.cls}`}>{risk.text}</span>}
                          <span className={`pill ${flow.action === "allow" ? "ok" : "danger"}`}>
                            {flow.action === "allow" ? "Autorisée" : "Bloquée"}
                          </span>
                          <span className="app-sub mono">{flow.lastSeen}</span>
                          <span className={`chevron ${open ? "open" : ""}`}>▸</span>
                        </div>
                      </button>

                      {open && (
                        <FlowDetails
                          flow={flow}
                          copiedHash={copiedHash}
                          onCopyHash={copyHash}
                          onDecision={applyDecision}
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* ========== RULES ========== */}
        {page === "rules" && (
          <section>
            {initialLoading ? (
              <div className="glass-card list-card">
                {[0, 1, 2].map((i) => (
                  <div className="list-row" key={i}>
                    <div className="decision-top">
                      <div className="app-identity">
                        <Skeleton width={40} height={40} style={{ borderRadius: 12 }} />
                        <div style={{ display: "grid", gap: 6 }}>
                          <Skeleton width={150} height={15} />
                          <Skeleton width={220} height={13} />
                        </div>
                      </div>
                      <Skeleton width={84} height={24} style={{ borderRadius: 999 }} />
                    </div>
                  </div>
                ))}
              </div>
            ) : rules.length === 0 ? (
              <div className="glass-card empty-state">
                <strong>Aucune règle enregistrée</strong>
                Autorisez ou bloquez une connexion depuis l’aperçu ou l’onglet Connexions.
              </div>
            ) : (
              <div className="glass-card list-card">
                {rules.map((r) => (
                  <div className="list-row" key={r.id}>
                    <div className="decision-top">
                      <div className="app-identity">
                        <AppIcon path={pathBySha.get(r.sha256)} name={r.processName} />
                        <div>
                          <div className="app-title">
                            {r.processName}{" "}
                            <span className="pill info">
                              {r.scope === "origin" ? "Toute l’app (*)" : "Cible exacte"}
                            </span>
                          </div>
                          <div className="app-sub mono">
                            {r.target}
                            {r.port ? `:${r.port}` : ""} · {r.protocol} · SHA-256 {r.sha256.slice(0, 12)}…
                          </div>
                        </div>
                      </div>

                      <div className="btn-row">
                        <span className={`pill ${r.action === "allow" ? "ok" : "danger"}`}>
                          {r.action === "allow" ? "Autorisée" : "Bloquée"}
                        </span>
                        <span className="pill neutral">{r.expiresLabel}</span>
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => handleDeleteRule(r.id)}
                        >
                          Supprimer
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* ========== SETTINGS ========== */}
        {page === "settings" && (
          <section className="settings-grid">
            <div className="glass-card setting-card">
              <div>
                <h3>Protection réelle WFP (Service Admin)</h3>
                <p>
                  {wfpMsg ??
                    "Installe core-daemon en Service Windows (LocalSystem + --wfp) pour activer le blocage réseau réel et identifier tous les processus système protégés."}
                </p>
              </div>
              <button
                type="button"
                className="btn primary"
                onClick={() => {
                  void enableWfpService()
                    .then((m) => setWfpMsg(m))
                    .catch((e) =>
                      setWfpMsg(
                        typeof e === "string"
                          ? e
                          : e instanceof Error
                            ? e.message
                            : "Échec de l’activation WFP."
                      )
                    );
                }}
              >
                Activer WFP
              </button>
            </div>

            <div className="glass-card setting-card">
              <div>
                <h3>Lancement au démarrage de Windows</h3>
                <p>
                  Désactivé par défaut. Activez cette option pour ouvrir LucidWall automatiquement
                  au démarrage de votre session Windows.
                </p>
              </div>
              <Switch checked={autostartEnabled} onChange={handleAutostartChange} />
            </div>

            <div className="glass-card setting-card">
              <div>
                <h3>Mises à jour</h3>
                <p>
                  {updateMsg ??
                    "Vérifie automatiquement si une nouvelle version signée de LucidWall est disponible sur GitHub Releases."}
                </p>
              </div>
              <button
                type="button"
                className="btn"
                disabled={checkingUpdate}
                onClick={() => void handleCheckUpdate()}
              >
                {checkingUpdate ? "Vérification…" : "Vérifier maintenant"}
              </button>
            </div>

            <div className="glass-card setting-card">
              <div>
                <h3>Kill-Switch de secours</h3>
                <p>
                  Si une règle bloque une connexion importante, passez instantanément en Pause ici ou
                  via <code className="mono">scripts\kill-switch.ps1 -Mode bypass</code>.
                </p>
              </div>
              <button
                type="button"
                className="btn danger"
                onClick={() => handleModeChange("bypass")}
              >
                Mettre en pause maintenant
              </button>
            </div>

            {!isRealMode && (
              <div className="glass-card setting-card">
                <div>
                  <h3>Source de données</h3>
                  <p>
                    Vous êtes dans le navigateur de développement : les données affichées sont des
                    exemples.
                  </p>
                </div>
                <span className="pill info">Démo</span>
              </div>
            )}

            <div className="glass-card setting-card">
              <div>
                <h3>Performances moteur</h3>
                <p>
                  Fast-Path RAM strict sans disque ni réseau. Latence p95 actuelle :{" "}
                  <strong className="mono">{status.fastPathP95Us.toFixed(2)} µs</strong> · Cache hit :{" "}
                  <strong className="mono">{status.cacheHitRate.toFixed(1)}%</strong>.
                </p>
              </div>
              <span className={`pill ${status.degraded ? "warn" : "ok"}`}>
                {status.degraded ? "Dégradé" : "Nominal"}
              </span>
            </div>
          </section>
        )}
      </main>

      <Dialog open={updateDialogOpen} onOpenChange={setUpdateDialogOpen}>
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle>Mise à jour {availableUpdate?.version} disponible</DialogTitle>
            <DialogDescription>{availableUpdate?.body}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <button
              type="button"
              className="btn ghost"
              disabled={installingUpdate}
              onClick={() => setUpdateDialogOpen(false)}
            >
              Plus tard
            </button>
            <button
              type="button"
              className="btn primary"
              disabled={installingUpdate}
              onClick={() => void handleInstallUpdate()}
            >
              {installingUpdate ? "Installation…" : "Mettre à jour"}
            </button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

interface FlowDetailsProps {
  flow: FlowItem;
  copiedHash: string | null;
  onCopyHash: (hash: string) => void;
  onDecision: (flow: FlowItem, action: "allow" | "deny", scope: "once" | "exact" | "origin") => void;
}

const FlowDetails = memo(function FlowDetails({
  flow,
  copiedHash,
  onCopyHash,
  onDecision,
}: FlowDetailsProps) {
  return (
    <div className="detail-panel">
      <div className="detail-kv">
        <label>Chemin de l’exécutable</label>
        <div className="val mono">{flow.imagePath}</div>
      </div>
      <div className="detail-kv">
        <label>Empreinte SHA-256</label>
        <div className="val mono">
          {flow.sha256.length > 20
            ? `${flow.sha256.slice(0, 14)}…${flow.sha256.slice(-10)}`
            : flow.sha256}{" "}
          {flow.sha256.length > 20 && (
            <button
              type="button"
              className="link-btn"
              onClick={() => onCopyHash(flow.sha256)}
            >
              {copiedHash === flow.sha256 ? "Copié ✓" : "Copier"}
            </button>
          )}
        </div>
      </div>
      <div className="detail-kv">
        <label>Signature</label>
        <div className="val">{flow.signatureLabel}</div>
      </div>
      <div className="detail-kv">
        <label>Décision moteur</label>
        <div className="val">
          {SOURCE_LABELS[flow.decisionSource] ?? flow.decisionSource} ·{" "}
          <span className="mono">{flow.decisionTimeUs.toFixed(1)} µs</span>
        </div>
      </div>
      <div className="detail-kv">
        <label>Signaux de risque</label>
        <div className="val">{flow.riskReasons.join(" · ")}</div>
      </div>
      <div className="detail-kv">
        <label>Actions rapides</label>
        <div className="btn-row" style={{ marginTop: 4 }}>
          <button
            type="button"
            className="btn"
            onClick={() => onDecision(flow, "allow", "exact")}
          >
            Autoriser cible
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => onDecision(flow, "allow", "origin")}
          >
            Autoriser toute l’app
          </button>
          <button
            type="button"
            className="btn danger"
            onClick={() => onDecision(flow, "deny", "exact")}
          >
            Bloquer
          </button>
        </div>
      </div>
    </div>
  );
});

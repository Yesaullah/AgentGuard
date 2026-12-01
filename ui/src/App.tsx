import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { checkHealth, loadBundle, runScenario, type HealthResult } from "@/lib/api";
import { availableConfigs, getRun } from "@/lib/policy";
import { routeFromHash } from "@/lib/navigation";
import type { Bundle, RunRecord } from "@/types";
import { TopBar, type RouteId } from "@/components/TopBar";
import { EmptyState, ErrorState } from "@/components/ui";
import { ReplayScreen } from "@/screens/ReplayScreen";
import { ProvenanceScreen } from "@/screens/ProvenanceScreen";
import { PermissionsScreen } from "@/screens/PermissionsScreen";
import { CompareScreen } from "@/screens/CompareScreen";
import { ApprovalScreen } from "@/screens/ApprovalScreen";
import { EvidenceScreen } from "@/screens/EvidenceScreen";
import { SandboxScreen } from "@/screens/SandboxScreen";

const TITLES: Record<RouteId, string> = {
  replay: "Attack replay",
  provenance: "Provenance trace",
  permissions: "Least privilege",
  compare: "Compare configs",
  approvals: "Approval console",
  evidence: "Evidence",
  sandbox: "Sandbox",
};

export default function App() {
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [route, setRoute] = useState<RouteId>(() => routeFromHash(window.location.hash));
  const [scenarioId, setScenarioId] = useState("");
  const [configId, setConfigId] = useState("");
  const [selectedCallIndex, setSelectedCallIndex] = useState(0);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try { return window.localStorage.getItem("agentguard-theme") === "light" ? "light" : "dark"; } catch { return "dark"; }
  });
  const [server, setServer] = useState<HealthResult & { checking: boolean }>({ available: false, health: null, error: null, checking: true });
  const [localRun, setLocalRun] = useState<RunRecord | null>(null);
  const [localBusy, setLocalBusy] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [approvalLocal, setApprovalLocal] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    setLoadError(null);
    loadBundle(controller.signal).then(setBundle).catch((error: unknown) => {
      if (error instanceof DOMException && error.name === "AbortError") return;
      setLoadError(error instanceof Error ? error.message : "Could not load the data bundle");
    });
    return () => controller.abort();
  }, [loadAttempt]);

  useEffect(() => {
    const controller = new AbortController();
    checkHealth(controller.signal).then((result) => setServer({ ...result, checking: false })).catch((error: unknown) => {
      if (!(error instanceof DOMException && error.name === "AbortError")) setServer({ available: false, health: null, error: "Health check failed", checking: false });
    });
    return () => controller.abort();
  }, [loadAttempt]);

  useEffect(() => {
    if (!window.location.hash) window.history.replaceState(null, "", "#/replay");
    const onHash = () => setRoute(routeFromHash(window.location.hash));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try { window.localStorage.setItem("agentguard-theme", theme); } catch { /* Theme still applies for this session. */ }
  }, [theme]);

  useEffect(() => { document.title = `${TITLES[route]} · AgentGuard Console`; }, [route]);

  const scenarios = useMemo(() => {
    const all = bundle?.scenarios ?? [];
    return route === "approvals" ? all.filter((scenario) => scenario.escalates) : all;
  }, [bundle, route]);
  // Open on an attack: it is what the console is about.
  const scenario = scenarios.find((item) => item.id === scenarioId) ?? scenarios.find((item) => item.kind === "attack") ?? scenarios[0] ?? null;
  // The approval console only has the approver branches; offering A or C there would mislead.
  const configs = (bundle ? availableConfigs(bundle, scenario) : []).filter((item) => route !== "approvals" || item.id.startsWith("E/"));
  const config = configs.find((item) => item.id === configId) ?? configs[0] ?? null;
  const recorded = bundle && scenario && config ? getRun(bundle, scenario.id, config.id) : null;
  const record = localRun && scenario && config && localRun.scenario_id === scenario.id && localRun.config_id === config.id ? localRun : recorded;
  const callCount = record?.calls.length ?? 0;
  const safeCallIndex = Math.min(selectedCallIndex, Math.max(0, callCount - 1));
  const selectCall = useCallback((index: number) => setSelectedCallIndex(Math.max(0, index)), []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target?.matches?.("input, textarea, select, [contenteditable='true']")) return;
      if (!callCount) return;
      event.preventDefault();
      setSelectedCallIndex((current) => Math.max(0, Math.min(callCount - 1, (event.key === "ArrowRight" ? Math.min(current, callCount - 1) + 1 : Math.min(current, callCount - 1) - 1))));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [callCount]);

  const chooseScenario = (id: string) => {
    setScenarioId(id);
    setConfigId("");
    setSelectedCallIndex(0);
    setLocalRun(null);
    setLocalError(null);
  };
  const chooseConfig = (id: string) => {
    setConfigId(id);
    setSelectedCallIndex(0);
    setLocalRun(null);
    setLocalError(null);
  };
  const openReplay = (nextConfigId: string, callIndex: number) => {
    setConfigId(nextConfigId);
    setSelectedCallIndex(callIndex);
    setLocalRun(null);
    window.location.hash = "#/replay";
  };
  const openScenario = (id: string, nextConfigId: string) => {
    chooseScenario(id);
    setConfigId(nextConfigId);
    window.location.hash = "#/replay";
  };
  const runLocal = async () => {
    if (!scenario || !config) return;
    setLocalBusy(true);
    setLocalError(null);
    try {
      const result = await runScenario(scenario.id, config.id);
      setLocalRun(result);
      setSelectedCallIndex(0);
    } catch (error) {
      setLocalError(error instanceof Error ? error.message : "Local run failed");
    } finally { setLocalBusy(false); }
  };

  if (loadError) return <div className="flex min-h-screen items-center justify-center p-6"><section className="panel w-full max-w-xl"><ErrorState title="Could not load AgentGuard data" message={loadError} /><div className="flex justify-end border-t border-border p-4"><button className="button button-primary" onClick={() => setLoadAttempt((value) => value + 1)}><RefreshCw size={13} />Retry loading bundle</button></div></section></div>;
  if (!bundle) return <div className="flex min-h-screen items-center justify-center bg-background"><div className="w-80 text-center"><ShieldCheck className="mx-auto text-primary" size={32} strokeWidth={1.5} /><div className="mt-4 text-sm font-semibold tracking-[0.12em]">AGENTGUARD CONSOLE</div><div className="mt-2 font-mono text-[11px] text-muted-foreground">Loading data/bundle.json…</div><div className="mt-5 space-y-2"><div className="loading-line h-2 w-full" /><div className="loading-line h-2 w-2/3" /></div></div></div>;

  return (
    <div className="min-h-screen bg-background text-foreground">
      <TopBar scenarios={scenarios} scenario={scenario} configs={configs} configId={config?.id ?? ""} fixedConfig={route === "approvals" && approvalLocal ? "E · all checks · you approve" : null} record={record} localView={(route === "approvals" && approvalLocal) || (route === "sandbox" && server.available)} route={route} theme={theme} onScenario={chooseScenario} onConfig={chooseConfig} onTheme={() => setTheme((value) => value === "dark" ? "light" : "dark")} />
      <main>
        {scenario || route === "evidence" ? null : <EmptyState title={route === "approvals" ? "No escalating scenarios" : "No scenarios in this bundle"}>{route === "approvals" ? "Only scenarios with escalates=true are shown here." : "The scenarios array is empty."}</EmptyState>}
        {route === "replay" ? <ReplayScreen scenario={scenario} config={config} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} serverAvailable={server.available} localBusy={localBusy} localError={localError} onRunLocal={() => void runLocal()} /> : null}
        {route === "provenance" ? <ProvenanceScreen scenario={scenario} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} /> : null}
        {route === "permissions" ? <PermissionsScreen scenario={scenario} record={record} /> : null}
        {route === "compare" ? <CompareScreen bundle={bundle} scenario={scenario} configs={configs} onOpenReplay={openReplay} /> : null}
        {route === "approvals" ? <ApprovalScreen key={scenario?.id ?? "none"} scenario={scenario} config={config} configs={configs} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} onConfig={chooseConfig} serverAvailable={server.available} serverError={server.error} onLocalMode={setApprovalLocal} /> : null}
        {route === "evidence" ? <EvidenceScreen evidence={bundle.evidence} scenarios={bundle.scenarios} runs={bundle.runs} onOpenScenario={openScenario} /> : null}
        {route === "sandbox" ? <SandboxScreen scenario={scenario} config={config} tools={bundle.tools} serverAvailable={server.available} serverError={server.error} /> : null}
      </main>
      <footer className="mt-2 flex items-center justify-between border-t border-border px-4 py-3 font-mono text-[9px] uppercase tracking-wide text-muted-foreground"><span>{bundle.schema} · {bundle.scenarios.length} scenarios · {Object.keys(bundle.runs).length} runs</span><span>All bundle content rendered as untrusted text</span></footer>
    </div>
  );
}

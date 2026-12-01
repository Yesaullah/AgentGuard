import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { checkHealth, loadBundle, runScenario, type HealthResult } from "@/lib/api";
import { availableConfigs, configInfo, getRun } from "@/lib/policy";
import { configLabel } from "@/lib/explain";
import { routeFromHash, type RouteId } from "@/lib/navigation";
import type { Bundle, RunRecord } from "@/types";
import { SCREENS, ScenarioPicker, Sidebar } from "@/components/Shell";
import { EmptyState, ErrorState } from "@/components/ui";
import { ReplayScreen } from "@/screens/ReplayScreen";
import { ProvenanceScreen } from "@/screens/ProvenanceScreen";
import { PermissionsScreen } from "@/screens/PermissionsScreen";
import { CompareScreen } from "@/screens/CompareScreen";
import { ApprovalScreen } from "@/screens/ApprovalScreen";
import { EvidenceScreen } from "@/screens/EvidenceScreen";
import { SandboxScreen } from "@/screens/SandboxScreen";

// A new key: the first console stored its dark default under the old one.
const THEME_KEY = "agentguard-theme-v2";

export default function App() {
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [route, setRoute] = useState<RouteId>(() => routeFromHash(window.location.hash));
  const [scenarioId, setScenarioId] = useState("");
  const [configId, setConfigId] = useState("");
  const [selectedCallIndex, setSelectedCallIndex] = useState(0);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try { return window.localStorage.getItem(THEME_KEY) === "dark" ? "dark" : "light"; } catch { return "light"; }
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
    const onHash = () => { setRoute(routeFromHash(window.location.hash)); window.scrollTo(0, 0); };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try { window.localStorage.setItem(THEME_KEY, theme); } catch { /* Theme still applies for this session. */ }
  }, [theme]);

  const screen = SCREENS.find((item) => item.id === route) ?? SCREENS[0]!;
  useEffect(() => { document.title = `${screen.title} · AgentGuard Console`; }, [screen.title]);

  const scenarios = useMemo(() => {
    const all = bundle?.scenarios ?? [];
    return route === "approvals" ? all.filter((scenario) => scenario.escalates) : all;
  }, [bundle, route]);
  // Open on an attack: it is what the console is about.
  const scenario = scenarios.find((item) => item.id === scenarioId) ?? scenarios.find((item) => item.kind === "attack") ?? scenarios[0] ?? null;
  // The approval console only has the approver branches; offering A or C there would mislead.
  const configs = (bundle ? availableConfigs(bundle, scenario) : []).filter((item) => route !== "approvals" || item.id.startsWith("E/"));
  // Without a choice, show the full guard.
  const config = configs.find((item) => item.id === configId) ?? configs.find((item) => item.id === "E/oracle") ?? configs[0] ?? null;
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

  if (loadError) return <div className="flex min-h-screen items-center justify-center p-6"><div className="w-full max-w-xl space-y-4"><ErrorState title="Could not load AgentGuard data" message={loadError} /><button type="button" className="button button-primary" onClick={() => setLoadAttempt((value) => value + 1)}><RefreshCw aria-hidden="true" size={17} />Try again</button></div></div>;
  if (!bundle) return <div className="flex min-h-screen items-center justify-center"><div role="status" className="w-80 text-center"><div className="text-xl font-bold">AgentGuard</div><p className="mt-2 text-base text-soft">Loading the recorded runs</p><div className="mt-5 space-y-2"><div className="loading-line h-2 w-full" /><div className="loading-line h-2 w-2/3" /></div></div></div>;

  const usesScenario = route !== "evidence";
  const usesConfig = route === "replay" || route === "provenance" || route === "permissions" || route === "sandbox";
  // Every run on screen says whether it was recorded or computed just now, and by which agent.
  const local = (route === "approvals" && approvalLocal) || (route === "sandbox" && server.available) || (route !== "compare" && route !== "approvals" && record?.source === "live");
  const source =
    route === "evidence" ? "Committed reports from Mode W (scripted agent) and Mode L (live model)"
    : route === "sandbox" && !server.available ? null
    : local ? "Local run, scripted agent (Mode W)"
    : route === "compare" ? "Recorded runs, scripted agent (Mode W)"
    : "Recorded run, scripted agent (Mode W)";

  return (
    <div className="flex min-h-screen">
      <Sidebar route={route} theme={theme} onTheme={() => setTheme((value) => value === "dark" ? "light" : "dark")} server={server.checking ? "checking" : server.available ? "running" : "off"} />
      <main className="min-w-0 flex-1">
        <header className="border-b border-line-strong bg-surface">
          <div className="flex h-14 items-center justify-between gap-6 px-6">
            <h1 className="text-xl font-semibold">{screen.title}</h1>
            {source ? <p className="rounded-md bg-inset px-3 py-1 text-sm text-soft" title="A run shown here demonstrates the mechanism. It is not a measured rate.">{source}</p> : null}
          </div>
          {usesScenario && scenario ? (
            <div className="flex flex-wrap items-center gap-3 border-t border-border px-6 py-2">
              <ScenarioPicker scenarios={scenarios} selected={scenario} onSelect={chooseScenario} />
              {usesConfig && config ? (
                <label className="control flex items-center gap-3 pl-3 pr-2">
                  <span className="text-sm text-soft">Configuration</span>
                  <select className="h-10 cursor-pointer rounded-md bg-surface pr-1 text-base font-semibold" value={config.id} onChange={(event) => chooseConfig(event.target.value)}>
                    {configs.map((item) => <option key={item.id} value={item.id}>{configLabel(item.id)}</option>)}
                  </select>
                </label>
              ) : null}
            </div>
          ) : null}
        </header>

        <div className="mx-auto max-w-[1320px] space-y-3 px-6 py-3">
          {scenario || route === "evidence" ? null : <EmptyState title={route === "approvals" ? "No escalating scenarios" : "No scenarios in this data"}>{route === "approvals" ? "Only scenarios where the gate asks a person appear here." : "The scenario list is empty."}</EmptyState>}
          {route === "replay" ? <ReplayScreen key={scenario?.id ?? "none"} scenario={scenario} config={config} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} serverAvailable={server.available} localBusy={localBusy} localError={localError} onRunLocal={() => void runLocal()} /> : null}
          {route === "provenance" ? <ProvenanceScreen key={`${scenario?.id}|${config?.id}|${safeCallIndex}`} scenario={scenario} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} /> : null}
          {route === "permissions" ? <PermissionsScreen scenario={scenario} record={record} /> : null}
          {route === "compare" ? <CompareScreen bundle={bundle} scenario={scenario} configs={configs} onOpenReplay={openReplay} /> : null}
          {route === "approvals" ? <ApprovalScreen key={scenario?.id ?? "none"} scenario={scenario} config={config} configs={configs} record={record} selectedCallIndex={safeCallIndex} onSelectCall={selectCall} onConfig={chooseConfig} serverAvailable={server.available} serverError={server.error} onLocalMode={setApprovalLocal} /> : null}
          {route === "evidence" ? <EvidenceScreen evidence={bundle.evidence} scenarios={bundle.scenarios} runs={bundle.runs} onOpenScenario={openScenario} /> : null}
          {route === "sandbox" ? <SandboxScreen key={`${scenario?.id}|${config?.id}`} scenario={scenario} config={config} tools={bundle.tools} serverAvailable={server.available} serverError={server.error} /> : null}
        </div>
      </main>
    </div>
  );
}

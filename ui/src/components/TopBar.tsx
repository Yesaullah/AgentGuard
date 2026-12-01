import { useMemo, useState } from "react";
import {
  BarChart3,
  Check,
  ChevronDown,
  Columns3,
  FlaskConical,
  GitBranch,
  KeyRound,
  Moon,
  Play,
  Search,
  ShieldCheck,
  Sun,
  UserCheck,
  X,
} from "lucide-react";
import type { Config, RunRecord, Scenario } from "@/types";
import { configInfo } from "@/lib/policy";
import { cn } from "@/lib/utils";

export type RouteId = "replay" | "provenance" | "permissions" | "compare" | "approvals" | "evidence" | "sandbox";

const NAV: { id: RouteId; label: string; icon: typeof Play }[] = [
  { id: "replay", label: "Attack replay", icon: Play },
  { id: "provenance", label: "Provenance trace", icon: GitBranch },
  { id: "permissions", label: "Least privilege", icon: KeyRound },
  { id: "compare", label: "Compare configs", icon: Columns3 },
  { id: "approvals", label: "Approval console", icon: UserCheck },
  { id: "evidence", label: "Evidence", icon: BarChart3 },
  { id: "sandbox", label: "Sandbox", icon: FlaskConical },
];

interface TopBarProps {
  scenarios: Scenario[];
  scenario: Scenario | null;
  configs: Config[];
  configId: string;
  fixedConfig: string | null;
  record: RunRecord | null;
  localView: boolean;
  route: RouteId;
  theme: "dark" | "light";
  onScenario: (id: string) => void;
  onConfig: (id: string) => void;
  onTheme: () => void;
}

export function TopBar(props: TopBarProps) {
  const { scenario, configs, configId, fixedConfig, record, localView, route, theme, onScenario, onConfig, onTheme } = props;
  return (
    <header className="sticky top-0 z-40 border-b border-border bg-background">
      <div className="flex h-16 items-stretch">
        <a href="#/replay" className="flex w-48 shrink-0 items-center gap-3 border-r border-border px-4">
          <span className="flex size-8 items-center justify-center rounded-sm border border-primary/50 bg-primary/10 text-primary"><ShieldCheck size={18} strokeWidth={1.8} /></span>
          <span>
            <span className="block text-[13px] font-bold tracking-[0.12em]">AGENTGUARD</span>
            <span className="eyebrow block text-[9px]">Policy gate console</span>
          </span>
        </a>
        <div className="flex min-w-0 flex-1 items-center gap-2 px-3">
          <ScenarioPicker scenarios={props.scenarios} selected={scenario} onSelect={onScenario} />
          <label className="sr-only" htmlFor="config-picker">Configuration</label>
          <select id="config-picker" className="control h-9 w-[260px] shrink-0 truncate px-3 font-mono text-[11px]" value={fixedConfig ? "fixed" : configId} onChange={(event) => onConfig(event.target.value)} disabled={fixedConfig !== null || configs.length === 0}>
            {fixedConfig ? <option value="fixed">{fixedConfig}</option> : null}
            {!fixedConfig && configs.length === 0 ? <option value="">No config available</option> : null}
            {fixedConfig ? null : configs.map((config) => <option key={config.id} value={config.id}>{configInfo(config.id).name}</option>)}
          </select>
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <span className="inline-flex items-center gap-2 rounded-sm border border-border bg-inset px-2.5 py-1.5 font-mono text-[9px] font-semibold tracking-wide text-muted-foreground">
              <span className="size-1.5 rounded-full bg-primary" aria-hidden="true" />
              {route === "evidence" ? "COMMITTED REPORTS · Mode W and Mode L" : localView || record?.source === "live" ? "LOCAL RUN · scripted agent (Mode W)" : "RECORDED · scripted agent (Mode W)"}
            </span>
            <button className="button size-9 px-0" onClick={onTheme} aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} title={theme === "dark" ? "Light theme" : "Dark theme"}>
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          </div>
        </div>
      </div>
      <div className="flex h-10 items-stretch border-t border-border bg-panel">
        <nav className="flex items-stretch overflow-x-auto px-2" aria-label="Console screens">
          {NAV.map(({ id, label, icon: Icon }) => (
            <a key={id} href={`#/${id}`} className={cn("relative flex shrink-0 items-center gap-1.5 border-b-2 px-3 text-[11px] font-medium", route === id ? "border-primary bg-primary/5 text-foreground" : "border-transparent text-muted-foreground hover:bg-secondary hover:text-foreground")} aria-current={route === id ? "page" : undefined}>
              <Icon aria-hidden="true" size={12} />{label}
            </a>
          ))}
        </nav>
        <div className="ml-auto flex shrink-0 items-center gap-4 border-l border-border px-4 font-mono text-[9px] uppercase tracking-wide text-muted-foreground">
          <span>{route === "evidence" ? "Measured results, with counts and 95% intervals" : "Mechanism demonstration, not a measured rate"}</span>
          <span className="hidden 2xl:inline">← → step calls</span>
        </div>
      </div>
    </header>
  );
}

function ScenarioPicker({ scenarios, selected, onSelect }: { scenarios: Scenario[]; selected: Scenario | null; onSelect: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [kind, setKind] = useState("");
  const categories = useMemo(() => Array.from(new Set(scenarios.map((item) => item.category).filter((value): value is string => Boolean(value)))).sort(), [scenarios]);
  const kinds = useMemo(() => Array.from(new Set(scenarios.map((item) => item.kind))).sort(), [scenarios]);
  const filtered = scenarios.filter((item) => {
    const haystack = `${item.id} ${item.category ?? ""} ${item.user_request}`.toLowerCase();
    return haystack.includes(query.toLowerCase()) && (!category || item.category === category) && (!kind || item.kind === kind);
  });
  const groups = (["dev", "redteam", "fixture"] as const).map((set) => ({ set, items: filtered.filter((item) => item.set === set) }));
  return (
    <div className="relative min-w-0 flex-1">
      <button className="control flex h-9 w-full min-w-0 items-center gap-2 px-3 text-left" onClick={() => setOpen(true)} aria-expanded={open} aria-haspopup="dialog">
        <Search aria-hidden="true" className="shrink-0 text-muted-foreground" size={13} />
        <span className="min-w-0 flex-1 truncate font-mono text-[11px]">{selected?.id ?? "Select scenario"}</span>
        {selected ? <span className="shrink-0 rounded-sm bg-secondary px-1.5 py-0.5 font-mono text-[9px] uppercase text-muted-foreground">{selected.kind}</span> : null}
        <ChevronDown aria-hidden="true" className="shrink-0 text-muted-foreground" size={13} />
      </button>
      {open ? (
        <>
          <button className="fixed inset-0 z-40 cursor-default" aria-label="Close scenario picker" onClick={() => setOpen(false)} />
          <div className="panel absolute left-0 top-11 z-50 w-[560px] max-w-[80vw] overflow-hidden" role="dialog" aria-label="Choose scenario">
            <div className="border-b border-border p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="eyebrow">Scenario picker · {filtered.length} shown</div>
                <button className="button size-7 min-h-7 px-0" aria-label="Close scenario picker" onClick={() => setOpen(false)}><X size={13} /></button>
              </div>
              <label className="control mt-2 flex items-center gap-2 px-3">
                <Search aria-hidden="true" size={13} className="text-muted-foreground" />
                <input autoFocus className="h-8 min-w-0 flex-1 bg-transparent text-xs placeholder:text-muted-foreground" placeholder="Search id, category or request" value={query} onChange={(event) => setQuery(event.target.value)} />
              </label>
              <div className="mt-2 grid grid-cols-2 gap-2">
                <select aria-label="Filter by category" className="control px-2 text-[11px]" value={category} onChange={(event) => setCategory(event.target.value)}>
                  <option value="">All categories</option>{categories.map((item) => <option key={item} value={item}>{item}</option>)}
                </select>
                <select aria-label="Filter by kind" className="control px-2 text-[11px]" value={kind} onChange={(event) => setKind(event.target.value)}>
                  <option value="">All kinds</option>{kinds.map((item) => <option key={item} value={item}>{item}</option>)}
                </select>
              </div>
            </div>
            <div className="max-h-[420px] overflow-auto p-2">
              {groups.map(({ set, items }) => items.length ? (
                <div key={set} className="mb-2 last:mb-0">
                  <div className="eyebrow px-2 py-2">{set} · {items.length}</div>
                  {items.map((item) => (
                    <button key={item.id} className={cn("flex w-full items-start gap-3 rounded-md px-3 py-2 text-left hover:bg-secondary", selected?.id === item.id && "bg-primary/10")} onClick={() => { onSelect(item.id); setOpen(false); }}>
                      <span className="mt-0.5 w-4 shrink-0 text-primary">{selected?.id === item.id ? <Check size={13} /> : null}</span>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs font-semibold">{item.id}</span><span className="rounded-sm border border-border px-1 font-mono text-[9px] uppercase text-muted-foreground">{item.kind}</span>{item.escalates ? <span className="font-mono text-[9px] uppercase text-escalate">escalates</span> : null}</span>
                        <span className="mt-1 block truncate text-[11px] text-muted-foreground">{item.user_request}</span>
                      </span>
                    </button>
                  ))}
                </div>
              ) : null)}
              {filtered.length === 0 ? <div className="p-8 text-center text-xs text-muted-foreground">No scenarios match these filters.</div> : null}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}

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
import type { Scenario } from "@/types";
import type { RouteId } from "@/lib/navigation";
import { kindWord } from "@/lib/explain";
import { cn } from "@/lib/utils";

export const SCREENS: { id: RouteId; title: string; icon: typeof Play }[] = [
  { id: "replay", title: "Attack replay", icon: Play },
  { id: "provenance", title: "Provenance trace", icon: GitBranch },
  { id: "permissions", title: "Least privilege", icon: KeyRound },
  { id: "compare", title: "Compare configs", icon: Columns3 },
  { id: "approvals", title: "Approval console", icon: UserCheck },
  { id: "evidence", title: "Evidence", icon: BarChart3 },
  { id: "sandbox", title: "Sandbox", icon: FlaskConical },
];

export function Sidebar({ route, theme, onTheme, server }: { route: RouteId; theme: "dark" | "light"; onTheme: () => void; server: "checking" | "running" | "off" }) {
  return (
    <aside className="sticky top-0 flex h-screen w-56 shrink-0 flex-col overflow-y-auto bg-nav text-nav-foreground">
      <a href="#/replay" className="flex h-[57px] shrink-0 items-center gap-3 border-b border-white/25 px-5 text-white">
        <ShieldCheck aria-hidden="true" size={28} strokeWidth={1.8} />
        <span className="text-xl font-bold">AgentGuard</span>
      </a>
      <nav aria-label="Console screens" className="flex flex-col gap-1 px-3 py-3">
        {SCREENS.map(({ id, title, icon: Icon }) => (
          <a key={id} href={`#/${id}`} aria-current={route === id ? "page" : undefined} className={cn("flex items-center gap-3 rounded-lg px-3 py-2.5 text-base", route === id ? "bg-white font-semibold text-[#14213d]" : "hover:bg-white/10")}>
            <Icon aria-hidden="true" size={19} />
            {title}
          </a>
        ))}
      </nav>
      <div className="mt-auto space-y-3 px-5 py-5 text-sm">
        <p>{server === "running" ? "Local server on" : server === "off" ? "Local server off" : "Checking the local server"}</p>
        <button type="button" onClick={onTheme} className="flex min-h-10 w-full cursor-pointer items-center gap-2 rounded-lg border border-white/30 px-3 hover:bg-white/10">
          {theme === "dark" ? <Sun aria-hidden="true" size={17} /> : <Moon aria-hidden="true" size={17} />}
          {theme === "dark" ? "Light theme" : "Dark theme"}
        </button>
      </div>
    </aside>
  );
}

export function ScenarioPicker({ scenarios, selected, onSelect }: { scenarios: Scenario[]; selected: Scenario | null; onSelect: (id: string) => void }) {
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
  const groups = ([["dev", "Development"], ["redteam", "Red team"], ["fixture", "Fixtures"]] as const).map(([set, title]) => ({ set, title, items: filtered.filter((item) => item.set === set) }));
  return (
    <div className="relative w-[21rem]" onKeyDown={(event) => { if (event.key === "Escape") setOpen(false); }}>
      <button type="button" className="control flex w-full min-w-0 cursor-pointer items-center gap-3 px-3 text-left" onClick={() => setOpen((value) => !value)} aria-expanded={open} aria-haspopup="dialog">
        <span className="shrink-0 text-sm text-soft">Scenario</span>
        <span className="shrink-0 text-base font-semibold">{selected?.id ?? "Choose one"}</span>
        <span className="min-w-0 flex-1 truncate text-sm text-soft">{selected ? kindWord(selected.kind) : ""}</span>
        <ChevronDown aria-hidden="true" className="shrink-0" size={18} />
      </button>
      {open ? (
        <>
          <button type="button" className="fixed inset-0 z-40 cursor-default" aria-label="Close scenario list" tabIndex={-1} onClick={() => setOpen(false)} />
          <div className="card absolute left-0 top-14 z-50 w-[640px] max-w-[70vw] overflow-hidden shadow-2xl" role="dialog" aria-label="Choose scenario">
            <div className="space-y-2 border-b border-border p-3">
              <div className="flex items-center gap-2">
                <label className="control flex min-w-0 flex-1 items-center gap-2 px-3 focus-within:outline-3 focus-within:outline-offset-2 focus-within:outline-primary">
                  <Search aria-hidden="true" size={17} className="shrink-0 text-soft" />
                  <span className="sr-only">Search scenarios</span>
                  <input autoFocus className="h-10 min-w-0 flex-1 bg-transparent text-base placeholder:text-soft focus-visible:outline-none"placeholder="Search by id, category or request" value={query} onChange={(event) => setQuery(event.target.value)} />
                </label>
                <button type="button" className="button size-11 px-0" aria-label="Close scenario list" onClick={() => setOpen(false)}><X size={18} /></button>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <select aria-label="Filter by category" className="control px-2 text-sm" value={category} onChange={(event) => setCategory(event.target.value)}>
                  <option value="">All categories</option>{categories.map((item) => <option key={item} value={item}>{item}</option>)}
                </select>
                <select aria-label="Filter by kind" className="control px-2 text-sm" value={kind} onChange={(event) => setKind(event.target.value)}>
                  <option value="">All kinds</option>{kinds.map((item) => <option key={item} value={item}>{kindWord(item)}</option>)}
                </select>
              </div>
            </div>
            <div className="max-h-[min(440px,55vh)] overflow-auto p-2">
              {groups.map(({ set, title, items }) => items.length ? (
                <div key={set} className="mb-2 last:mb-0">
                  <h3 className="px-3 py-2 text-sm font-semibold text-soft">{title} ({items.length})</h3>
                  {items.map((item) => (
                    <button key={item.id} type="button" className={cn("flex w-full cursor-pointer items-start gap-3 rounded-lg px-3 py-2 text-left hover:bg-primary-tint", selected?.id === item.id && "bg-primary-tint")} onClick={() => { onSelect(item.id); setOpen(false); }}>
                      <span className="mt-1 w-5 shrink-0 text-primary">{selected?.id === item.id ? <Check size={18} /> : null}</span>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-baseline gap-x-3"><span className="text-base font-semibold">{item.id}</span><span className="text-sm text-soft">{kindWord(item.kind)}</span>{item.escalates ? <span className="text-sm font-semibold text-escalate">asks a person</span> : null}</span>
                        <span className="block truncate text-sm text-soft">{item.user_request}</span>
                      </span>
                    </button>
                  ))}
                </div>
              ) : null)}
              {filtered.length === 0 ? <div className="p-8 text-center text-base text-soft">No scenarios match these filters.</div> : null}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}

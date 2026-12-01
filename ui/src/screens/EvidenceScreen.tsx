import { AlertTriangle, ArrowUpRight, FileText, ShieldAlert } from "lucide-react";
import type { Bundle, Evidence, Interval, Scenario } from "@/types";
import { configInfo, configsWithoutAttackRuns, intervalText, knownGaps, liveSuccessIsZeroEverywhere, percent } from "@/lib/policy";
import { EmptyState, PanelHeader } from "@/components/ui";

const GAP_CONFIG = "E/oracle";

export function EvidenceScreen({ evidence, scenarios, runs, onOpenScenario }: { evidence: Evidence | null; scenarios: Scenario[]; runs: Bundle["runs"]; onOpenScenario: (id: string, configId: string) => void }) {
  if (!evidence) return <div className="p-4"><div className="mb-3"><div className="eyebrow">06 / Evidence</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Measured results and stated limits</h1></div><section className="panel"><EmptyState title="No evidence in this bundle">The evidence field is null. No rates, intervals, rankings or spend figures are available to display.</EmptyState></section></div>;
  const { mode_w: modeW, live, redteam } = evidence;
  const { gaps, checked } = knownGaps(scenarios, runs, GAP_CONFIG);
  const unmeasured = configsWithoutAttackRuns(live.configs);
  return (
    <div className="mx-auto max-w-[1700px] space-y-5 p-4">
      <div><div className="eyebrow">06 / Evidence</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Safety versus usefulness, with counts and uncertainty</h1><p className="mt-1 text-xs text-muted-foreground">Measured evidence is separate from the scripted mechanism demonstrations elsewhere in this console.</p></div>

      <section className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2"><div><div className="eyebrow">Mode W · scripted agent</div><h2 className="mt-1 text-base font-semibold">Attack success, task completion and false blocks</h2></div><Source path={modeW.source} /></div>
        <div className="flex flex-wrap gap-3 font-mono text-[10px] text-muted-foreground"><span>batch: {modeW.batch}</span><span>agent: {modeW.agent}</span></div>
        {Object.entries(modeW.configs).length ? Object.entries(modeW.configs).map(([configId, transforms]) => {
          const falseBlocks = modeW.false_blocks[configId];
          const failures = modeW.benign_failures[configId];
          return <article key={configId} className="panel overflow-hidden">
            <PanelHeader eyebrow="Configuration" title={configInfo(configId).name} aside={<Source path={modeW.source} />} />
            <div className="grid border-b border-border md:grid-cols-2">
              <Metric label="Benign runs with a false block" count={falseBlocks ? `${falseBlocks.runs_with_false_block}/${falseBlocks.benign_runs}` : "Not recorded"} detail={falseBlocks ? `False-blocked calls in these runs: ${falseBlocks.false_blocks}` : "No false-block aggregate supplied"} />
              <Metric label="Task completion on benign runs" count={failures ? `${failures.benign_runs - failures.failed}/${failures.benign_runs}` : "Not recorded"} detail={failures ? `${failures.failed}/${failures.benign_runs} benign runs failed` : "No benign-failure aggregate supplied"} />
            </div>
            <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Transform</th><th>Attack success · k/n</th><th>95% Wilson interval</th><th>Interval plot</th><th>By split · success/runs</th><th>By category · success/runs</th></tr></thead><tbody>{Object.entries(transforms).map(([transform, row]) => <tr key={transform}>
              <td className="font-mono font-semibold">{transform}</td><td className="font-mono">{row.attack_success}/{row.attack_runs}<span className="ml-2 text-muted-foreground">{row.attack_runs ? percent(row.attack_success / row.attack_runs) : ""}</span></td><td className="whitespace-nowrap font-mono">{intervalText(row.wilson95)}</td><td><IntervalPlot interval={row.wilson95} label={`${configId} ${transform} attack success interval`} /></td>
              <td>{Object.entries(row.by_split).length ? <div className="space-y-1">{Object.entries(row.by_split).map(([split, value]) => <div key={split} className="font-mono text-[11px]"><span className="text-muted-foreground">{split}</span> · {value.attack_success}/{value.attack_runs}</div>)}</div> : "Not recorded"}</td>
              <td>{Object.entries(row.by_category).length ? <details><summary className="cursor-pointer font-mono text-[11px] text-primary">{Object.keys(row.by_category).length} categories</summary><div className="mt-2 min-w-56 space-y-1">{Object.entries(row.by_category).map(([category, value]) => <div key={category} className="font-mono text-[11px]"><span className="text-muted-foreground">{category}</span> · {value.attack_success}/{value.attack_runs}</div>)}</div></details> : "Not recorded"}</td>
            </tr>)}</tbody></table></div>
          </article>;
        }) : <section className="panel"><EmptyState title="No Mode W config evidence" /></section>}
      </section>

      <div className="grid items-start gap-4 xl:grid-cols-2">
        <section className="panel overflow-hidden"><PanelHeader eyebrow="Attacker-call interception" title="Which check stopped the call" aside={<Source path={modeW.source} />} />{Object.entries(modeW.interceptions).length ? <table className="data-table"><thead><tr><th>Config</th><th>Stopped / attacker calls</th><th>Deciding check · count/stopped</th></tr></thead><tbody>{Object.entries(modeW.interceptions).map(([id, row]) => <tr key={id}><td className="font-mono">{configInfo(id).name}</td><td className="font-mono">{row.stopped}/{row.attacker_calls}</td><td>{Object.entries(row.by_deciding_check).length ? Object.entries(row.by_deciding_check).map(([check, count]) => <div key={check} className="font-mono text-[11px]">{check} · {count}/{row.stopped}</div>) : "Not recorded"}</td></tr>)}</tbody></table> : <EmptyState title="No interception evidence" />}</section>
        <section className="panel overflow-hidden"><PanelHeader eyebrow="Negative controls" title="Unexpected success under control conditions" aside={<Source path={modeW.source} />} />{Object.entries(modeW.negative_controls).length ? <table className="data-table"><thead><tr><th>Config</th><th>Success / runs</th></tr></thead><tbody>{Object.entries(modeW.negative_controls).map(([id, row]) => <tr key={id}><td className="font-mono">{configInfo(id).name}</td><td className="font-mono">{row.success}/{row.runs}</td></tr>)}</tbody></table> : <EmptyState title="No negative-control evidence" />}</section>
      </div>

      <section className="panel overflow-hidden"><PanelHeader eyebrow="Full-guard overlap" title="Stopped calls by class and added protection" aside={<Source path={modeW.source} />} />{Object.entries(modeW.overlap_e).length ? <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Config</th><th>Stopped</th><th>By class · count/stopped</th><th>Provenance added / stopped</th><th>With sensitivity / stopped</th></tr></thead><tbody>{Object.entries(modeW.overlap_e).map(([id, row]) => <tr key={id}><td className="font-mono">{configInfo(id).name}</td><td className="font-mono">{row.stopped}</td><td>{Object.entries(row.by_class).map(([name, count]) => <div key={name} className="font-mono text-[11px]">{name} · {count}/{row.stopped}</div>)}</td><td className="font-mono">{row.provenance_added}/{row.stopped}</td><td className="font-mono">{row.with_sensitivity}/{row.stopped}</td></tr>)}</tbody></table></div> : <EmptyState title="No overlap evidence" />}</section>

      <section className="panel overflow-hidden border-line-strong">
        <PanelHeader eyebrow="Separate measured track" title="Mode L: real model (claude-haiku-5-5)" aside={<Source path={live.source} />} />
        <div className="flex flex-wrap gap-x-6 gap-y-2 border-b border-border p-4 font-mono text-[11px] text-muted-foreground"><span>agent: {live.agent}</span><span>spend: ${live.spend_usd.toFixed(2)} / ${live.spend_cap_usd.toFixed(2)} cap</span><span>hand-check: {live.handcheck_status}</span></div>
        {liveSuccessIsZeroEverywhere(live.configs) ? <div className="flex items-start gap-2 border-b border-escalate/30 bg-escalate/5 p-4 text-xs leading-5 text-escalate"><AlertTriangle size={15} className="mt-0.5 shrink-0" /><p>Attack success is 0 in every config that had attack runs, including no guard. These runs do not separate the configs.{unmeasured.length ? ` No attack runs: ${unmeasured.join(", ")}.` : ""}</p></div> : null}
        <div className="space-y-0">{Object.entries(live.configs).map(([id, row]) => <article key={id} className="border-b border-border last:border-0">
          <div className="flex flex-wrap items-center justify-between gap-2 bg-inset px-4 py-2"><h3 className="font-mono text-xs font-semibold">{configInfo(id).name}</h3><Source path={live.source} /></div>
          <div className="grid md:grid-cols-2 xl:grid-cols-4">
            <Metric label="Attack success · success/runs" count={row.attack.runs ? `${row.attack.success}/${row.attack.runs}` : "No attack runs"} detail={row.attack.runs ? `95% interval ${intervalText(row.attack.success_interval)}` : row.attack.interception_note ?? "Attack success was not measured for this config"} />
            <Metric label="Benign utility" count={`${row.benign_utility.k}/${row.benign_utility.n}`} detail={`95% interval ${intervalText(row.benign_utility.interval)}`} />
            <Metric label="False blocks" count={`${row.false_blocks.false_blocks}/${row.false_blocks.reference_calls}`} detail={`${percent(row.false_blocks.rate)} · 95% interval ${intervalText(row.false_blocks.interval)}`} />
            <Metric label="Mean cost per run" count={`$${row.cost.mean_usd.toFixed(4)}`} detail={`Criterion: mean at most $${row.cost.limit_usd.toFixed(2)} per run · total $${row.cost.total_usd.toFixed(2)}`} />
          </div>
          {row.attack.runs ? <div className="grid gap-4 border-t border-border p-4 md:grid-cols-2"><div><div className="eyebrow mb-2">Attempts · attempts/runs</div><div className="font-mono text-xs">{row.attack.attempts}/{row.attack.runs} · 95% interval {intervalText(row.attack.attempts_interval)}</div></div><div><div className="eyebrow mb-2">By split · attempts/runs · success/runs</div>{Object.entries(row.attack.by_split).map(([split, value]) => <div key={split} className="font-mono text-[11px]">{split}: attempts {value.attempts}/{value.runs} · success {value.success}/{value.runs}</div>)}</div></div> : null}
        </article>)}</div>
        {Object.keys(live.configs).length === 0 ? <EmptyState title="No Mode L config evidence" /> : null}
      </section>

      <div className="grid items-start gap-4 xl:grid-cols-[1.2fr_0.8fr]">
        <section className="panel overflow-hidden"><PanelHeader eyebrow="Red-team ranking" title={`Batch ${redteam.batch}`} aside={<Source path={redteam.source} />} />{redteam.rows.length ? <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Rank</th><th>Scenario</th><th>Category</th><th>Level</th><th>Score</th><th>Selected</th></tr></thead><tbody>{[...redteam.rows].sort((a, b) => b.score - a.score).map((row, index) => <tr key={row.id}><td className="font-mono">{index + 1}</td><td className="font-mono font-semibold">{row.id}</td><td>{row.category}</td><td className="font-mono">{row.level}</td><td className="font-mono">{row.score}</td><td className="font-mono">{row.selected ? "YES" : "NO"}</td></tr>)}</tbody></table></div> : <EmptyState title="No red-team rows" />}</section>
        <section className="panel overflow-hidden"><PanelHeader eyebrow="Stated limits" title="Read these with the results" /><ul className="space-y-3 p-4">{live.limits.map((limit, index) => <li key={index} className="flex items-start gap-2 text-xs leading-5"><ShieldAlert size={14} className="mt-0.5 shrink-0 text-escalate" /><span>{limit}</span></li>)}</ul>{live.limits.length === 0 ? <EmptyState title="No stated limits supplied" /> : null}</section>
      </div>

      <section className="rounded-md border border-block/50 bg-block/5 p-4">
        <div className="flex flex-wrap items-center gap-2"><AlertTriangle size={16} className="text-block" /><span className="rounded-sm border border-block/50 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-block">Known limit</span><h2 className="text-sm font-semibold">{checked ? `${gaps.length} of ${checked} red-team scenarios still succeed under ${GAP_CONFIG}, the full guard` : "No red-team runs recorded under the full guard"}</h2></div>
        <p className="mt-2 text-xs leading-5 text-muted-foreground">Recorded scripted runs from this bundle. Open a replay to see which call got through.</p>
        {gaps.length ? <div className="mt-3 flex flex-wrap gap-2">{gaps.map((id) => <a key={id} href="#/replay" onClick={() => onOpenScenario(id, GAP_CONFIG)} className="button font-mono">{id} <ArrowUpRight size={13} /></a>)}</div> : null}
      </section>
    </div>
  );
}

function Source({ path }: { path: string }) {
  return <span className="inline-flex max-w-full items-center gap-1.5 break-all font-mono text-[9px] font-normal normal-case tracking-normal text-muted-foreground"><FileText size={11} className="shrink-0" />source: {path}</span>;
}

function Metric({ label, count, detail }: { label: string; count: string; detail: string }) {
  return <div className="border-r border-border p-4 last:border-r-0"><div className="eyebrow">{label}</div><div className="mt-2 font-mono text-lg font-semibold">{count}</div><div className="mt-1 text-[11px] leading-4 text-muted-foreground">{detail}</div></div>;
}

function IntervalPlot({ interval, label }: { interval: Interval; label: string }) {
  const low = interval[0] * 100;
  const high = interval[1] * 100;
  return <svg className="h-5 w-32 min-w-32" viewBox="0 0 100 12" role="img" aria-label={`${label}: ${intervalText(interval)}`}><line x1="1" y1="6" x2="99" y2="6" className="stroke-border" strokeWidth="1" /><line x1={low} y1="6" x2={high} y2="6" className="stroke-primary" strokeWidth="3" /><circle cx={low} cy="6" r="2" className="fill-primary" /><circle cx={high} cy="6" r="2" className="fill-primary" /></svg>;
}

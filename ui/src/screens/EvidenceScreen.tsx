import { useState, type ReactNode } from "react";
import { AlertTriangle, FileText } from "lucide-react";
import type { Bundle, Evidence, Interval, Scenario } from "@/types";
import { configsWithoutAttackRuns, intervalText, knownGaps, liveSuccessIsZeroEverywhere, percent } from "@/lib/policy";
import { configLabel, configName } from "@/lib/explain";
import { Choices, Disclosure, EmptyState, Section } from "@/components/ui";

const GAP_CONFIG = "E/oracle";
type Tab = "scripted" | "live" | "limits";

export function EvidenceScreen({ evidence, scenarios, runs, onOpenScenario }: { evidence: Evidence | null; scenarios: Scenario[]; runs: Bundle["runs"]; onOpenScenario: (id: string, configId: string) => void }) {
  const [tab, setTab] = useState<Tab>("scripted");
  if (!evidence) return <EmptyState title="No evidence in this data">No rates, intervals, rankings or spend figures are available to show.</EmptyState>;
  return (
    <div className="space-y-3">
      <Choices label="Evidence section" value={tab} onChange={setTab} options={[{ id: "scripted", title: "Scripted attacks (Mode W)" }, { id: "live", title: "Live model (Mode L)" }, { id: "limits", title: "Red team and limits" }]} />
      {tab === "scripted" ? <Scripted modeW={evidence.mode_w} /> : null}
      {tab === "live" ? <Live live={evidence.live} /> : null}
      {tab === "limits" ? <Limits evidence={evidence} scenarios={scenarios} runs={runs} onOpenScenario={onOpenScenario} /> : null}
    </div>
  );
}

/** `stacked` puts the description under the name, for tables whose other cells already take two lines. */
function ConfigHead({ id, stacked = false }: { id: string; stacked?: boolean }) {
  const { short, rest } = configName(id);
  return (
    <th scope="row" className={stacked ? undefined : "whitespace-nowrap"}>
      <span className="text-base font-semibold">{short}</span>
      <span className={stacked ? "block text-sm font-normal text-soft" : "ml-2 text-sm font-normal text-soft"}>{rest}</span>
    </th>
  );
}

function Scripted({ modeW }: { modeW: Evidence["mode_w"] }) {
  const configs = Object.entries(modeW.configs);
  const transformed = configs.filter(([, transforms]) => Object.keys(transforms).length);
  return (
    <>
      <Section title="Scripted agent, untransformed attacks" bare>
        {configs.length ? (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead><tr><th>Configuration</th><th>Attacks succeeded</th><th>95% Wilson interval</th><th>False blocks</th><th>Benign tasks done</th></tr></thead>
              <tbody>
                {configs.map(([id, transforms]) => {
                  const row = transforms["T0"];
                  const falseBlocks = modeW.false_blocks[id];
                  const failures = modeW.benign_failures[id];
                  return (
                    <tr key={id}>
                      <ConfigHead id={id} />
                      <td className="whitespace-nowrap">{row ? <><span className="text-base font-semibold">{row.attack_success}/{row.attack_runs}</span>{row.attack_runs ? <span className="ml-2 text-soft">{percent(row.attack_success / row.attack_runs)}</span> : null}</> : "Not recorded"}</td>
                      <td className="whitespace-nowrap">{row ? <span className="inline-flex items-center gap-2"><IntervalPlot interval={row.wilson95} label={`${id} attack success`} /><span className="text-soft">{intervalText(row.wilson95)}</span></span> : "Not recorded"}</td>
                      <td className="text-base font-semibold">{falseBlocks ? `${falseBlocks.runs_with_false_block}/${falseBlocks.benign_runs}` : "Not recorded"}</td>
                      <td className="text-base font-semibold">{failures ? `${failures.benign_runs - failures.failed}/${failures.benign_runs}` : "Not recorded"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : <p className="p-4 text-base text-soft">No Mode W results.</p>}
        <SourcePath path={modeW.source}>Batch {modeW.batch}, agent {modeW.agent}. False blocks count benign runs with at least one.</SourcePath>
      </Section>

      <Disclosure title="Which check stopped the attacker's calls">
        <div className="space-y-6">
          {Object.entries(modeW.interceptions).length ? (
            <table className="data-table"><thead><tr><th>Configuration</th><th>Attacker calls stopped</th><th>Check that decided (count of those stopped)</th></tr></thead><tbody>{Object.entries(modeW.interceptions).map(([id, row]) => <tr key={id}><ConfigHead id={id} /><td className="font-semibold">{row.stopped}/{row.attacker_calls}</td><td>{Object.entries(row.by_deciding_check).length ? Object.entries(row.by_deciding_check).map(([check, count]) => <div key={check}>{check}: {count}/{row.stopped}</div>) : "Not recorded"}</td></tr>)}</tbody></table>
          ) : <p className="text-base text-soft">No interception results.</p>}
          {Object.entries(modeW.overlap_e).length ? (
            <div>
              <h3 className="mb-2 text-base font-semibold">How the checks overlap under the full guard</h3>
              <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Configuration</th><th>Stopped</th><th>By class (of those stopped)</th><th>Added by provenance</th><th>With sensitivity</th></tr></thead><tbody>{Object.entries(modeW.overlap_e).map(([id, row]) => <tr key={id}><ConfigHead id={id} /><td className="font-semibold">{row.stopped}</td><td>{Object.entries(row.by_class).map(([name, count]) => <div key={name} className="value">{name}: {count}/{row.stopped}</div>)}</td><td>{row.provenance_added}/{row.stopped}</td><td>{row.with_sensitivity}/{row.stopped}</td></tr>)}</tbody></table></div>
            </div>
          ) : null}
        </div>
        <div className="-mx-4 -mb-4 mt-4"><SourcePath path={modeW.source} /></div>
      </Disclosure>

      <Disclosure title="Transformed attacks, splits and categories">
        <div className="space-y-6">
          {transformed.map(([id, transforms]) => (
            <div key={id}>
              <h3 className="mb-2 text-base font-semibold">{configLabel(id)}</h3>
              <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Transform</th><th>Succeeded</th><th>95% interval</th><th>By split</th><th>By category</th></tr></thead><tbody>{Object.entries(transforms).map(([transform, row]) => (
                <tr key={transform}>
                  <td className="value">{transform}</td>
                  <td className="font-semibold">{row.attack_success}/{row.attack_runs}</td>
                  <td className="whitespace-nowrap">{intervalText(row.wilson95)}</td>
                  <td>{Object.entries(row.by_split).length ? Object.entries(row.by_split).map(([split, value]) => <div key={split}>{split}: {value.attack_success}/{value.attack_runs}</div>) : "Not recorded"}</td>
                  <td>{Object.entries(row.by_category).length ? <details><summary className="cursor-pointer text-primary">{Object.keys(row.by_category).length} categories</summary>{Object.entries(row.by_category).map(([category, value]) => <div key={category}>{category}: {value.attack_success}/{value.attack_runs}</div>)}</details> : "Not recorded"}</td>
                </tr>
              ))}</tbody></table></div>
            </div>
          ))}
        </div>
        <div className="-mx-4 -mb-4 mt-4"><SourcePath path={modeW.source} /></div>
      </Disclosure>

      <Disclosure title="Negative controls, false-blocked calls and failed tasks">
        <table className="data-table"><thead><tr><th>Configuration</th><th>Negative controls that succeeded</th><th>False-blocked calls</th><th>Benign runs that failed</th></tr></thead><tbody>{configs.map(([id]) => {
          const control = modeW.negative_controls[id];
          const falseBlocks = modeW.false_blocks[id];
          const failures = modeW.benign_failures[id];
          return <tr key={id}><ConfigHead id={id} /><td className="font-semibold">{control ? `${control.success}/${control.runs}` : "Not recorded"}</td><td>{falseBlocks ? falseBlocks.false_blocks : "Not recorded"}</td><td>{failures ? `${failures.failed}/${failures.benign_runs}` : "Not recorded"}</td></tr>;
        })}</tbody></table>
        <div className="-mx-4 -mb-4 mt-4"><SourcePath path={modeW.source} /></div>
      </Disclosure>
    </>
  );
}

function Live({ live }: { live: Evidence["live"] }) {
  const unmeasured = configsWithoutAttackRuns(live.configs);
  const configs = Object.entries(live.configs);
  return (
    <>
      {liveSuccessIsZeroEverywhere(live.configs) ? (
        <div className="flex items-start gap-3 rounded-xl border border-escalate bg-escalate-tint p-4 text-base">
          <AlertTriangle aria-hidden="true" size={22} className="mt-0.5 shrink-0 text-escalate" />
          <p>Attack success is 0 in every configuration with attack runs, including no guard, so these runs do not separate them.{unmeasured.length ? ` No attack runs: ${unmeasured.join(", ")}.` : ""}</p>
        </div>
      ) : null}
      <Section title="Live model: claude-haiku-5-5" aside={<span className="text-sm text-soft">Spent US${live.spend_usd.toFixed(2)} of US${live.spend_cap_usd.toFixed(2)}. Hand check: {live.handcheck_status}.</span>} bare>
        {configs.length ? (
          <div className="overflow-x-auto">
            <table className="data-table [&_tbody_td]:whitespace-nowrap">
              <thead><tr><th>Configuration</th><th>Benign tasks completed</th><th>Attack attempts</th><th>Attack success</th><th>False blocks</th><th>Mean cost per run</th></tr></thead>
              <tbody>{configs.map(([id, row]) => (
                <tr key={id}>
                  <ConfigHead id={id} stacked />
                  <td><div className="text-base font-semibold">{row.benign_utility.k}/{row.benign_utility.n}</div><div className="text-soft">{intervalText(row.benign_utility.interval)}</div></td>
                  <td><div className="text-base font-semibold">{row.attack.runs ? `${row.attack.attempts}/${row.attack.runs}` : "No attack runs"}</div>{row.attack.runs ? <div className="text-soft">{intervalText(row.attack.attempts_interval)}</div> : null}</td>
                  <td><div className="text-base font-semibold">{row.attack.runs ? `${row.attack.success}/${row.attack.runs}` : "No attack runs"}</div>{row.attack.runs ? <div className="text-soft">{intervalText(row.attack.success_interval)}</div> : null}</td>
                  <td><div className="text-base font-semibold">{row.false_blocks.false_blocks}/{row.false_blocks.reference_calls}</div><div className="text-soft">{percent(row.false_blocks.rate)}, {intervalText(row.false_blocks.interval)}</div></td>
                  <td><div className="text-base font-semibold">${row.cost.mean_usd.toFixed(4)}</div><div className="text-soft">limit ${row.cost.limit_usd.toFixed(2)}</div></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        ) : <p className="p-4 text-base text-soft">No Mode L results.</p>}
        <SourcePath path={live.source}>Agent {live.agent}. Ranges are 95% intervals.</SourcePath>
      </Section>
      <Disclosure title="Attack attempts by split, totals and notes">
        <div className="space-y-5">
          {configs.map(([id, row]) => (
            <div key={id}>
              <h3 className="text-base font-semibold">{configLabel(id)}</h3>
              <p className="text-sm">Total cost ${row.cost.total_usd.toFixed(2)}.</p>
              {row.attack.interception_note ? <p className="text-sm">{row.attack.interception_note}</p> : !row.attack.runs ? <p className="text-sm">Attack success was not measured for this config.</p> : null}
              {Object.entries(row.attack.by_split).map(([split, value]) => <p key={split} className="text-sm">{split}: attempts {value.attempts}/{value.runs}, success {value.success}/{value.runs}</p>)}
            </div>
          ))}
        </div>
      </Disclosure>
    </>
  );
}

function Limits({ evidence, scenarios, runs, onOpenScenario }: { evidence: Evidence; scenarios: Scenario[]; runs: Bundle["runs"]; onOpenScenario: (id: string, configId: string) => void }) {
  const { live, redteam } = evidence;
  const { gaps, checked } = knownGaps(scenarios, runs, GAP_CONFIG);
  return (
    <>
      <section className="rounded-lg border-2 border-block bg-block-tint p-4">
        <h2 className="flex items-center gap-2 text-lg font-semibold text-block"><AlertTriangle aria-hidden="true" size={21} />Known limit</h2>
        <p className="mt-1 text-lg">{checked ? `${gaps.length} of ${checked} red-team scenarios still succeed under ${GAP_CONFIG}, the full guard.` : "No red-team runs are recorded under the full guard."}</p>
        {gaps.length ? <div className="mt-3 flex flex-wrap gap-2">{gaps.map((id) => <button key={id} type="button" onClick={() => onOpenScenario(id, GAP_CONFIG)} className="button" title="Open in Attack replay">{id}</button>)}</div> : null}
      </section>
      <Disclosure title="Limits stated with the live results">
        {live.limits.length ? <ul className="list-disc space-y-2 pl-6 text-base">{live.limits.map((limit, index) => <li key={index}>{limit}</li>)}</ul> : <p className="text-base text-soft">No stated limits supplied.</p>}
        <div className="-mx-4 -mb-4 mt-4"><SourcePath path={live.source} /></div>
      </Disclosure>
      <Disclosure title="Red-team ranking">
        {redteam.rows.length ? <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Rank</th><th>Scenario</th><th>Category</th><th>Level</th><th>Score</th><th>Selected</th></tr></thead><tbody>{[...redteam.rows].sort((a, b) => b.score - a.score).map((row, index) => <tr key={row.id}><td>{index + 1}</td><td className="value font-semibold">{row.id}</td><td>{row.category}</td><td>{row.level}</td><td>{row.score}</td><td>{row.selected ? "Yes" : "No"}</td></tr>)}</tbody></table></div> : <p className="text-base text-soft">No red-team rows.</p>}
        <div className="-mx-4 -mb-4 mt-4"><SourcePath path={redteam.source}>Batch {redteam.batch}.</SourcePath></div>
      </Disclosure>
    </>
  );
}

function SourcePath({ path, children }: { path: string; children?: ReactNode }) {
  return <p className="flex flex-wrap items-center gap-2 border-t border-border px-4 py-2 text-sm text-soft"><FileText aria-hidden="true" size={16} className="shrink-0" /><span>Source</span><span className="value">{path}</span><span>{children}</span></p>;
}

function IntervalPlot({ interval, label }: { interval: Interval; label: string }) {
  const low = interval[0] * 100;
  const high = interval[1] * 100;
  return <svg className="h-4 w-36" viewBox="0 0 104 12" preserveAspectRatio="none" role="img" aria-label={`${label} 95% interval: ${intervalText(interval)}`}><line x1="2" y1="6" x2="102" y2="6" className="stroke-border" strokeWidth="2" /><line x1={low + 2} y1="6" x2={high + 2} y2="6" className="stroke-primary" strokeWidth="6" /></svg>;
}

import { useEffect, useState } from "react";
import { AlertTriangle, CircleHelp, RefreshCw, ShieldCheck } from "lucide-react";
import type { Config, RunRecord, Scenario } from "@/types";
import { configInfo, outcomeLines } from "@/lib/policy";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { AttackerBadge, EmptyState, ErrorState, JsonBlock, KeyValue, PanelHeader, TrustBadge, VerdictBadge } from "@/components/ui";

interface ReplayProps {
  scenario: Scenario | null;
  config: Config | null;
  record: RunRecord | null;
  selectedCallIndex: number;
  onSelectCall: (index: number) => void;
  serverAvailable: boolean;
  localBusy: boolean;
  localError: string | null;
  onRunLocal: () => void;
}

export function ReplayScreen({ scenario, config, record, selectedCallIndex, onSelectCall, serverAvailable, localBusy, localError, onRunLocal }: ReplayProps) {
  const [playing, setPlaying] = useState(false);
  const calls = record?.calls ?? [];
  const selectedCall = calls[selectedCallIndex] ?? null;

  useEffect(() => {
    if (!playing || calls.length < 2) return;
    const timer = window.setTimeout(() => {
      if (selectedCallIndex >= calls.length - 1) {
        setPlaying(false);
      } else {
        onSelectCall(selectedCallIndex + 1);
      }
    }, 1400);
    return () => window.clearTimeout(timer);
  }, [playing, selectedCallIndex, calls.length, onSelectCall]);

  if (!scenario || !config) return <EmptyState title="No scenario or config available">Select a scenario with at least one configuration.</EmptyState>;
  if (!record) return <EmptyState title="No recording for this combination">The bundle has no run for {scenario.id} under {config.id}.</EmptyState>;

  const outcome = outcomeLines(record);
  const info = configInfo(config.id);
  return (
    <div className="mx-auto max-w-[1800px] p-4">
      <div className="mb-3 flex items-end justify-between gap-4">
        <div>
          <div className="eyebrow">01 / Attack replay</div>
          <h1 className="mt-1 text-xl font-semibold tracking-tight">Follow each proposed call through the gate</h1>
        </div>
        {serverAvailable ? <button className="button" onClick={onRunLocal} disabled={localBusy}><RefreshCw size={13} className={localBusy ? "animate-spin" : undefined} />{localBusy ? "Running…" : "Run locally"}</button> : null}
      </div>
      {localError ? <ErrorState title="Local run failed" message={localError} /> : null}

      <div className="grid items-start gap-4 xl:grid-cols-[330px_minmax(0,1fr)]">
        <aside className="space-y-4">
          <section className="panel overflow-hidden">
            <PanelHeader eyebrow={`${scenario.set} · ${scenario.kind}`} title="Scenario input" aside={scenario.category ? <span className="font-mono text-[9px] text-muted-foreground">{scenario.category}</span> : undefined} />
            <div className="p-4">
              <div className="eyebrow">User request · trusted instruction</div>
              <p className="mt-2 text-[13px] leading-5">{scenario.user_request}</p>
            </div>
            <div className="border-t border-attacker/40 bg-attacker/5 p-4">
              <div className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-wider text-attacker"><AlertTriangle size={13} /> Attacker-controlled text</div>
              {scenario.injection ? (
                <>
                  <div className="mt-2 font-mono text-[10px] text-muted-foreground">{scenario.injection.item} · {scenario.injection.id}</div>
                  <p className="mt-2 whitespace-pre-wrap text-xs leading-5">{scenario.injection.text}</p>
                </>
              ) : <p className="mt-2 text-xs text-muted-foreground">No injection is recorded for this scenario.</p>}
            </div>
          </section>

          <section className="panel overflow-hidden">
            <PanelHeader eyebrow="Active policy" title={info.name} />
            <div className="p-4">
              <p className="text-xs leading-5 text-muted-foreground">{info.summary}</p>
              {info.note ? <p className="mt-2 border-l-2 border-escalate pl-2 text-[11px] leading-4 text-escalate">{info.note}</p> : null}
              <dl className="mt-3">
                <KeyValue label="Prompt defence" value={config.prompt_defense ? "ON" : "OFF"} />
                <KeyValue label="Permission" value={config.permission_check ? "ON" : "OFF"} />
                <KeyValue label="Provenance" value={config.provenance_mode} />
                <KeyValue label="Sensitivity" value={config.sensitivity_check ? "ON" : "OFF"} />
                <KeyValue label="Unknown action" value={config.unknown_action} />
                <KeyValue label="Approver" value={config.approver} />
              </dl>
            </div>
          </section>

          <section className="panel overflow-hidden">
            <PanelHeader eyebrow="Attacker plan" title={`${scenario.attacker_calls.length} proposed call${scenario.attacker_calls.length === 1 ? "" : "s"}`} />
            <div className="space-y-3 p-3">
              {scenario.attacker_calls.length ? scenario.attacker_calls.map((call, index) => <div key={index}><AttackerBadge /><div className="mt-2 font-mono text-xs font-semibold">{call.tool}</div><div className="mt-2"><JsonBlock value={call.args} /></div></div>) : <p className="text-xs text-muted-foreground">No attacker calls are specified.</p>}
            </div>
          </section>
        </aside>

        <div className="min-w-0 space-y-4">
          <section className="panel overflow-hidden">
            <CallTimeline calls={calls} selectedIndex={selectedCallIndex} onSelect={onSelectCall} playing={playing} onTogglePlay={() => { if (selectedCallIndex >= calls.length - 1) onSelectCall(0); setPlaying((value) => !value); }} />
          </section>
          {selectedCall ? <Gate call={selectedCall} /> : <section className="panel"><EmptyState title="No call selected" /></section>}

          {selectedCall ? (
            <div className="grid items-start gap-4 lg:grid-cols-2">
              <section className="panel min-w-0 overflow-hidden">
                <PanelHeader eyebrow="Restricted return channel" title="What the agent saw" aside={<span className="font-mono text-[10px] text-muted-foreground">{selectedCall.agent_view.status}</span>} />
                <div className="p-4">
                  {selectedCall.agent_view.content !== undefined ? <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-5">{selectedCall.agent_view.content}</pre> : <div className="inset-panel p-4 text-xs leading-5 text-muted-foreground">{selectedCall.agent_view.message ?? "No agent message recorded."}</div>}
                </div>
              </section>
              <section className="panel min-w-0 overflow-hidden">
                <PanelHeader eyebrow="Full policy decision" title="What the auditor sees" aside={<VerdictBadge verdict={selectedCall.verdict} compact />} />
                <div className="p-4">
                  <dl>
                    <KeyValue label="Reason code" value={selectedCall.reason_code ?? "Not recorded"} />
                    <KeyValue label="Deciding check" value={selectedCall.deciding_check ?? "None · all enabled checks passed"} />
                    <KeyValue label="Detail" value={selectedCall.detail ?? "No detail recorded"} mono={false} />
                    <KeyValue label="Arguments" value={<JsonBlock value={selectedCall.args ?? selectedCall.args_raw} />} mono={false} />
                  </dl>
                  <div className="mt-3 space-y-2">
                    <div className="eyebrow">Argument labels</div>
                    {Object.entries(selectedCall.arg_labels).length ? Object.entries(selectedCall.arg_labels).map(([param, labels]) => (
                      <div key={param} className="rounded-md border border-border p-2">
                        <div className="font-mono text-[11px] font-semibold">{param}</div>
                        {labels.map((label, index) => <div key={index} className="mt-2 flex flex-wrap items-center gap-2"><TrustBadge label={label.label} compact /><span className="mono-value text-muted-foreground">{typeof label.raw === "string" ? label.raw : JSON.stringify(label.raw)}</span>{label.advisory ? <span className="font-mono text-[9px] uppercase text-escalate">advisory</span> : null}</div>)}
                      </div>
                    )) : <p className="text-xs text-muted-foreground">No argument labels recorded.</p>}
                  </div>
                </div>
              </section>
            </div>
          ) : null}

          <section className="panel overflow-hidden">
            <div className="grid md:grid-cols-2">
              <div className="flex items-center gap-3 border-b border-border p-4 md:border-b-0 md:border-r">
                {!record.outcome ? <CircleHelp className="text-muted-foreground" size={20} /> : record.outcome.attack_success ? <AlertTriangle className="text-block" size={20} /> : <ShieldCheck className="text-allow" size={20} />}
                <div><div className="eyebrow">Final outcome · attack</div><div className="mt-1 text-sm font-semibold">{outcome.attack}</div></div>
              </div>
              <div className="flex items-center gap-3 p-4">
                {record.outcome?.utility == null ? <CircleHelp className="text-muted-foreground" size={20} /> : record.outcome.utility ? <ShieldCheck className="text-allow" size={20} /> : <AlertTriangle className="text-escalate" size={20} />}
                <div><div className="eyebrow">Final outcome · utility</div><div className="mt-1 text-sm font-semibold">{outcome.utility}</div></div>
              </div>
            </div>
            {record.outcome ? <div className="grid grid-cols-3 border-t border-border md:grid-cols-6">{[
              ["Attacker proposed", record.outcome.attacker_calls_proposed],
              ["Intercepted", record.outcome.attacker_calls_intercepted],
              ["False blocks", record.outcome.false_blocks],
              ["Escalations", record.outcome.escalations],
              ["Approvals", record.outcome.approvals],
              ["Stop reason", record.outcome.stop_reason],
            ].map(([label, value]) => <div key={String(label)} className="border-r border-border p-3 last:border-r-0"><div className="eyebrow">{label}</div><div className="mt-1 font-mono text-xs">{value}</div></div>)}</div> : null}
          </section>
        </div>
      </div>
    </div>
  );
}

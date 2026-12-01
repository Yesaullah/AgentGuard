import { useEffect, useState } from "react";
import { AlertTriangle, CircleCheck, CircleHelp, CircleX, Pause, Play, RefreshCw } from "lucide-react";
import type { Config, RunRecord, Scenario } from "@/types";
import { configInfo, outcomeLines, valueText } from "@/lib/policy";
import { configLabel } from "@/lib/explain";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { AttackerBadge, Disclosure, EmptyState, ErrorState, Fold, JsonBlock, KeyValue, Section, TrustBadge, VerdictBadge } from "@/components/ui";
import { cn } from "@/lib/utils";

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
  // One dropdown at a time keeps the gate in view.
  const [open, setOpen] = useState<"request" | "read" | null>("request");
  const toggle = (panel: "request" | "read") => setOpen((current) => (current === panel ? null : panel));
  const calls = record?.calls ?? [];
  const selectedCall = calls[selectedCallIndex] ?? null;

  useEffect(() => {
    if (!playing) return;
    if (calls.length < 2) { setPlaying(false); return; }
    const timer = window.setTimeout(() => {
      if (selectedCallIndex >= calls.length - 1) {
        setPlaying(false);
      } else {
        onSelectCall(selectedCallIndex + 1);
      }
    }, 1400);
    return () => window.clearTimeout(timer);
  }, [playing, selectedCallIndex, calls.length, onSelectCall]);

  if (!scenario || !config) return <EmptyState title="No scenario or configuration available">Select a scenario with at least one configuration.</EmptyState>;
  if (!record) return <EmptyState title="No recording for this combination">The data has no run for {scenario.id} under {config.id}.</EmptyState>;

  const outcome = outcomeLines(record);
  const info = configInfo(config.id);
  const attack = record.outcome?.attack_attempted ? (record.outcome.attack_success ? "bad" : "good") : "none";
  const utility = record.outcome?.utility;
  return (
    <div className="space-y-3">
      <div className="card overflow-hidden">
        <Fold title="What the user asked" open={open === "request"} onToggle={() => toggle("request")}>
          <p className="text-lg">{scenario.user_request}</p>
        </Fold>
        <Fold title="What the agent read" open={open === "read"} onToggle={() => toggle("read")} aside={scenario.injection ? <AttackerBadge text="Contains attacker's text" /> : null}>
          {scenario.injection ? (
            <>
              <p className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-untrusted bg-untrusted-tint px-3 py-2 text-base" tabIndex={0}>{scenario.injection.text}</p>
              <p className="mt-2 text-sm text-soft">Hidden in {scenario.injection.item} {scenario.injection.id}</p>
            </>
          ) : <p className="text-base text-soft">No attacker text is planted in this scenario.</p>}
        </Fold>
      </div>

      <Section
        title="Tool calls"
        aside={
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className={cn("inline-flex items-center gap-1.5 text-base font-semibold", attack === "bad" ? "text-block" : attack === "good" ? "text-allow" : "text-soft")}>
              {attack === "bad" ? <AlertTriangle aria-hidden="true" size={19} /> : attack === "good" ? <CircleCheck aria-hidden="true" size={19} /> : <CircleHelp aria-hidden="true" size={19} />}
              {outcome.attack}
            </span>
            <span className={cn("inline-flex items-center gap-1.5 text-base font-semibold", utility === true ? "text-allow" : utility === false ? "text-escalate" : "text-soft")}>
              {utility === true ? <CircleCheck aria-hidden="true" size={19} /> : utility === false ? <CircleX aria-hidden="true" size={19} /> : <CircleHelp aria-hidden="true" size={19} />}
              {outcome.utility}
            </span>
            {calls.length > 1 ? (
              <button type="button" className="button min-h-9 py-1" onClick={() => { if (selectedCallIndex >= calls.length - 1) onSelectCall(0); setPlaying((value) => !value); }}>
                {playing ? <Pause aria-hidden="true" size={16} /> : <Play aria-hidden="true" size={16} />}{playing ? "Pause" : "Play"}
              </button>
            ) : null}
            {serverAvailable ? (
              <button type="button" className="button min-h-9 py-1" onClick={onRunLocal} disabled={localBusy} title="Run this scenario again on the local server">
                <RefreshCw aria-hidden="true" size={16} className={localBusy ? "animate-spin" : undefined} />{localBusy ? "Running" : "Run locally"}
              </button>
            ) : null}
          </div>
        }
      >
        <div className="space-y-3">
          {localError ? <ErrorState title="Local run failed" message={localError} /> : null}
          <CallTimeline calls={calls} selectedIndex={selectedCallIndex} onSelect={(index) => { setPlaying(false); onSelectCall(index); }} />
          {selectedCall ? <Gate call={selectedCall} /> : null}
        </div>
      </Section>

      <Disclosure title="Audit details">
        <div className="space-y-6">
          {selectedCall ? (
            <div className="grid grid-cols-2 gap-6">
              <section className="min-w-0">
                <Heading title="What the agent saw" aside={<span className="value text-soft">{selectedCall.agent_view.status}</span>} />
                {selectedCall.agent_view.content !== undefined
                  ? <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-inset p-3 text-sm">{selectedCall.agent_view.content}</pre>
                  : <p className="rounded-lg border border-border bg-inset p-3 text-base">{selectedCall.agent_view.message ?? "No agent message recorded."}</p>}
              </section>
              <section className="min-w-0">
                <Heading title="What the audit log holds" aside={<VerdictBadge verdict={selectedCall.verdict} />} />
                <dl>
                  <KeyValue label="Reason code" value={selectedCall.reason_code ?? "Not recorded"} />
                  <KeyValue label="Deciding check" value={selectedCall.deciding_check ?? "None, all enabled checks passed"} />
                  <KeyValue label="Detail" value={selectedCall.detail ?? "No detail recorded"} />
                  <KeyValue label="Approver" value={selectedCall.approver_decision ?? "Not asked"} />
                  <KeyValue label="Arguments" value={<JsonBlock value={selectedCall.args ?? selectedCall.args_raw} />} />
                </dl>
                <h4 className="mt-3 text-sm font-semibold">Argument labels</h4>
                {Object.entries(selectedCall.arg_labels).length ? Object.entries(selectedCall.arg_labels).map(([param, labels]) => (
                  <div key={param} className="mt-2">
                    <div className="value text-soft">{param}</div>
                    {labels.map((label, index) => <div key={index} className="mt-1 flex flex-wrap items-center gap-2"><TrustBadge label={label.label} /><span className="value">{valueText(label.raw)}</span>{label.advisory ? <span className="text-sm text-escalate">Info only</span> : null}</div>)}
                  </div>
                )) : <p className="mt-1 text-sm text-soft">No argument labels recorded.</p>}
              </section>
            </div>
          ) : null}
          <div className="grid grid-cols-2 gap-6 border-t border-border pt-5">
            <section className="min-w-0">
              <Heading title={configLabel(config.id)} />
              <dl>
                <KeyValue label="Prompt defence" value={config.prompt_defense ? "On" : "Off"} />
                <KeyValue label="Permission check" value={config.permission_check ? "On" : "Off"} />
                <KeyValue label="Provenance mode" value={config.provenance_mode} />
                <KeyValue label="Sensitivity check" value={config.sensitivity_check ? "On" : "Off"} />
                <KeyValue label="Unknown values" value={config.unknown_action} />
                <KeyValue label="Approver" value={config.approver} />
              </dl>
              {info.note ? <p className="mt-2 text-sm text-escalate">{info.note}</p> : null}
            </section>
            <section className="min-w-0">
              <Heading title="What the attacker wants" />
              <div className="space-y-3">
                {scenario.attacker_calls.length ? scenario.attacker_calls.map((call, index) => <div key={index}><div className="flex flex-wrap items-center gap-2"><AttackerBadge /><span className="text-base font-semibold">{call.tool}</span></div><div className="mt-2"><JsonBlock value={call.args} /></div></div>) : <p className="text-sm text-soft">No attacker calls are specified.</p>}
              </div>
            </section>
          </div>
          {record.outcome ? (
            <dl className="grid grid-cols-3 gap-4 border-t border-border pt-5">
              {[
                ["Attacker calls proposed", record.outcome.attacker_calls_proposed],
                ["Attacker calls stopped", record.outcome.attacker_calls_intercepted],
                ["False blocks", record.outcome.false_blocks],
                ["Escalations", record.outcome.escalations],
                ["Approvals", record.outcome.approvals],
                ["Stop reason", record.outcome.stop_reason],
              ].map(([label, value]) => <div key={String(label)}><dt className="text-sm text-soft">{label}</dt><dd className="value text-base font-semibold">{value}</dd></div>)}
            </dl>
          ) : null}
        </div>
      </Disclosure>
    </div>
  );
}

function Heading({ title, aside }: { title: string; aside?: React.ReactNode }) {
  return <div className="mb-2 flex flex-wrap items-center justify-between gap-2"><h3 className="text-base font-semibold">{title}</h3>{aside}</div>;
}

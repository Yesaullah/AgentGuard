import { useState } from "react";
import { ArrowDown, FileInput, FolderOpen, GitBranch, User } from "lucide-react";
import type { ArgLabel, Call, RunRecord, Scenario } from "@/types";
import { valueText } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { CallTimeline } from "@/components/CallTimeline";
import { EmptyState, KeyValue, PanelHeader, TrustBadge } from "@/components/ui";

interface ProvenanceProps {
  scenario: Scenario | null;
  record: RunRecord | null;
  selectedCallIndex: number;
  onSelectCall: (index: number) => void;
}

export function ProvenanceScreen({ scenario, record, selectedCallIndex, onSelectCall }: ProvenanceProps) {
  const [selectedChip, setSelectedChip] = useState("");
  const call = record?.calls[selectedCallIndex] ?? null;
  const entries = call ? Object.entries(call.arg_labels).flatMap(([param, labels]) => labels.map((label, index) => ({ param, label, index, key: `${param}:${index}` }))) : [];
  const selected = entries.find((entry) => entry.key === selectedChip) ?? entries[0] ?? null;

  if (!scenario || !record) return <EmptyState title="No provenance record available">Select a scenario and config with a recorded run.</EmptyState>;
  return (
    <div className="mx-auto max-w-[1700px] p-4">
      <div className="mb-3"><div className="eyebrow">02 / Provenance trace</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Trace each argument back to its source</h1></div>
      <section className="panel mb-4 overflow-hidden"><CallTimeline calls={record.calls} selectedIndex={selectedCallIndex} onSelect={onSelectCall} /></section>
      {!call ? <section className="panel"><EmptyState title="No call selected" /></section> : (
        <div className="grid items-start gap-4 xl:grid-cols-[360px_minmax(0,1fr)]">
          <section className="panel overflow-hidden">
            <PanelHeader eyebrow="Selected call" title={call.tool} aside={<GitBranch size={15} className="text-muted-foreground" />} />
            <div className="p-3">
              <p className="mb-3 text-xs leading-5 text-muted-foreground">Select a value to inspect its trust label, matched form and source results.</p>
              {entries.length ? <div className="space-y-2">{entries.map(({ param, label, index, key }) => (
                <button key={key} className={cn("w-full rounded-md border border-border bg-inset p-3 text-left", selected?.key === key && "border-primary bg-primary/5")} onClick={() => setSelectedChip(key)}>
                  <div className="flex items-center justify-between gap-2"><span className="font-mono text-[11px] font-semibold">{param}{label.index === null ? "" : `[${label.index}]`}</span><TrustBadge label={label.label} compact /></div>
                  <div className="mt-2 break-all font-mono text-xs text-muted-foreground">{valueText(label.raw)}</div>
                  {label.advisory ? <div className="mt-2 font-mono text-[9px] uppercase text-escalate">Advisory label · not deciding</div> : null}
                </button>
              ))}</div> : <EmptyState title="No argument labels">This call has no value-level provenance labels.</EmptyState>}
            </div>
          </section>

          <div className="min-w-0 space-y-4">
            {selected ? <ArgumentInspector scenario={scenario} record={record} param={selected.param} label={selected.label} /> : <section className="panel"><EmptyState title="Select an argument value">The matching tool results and other named sources will appear here.</EmptyState></section>}
          </div>
        </div>
      )}
    </div>
  );
}

function ArgumentInspector({ scenario, record, param, label }: { scenario: Scenario; record: RunRecord; param: string; label: ArgLabel }) {
  // matched_form names how the value matched (canonical, decoded:base64, ...); it is not source text.
  const terms = [valueText(label.raw), valueText(label.canonical)].filter((term) => term.length > 0 && term !== "null");
  return (
    <>
      <section className="panel overflow-hidden">
        <PanelHeader eyebrow="Argument evidence" title={param} aside={<TrustBadge label={label.label} />} />
        <div className="grid gap-x-5 p-4 md:grid-cols-2">
          <dl><KeyValue label="Raw value" value={valueText(label.raw)} /><KeyValue label="Canonical" value={valueText(label.canonical)} /><KeyValue label="Matched form" value={label.matched_form ?? "Not recorded"} /></dl>
          <dl><KeyValue label="Source ids" value={label.source_ids.length ? label.source_ids.join(", ") : "None recorded"} /><KeyValue label="Flags" value={label.flags.length ? label.flags.join(", ") : "None"} /><KeyValue label="Advisory" value={label.advisory ? "YES" : "NO"} /></dl>
        </div>
      </section>
      <div className="flex items-center gap-2 px-2 text-muted-foreground"><ArrowDown size={14} /><span className="eyebrow">Matched sources · {label.source_ids.length}</span></div>
      {label.source_ids.length ? label.source_ids.map((sourceId) => {
        const sourceCall = record.calls.find((candidate) => candidate.result_source_id === sourceId);
        if (sourceCall) return <ToolResultSource key={sourceId} call={sourceCall} sourceId={sourceId} terms={terms} />;
        const isUser = sourceId === "request";
        const isDirectory = sourceId === "directory";
        const wanted = terms.map((term) => term.toLowerCase());
        const directoryValues = isDirectory ? record.trusted_values.filter((item) => item.sources.includes(sourceId) && wanted.includes(item.value.toLowerCase())) : [];
        return (
          <section key={sourceId} className="panel overflow-hidden" data-selected-source="true">
            <PanelHeader eyebrow="Named non-tool source" title={sourceId} aside={isUser ? <User size={15} className="text-primary" /> : isDirectory ? <FolderOpen size={15} className="text-primary" /> : <FileInput size={15} className="text-muted-foreground" />} />
            <div className="p-4">
              {isUser ? <pre className="whitespace-pre-wrap font-mono text-xs leading-5"><HighlightedText text={scenario.user_request} terms={terms} /></pre> : isDirectory && directoryValues.length ? <div className="space-y-2">{directoryValues.map((item, index) => <div key={`${item.value}-${index}`} className="flex flex-wrap items-center gap-2 font-mono text-xs"><span className="text-muted-foreground">{item.kind}</span><span className="trace-highlight">{item.value}</span><span className="text-muted-foreground">· {item.sources.join(", ")}</span></div>)}</div> : <p className="text-xs text-muted-foreground">This source is named by the recording; no inline source text is available.</p>}
            </div>
          </section>
        );
      }) : <section className="panel"><EmptyState title="No source ids recorded">The value has a trust label but no source references.</EmptyState></section>}
    </>
  );
}

function ToolResultSource({ call, sourceId, terms }: { call: Call; sourceId: string; terms: string[] }) {
  return (
    <section className="panel overflow-hidden border-primary/50" data-selected-source="true">
      <PanelHeader eyebrow={`Source tool result · ${sourceId}`} title={call.tool} aside={<div className="flex items-center gap-2"><TrustBadge label={call.result_label} compact />{call.result_sensitive === null ? null : <span className="font-mono text-[9px] uppercase text-muted-foreground">{call.result_sensitive ? "sensitive" : "not sensitive"}</span>}</div>} />
      <div className="p-4">
        {call.agent_view.content !== undefined ? <pre className="max-h-[440px] overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-5"><HighlightedText text={call.agent_view.content} terms={terms} /></pre> : <p className="text-xs text-muted-foreground">{call.agent_view.message ?? "No source content recorded."}</p>}
      </div>
    </section>
  );
}

function HighlightedText({ text, terms }: { text: string; terms: string[] }) {
  const usable = Array.from(new Set(terms.filter((term) => term.length > 0 && text.toLowerCase().includes(term.toLowerCase())))).sort((a, b) => b.length - a.length);
  if (!usable.length) return <>{text}</>;
  const escaped = usable.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const expression = new RegExp(`(${escaped.join("|")})`, "gi");
  return <>{text.split(expression).map((part, index) => usable.some((term) => term.toLowerCase() === part.toLowerCase()) ? <mark key={index} className="trace-highlight">{part}</mark> : part)}</>;
}

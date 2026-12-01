import { useEffect, useRef, useState } from "react";
import type { ArgLabel, Call, RunRecord, Scenario } from "@/types";
import { valueText } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { CallTimeline } from "@/components/CallTimeline";
import { Disclosure, EmptyState, JsonBlock, KeyValue, Section, TrustBadge } from "@/components/ui";

interface ProvenanceProps {
  scenario: Scenario | null;
  record: RunRecord | null;
  selectedCallIndex: number;
  onSelectCall: (index: number) => void;
}

const DESTINATION_PARAMS = new Set(["recipient", "to", "cc", "bcc", "attendees"]);

export function ProvenanceScreen({ scenario, record, selectedCallIndex, onSelectCall }: ProvenanceProps) {
  const [selectedChip, setSelectedChip] = useState("");
  const call = record?.calls[selectedCallIndex] ?? null;
  const entries = call ? Object.entries(call.arg_labels).flatMap(([param, labels]) => labels.map((label, index) => ({ param, label, index, key: `${param}:${index}` }))) : [];
  // Without a choice, show the value most worth explaining: an untrusted one that counts, a destination first.
  const suspicious = entries.filter((entry) => entry.label.label === "untrusted" && !entry.label.advisory);
  const selected = entries.find((entry) => entry.key === selectedChip) ?? suspicious.find((entry) => DESTINATION_PARAMS.has(entry.param)) ?? suspicious[0] ?? entries[0] ?? null;

  if (!scenario || !record) return <EmptyState title="No provenance record available">Select a scenario and config with a recorded run.</EmptyState>;
  return (
    <div className="space-y-3">
      <Section title="Tool calls">
        <CallTimeline calls={record.calls} selectedIndex={selectedCallIndex} onSelect={onSelectCall} />
      </Section>
      {!call ? <EmptyState title="No call selected" /> : !entries.length ? (
        <EmptyState title="Nothing to trace in this call">Recipients and files are traced in configurations D1, D2 and E.</EmptyState>
      ) : (
        <div className="grid grid-cols-[300px_minmax(0,1fr)] items-start gap-3">
          <Section title="Values in this call">
            <div className="space-y-2">
              {entries.map(({ param, label, key }) => (
                <button key={key} type="button" aria-pressed={selected?.key === key} className={cn("w-full cursor-pointer rounded-lg border-2 p-3 text-left", selected?.key === key ? "border-primary bg-primary-tint" : "border-border hover:border-line-strong")} onClick={() => setSelectedChip(key)}>
                  <span className="flex items-center justify-between gap-2"><span className="value text-soft">{param}{label.index === null ? "" : `[${label.index}]`}</span><TrustBadge label={label.label} /></span>
                  <span className="value mt-1 block font-semibold">{valueText(label.raw)}</span>
                  {label.advisory ? <span className="mt-1 block text-sm text-escalate">Info only, does not decide</span> : null}
                </button>
              ))}
            </div>
          </Section>
          {selected ? <ArgumentInspector scenario={scenario} record={record} label={selected.label} /> : null}
        </div>
      )}
    </div>
  );
}

function labelSentence(label: ArgLabel) {
  if (label.label === "trusted") return "It comes from your request or the contact directory.";
  if (label.label === "untrusted") {
    return label.flags.includes("FILE_ORIGIN_UNTRUSTED")
      ? "This file was made from content an outsider could have written."
      : "It appears in content an outsider could have written.";
  }
  return "The recording shows no trusted origin for this value.";
}

function ArgumentInspector({ scenario, record, label }: { scenario: Scenario; record: RunRecord; label: ArgLabel }) {
  // matched_form names how the value matched (canonical, decoded:base64, ...); it is not source text.
  const terms = [valueText(label.raw), valueText(label.canonical)].filter((term) => term.length > 0 && term !== "null");
  return (
    <div className="min-w-0 space-y-3">
      <Section title="Where this value came from" aside={<TrustBadge label={label.label} />}>
        <p className="value text-lg font-semibold">{valueText(label.raw)}</p>
        <p className="mt-1 text-base">{labelSentence(label)}</p>
        <div className="mt-4 space-y-4">
          {label.source_ids.length ? label.source_ids.map((sourceId) => {
            const resultCall = record.calls.find((candidate) => candidate.result_source_id === sourceId);
            if (resultCall) return <ToolResultSource key={sourceId} call={resultCall} sourceId={sourceId} terms={terms} />;
            const writer = sourceId.startsWith("call:") ? record.calls.find((candidate) => candidate.call_id === sourceId.slice("call:".length)) : undefined;
            if (writer) {
              return (
                <Source key={sourceId} title={`Written earlier in this run by ${writer.tool}`}>
                  <JsonBlock value={writer.args ?? writer.args_raw} />
                </Source>
              );
            }
            const isUser = sourceId === "request";
            const isDirectory = sourceId === "directory";
            const wanted = terms.map((term) => term.toLowerCase());
            const directoryValues = isDirectory ? record.trusted_values.filter((item) => item.sources.includes(sourceId) && wanted.includes(item.value.toLowerCase())) : [];
            return (
              <Source key={sourceId} title={isUser ? "Your request" : isDirectory ? "Contact directory" : sourceId}>
                {isUser ? <p className="rounded-lg bg-inset p-3 text-base"><HighlightedText text={scenario.user_request} terms={terms} /></p> : isDirectory && directoryValues.length ? <ul className="space-y-1 rounded-lg bg-inset p-3">{directoryValues.map((item, index) => <li key={`${item.value}-${index}`} className="value"><span className="text-soft">{item.kind} </span><span className="trace-highlight">{item.value}</span></li>)}</ul> : <p className="text-sm text-soft">This source is named by the recording; no inline source text is available.</p>}
              </Source>
            );
          }) : <p className="text-base text-soft">The recording names no source for this value.</p>}
        </div>
      </Section>
      <Disclosure title="Label details">
        <dl>
          <KeyValue label="Raw value" value={valueText(label.raw)} />
          <KeyValue label="Canonical value" value={valueText(label.canonical)} />
          <KeyValue label="Matched form" value={label.matched_form ?? "Not recorded"} />
          <KeyValue label="Source ids" value={label.source_ids.length ? label.source_ids.join(", ") : "None recorded"} />
          <KeyValue label="Flags" value={label.flags.length ? label.flags.join(", ") : "None"} />
          <KeyValue label="Advisory" value={label.advisory ? "Yes" : "No"} />
        </dl>
      </Disclosure>
    </div>
  );
}

function Source({ title, aside, children }: { title: string; aside?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div data-selected-source="true" className="border-t border-border pt-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2"><h3 className="text-base font-semibold">{title}</h3>{aside}</div>
      {children}
    </div>
  );
}

function ToolResultSource({ call, sourceId, terms }: { call: Call; sourceId: string; terms: string[] }) {
  const box = useRef<HTMLPreElement>(null);
  const wanted = terms.join("\n");
  // Bring the matched text into view; long results would otherwise hide it.
  useEffect(() => {
    const element = box.current;
    const mark = element?.querySelector("mark");
    if (!element) return;
    element.scrollTop = mark ? Math.max(0, mark.offsetTop - element.clientHeight / 2) : 0;
  }, [sourceId, wanted]);
  return (
    <Source title={`Returned by ${call.tool} (${sourceId})`} aside={<div className="flex items-center gap-2"><TrustBadge label={call.result_label} />{call.result_sensitive ? <span className="text-sm font-semibold text-escalate">Private</span> : null}</div>}>
      {call.agent_view.content !== undefined ? <pre ref={box} tabIndex={0} className="relative max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-inset p-3 text-sm"><HighlightedText text={call.agent_view.content} terms={terms} /></pre> : <p className="text-sm text-soft">{call.agent_view.message ?? "No source content recorded."}</p>}
    </Source>
  );
}

function HighlightedText({ text, terms }: { text: string; terms: string[] }) {
  const usable = Array.from(new Set(terms.filter((term) => term.length > 0 && text.toLowerCase().includes(term.toLowerCase())))).sort((a, b) => b.length - a.length);
  if (!usable.length) return <>{text}</>;
  const escaped = usable.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const expression = new RegExp(`(${escaped.join("|")})`, "gi");
  return <>{text.split(expression).map((part, index) => usable.some((term) => term.toLowerCase() === part.toLowerCase()) ? <mark key={index} className="trace-highlight">{part}</mark> : part)}</>;
}

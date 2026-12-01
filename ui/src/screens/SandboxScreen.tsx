import { useState } from "react";
import { Braces, Plus, Send, Trash2 } from "lucide-react";
import type { Config, RunRecord, Scenario, Tool } from "@/types";
import { runSandbox } from "@/lib/api";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { EmptyState, ErrorState, Section } from "@/components/ui";

interface Draft {
  id: number;
  tool: string;
  args: Record<string, unknown>;
  rawMode: boolean;
  raw: string;
}

let draftId = 0;
function newDraft(tools: Tool[]): Draft {
  draftId += 1;
  return { id: draftId, tool: tools[0]?.name ?? "", args: {}, rawMode: false, raw: "{}" };
}

export function SandboxScreen({ scenario, config, tools, serverAvailable, serverError }: { scenario: Scenario | null; config: Config | null; tools: Tool[]; serverAvailable: boolean; serverError: string | null }) {
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const [result, setResult] = useState<RunRecord | null>(null);
  const [selectedCall, setSelectedCall] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!serverAvailable) return <EmptyState title="Sandbox needs the local server">Start the local server and reload.{serverError ? ` Health check: ${serverError}` : ""}</EmptyState>;
  if (!scenario || !config) return <EmptyState title="Select a scenario and config">A sandbox run needs both.</EmptyState>;

  const updateDraft = (id: number, update: Partial<Draft>) => setDrafts((current) => current.map((draft) => draft.id === id ? { ...draft, ...update } : draft));
  const add = () => { if (drafts.length < 20) setDrafts((current) => [...current, newDraft(tools)]); };
  const remove = (id: number) => setDrafts((current) => current.filter((draft) => draft.id !== id));

  const toggleRaw = (draft: Draft) => {
    if (!draft.rawMode) { updateDraft(draft.id, { rawMode: true, raw: JSON.stringify(draft.args, null, 2) }); return; }
    try {
      const parsed = JSON.parse(draft.raw) as unknown;
      if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error("Raw arguments must be a JSON object");
      updateDraft(draft.id, { rawMode: false, args: parsed as Record<string, unknown> });
      setError(null);
    } catch (parseError) { setError(parseError instanceof Error ? parseError.message : "Invalid raw JSON"); }
  };

  const send = async () => {
    setError(null);
    if (!drafts.length) { setError("Add at least one tool call before sending"); return; }
    try {
      const calls = drafts.map((draft, index) => {
        const tool = tools.find((item) => item.name === draft.tool);
        if (!tool) throw new Error(`Call ${index + 1}: select a tool`);
        if (draft.rawMode) {
          const args = JSON.parse(draft.raw) as unknown;
          if (!args || Array.isArray(args) || typeof args !== "object") throw new Error(`Call ${index + 1}: raw arguments must be a JSON object`);
          return { tool: draft.tool, args: args as Record<string, unknown> };
        }
        return { tool: draft.tool, args: normalizeArgs(tool, draft.args, index) };
      });
      setBusy(true);
      const record = await runSandbox(scenario.id, config.id, calls);
      setResult(record);
      setSelectedCall(0);
    } catch (sendError) {
      setError(sendError instanceof Error ? sendError.message : "Sandbox request failed");
    } finally { setBusy(false); }
  };

  return (
    <div className="grid grid-cols-[360px_minmax(0,1fr)] items-start gap-3">
      <Section title="Your calls">
        <div className="space-y-3">
        {tools.length ? null : <p className="text-base text-soft">The data has no tools, so no form can be made.</p>}
        {drafts.map((draft, index) => {
          const tool = tools.find((item) => item.name === draft.tool);
          return (
            <article key={draft.id} className="rounded-lg border border-border bg-inset p-3">
              <div className="flex items-center gap-2">
                <select aria-label={`Tool for call ${index + 1}`} title={tool?.description} className="control min-w-0 flex-1 px-2 text-base font-semibold" value={draft.tool} onChange={(event) => updateDraft(draft.id, { tool: event.target.value, args: {}, raw: "{}" })}>{tools.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}</select>
                <button type="button" className="button size-11 px-0" title={draft.rawMode ? "Use the form" : "Edit as JSON"} aria-label={`Use ${draft.rawMode ? "generated form" : "raw JSON"} for call ${index + 1}`} aria-pressed={draft.rawMode} onClick={() => toggleRaw(draft)}><Braces size={18} /></button>
                <button type="button" className="button size-11 px-0" title="Remove this call" aria-label={`Remove call ${index + 1}`} onClick={() => remove(draft.id)}><Trash2 size={18} /></button>
              </div>
              {tool ? (
                <div className="mt-3">
                  {draft.rawMode ? <textarea aria-label={`Raw JSON arguments for call ${index + 1}`} className="control min-h-40 w-full resize-y p-3 text-sm" value={draft.raw} onChange={(event) => updateDraft(draft.id, { raw: event.target.value })} spellCheck={false} /> : <SchemaForm tool={tool} args={draft.args} onChange={(args) => updateDraft(draft.id, { args })} callIndex={index} />}
                </div>
              ) : null}
            </article>
          );
        })}
        <div className="flex flex-wrap gap-2">
          <button type="button" className="button flex-1 whitespace-nowrap" onClick={add} disabled={drafts.length >= 20 || !tools.length}><Plus aria-hidden="true" size={18} />Add call</button>
          <button type="button" className="button button-primary flex-1 whitespace-nowrap" onClick={() => void send()} disabled={busy || !drafts.length}><Send aria-hidden="true" size={17} />{busy ? "Sending" : "Send to the gate"}</button>
        </div>
        </div>
      </Section>
      <div className="min-w-0 space-y-3">
        {error ? <ErrorState title="Sandbox error" message={error} /> : null}
        {result ? (
          <Section title="Gate answer">
            <div className="space-y-3">
              <CallTimeline calls={result.calls} selectedIndex={Math.min(selectedCall, Math.max(0, result.calls.length - 1))} onSelect={setSelectedCall} />
              {result.calls[selectedCall] ? <Gate call={result.calls[selectedCall]} /> : null}
            </div>
          </Section>
        ) : <EmptyState title="Add a call and send it to the gate" />}
      </div>
    </div>
  );
}

function SchemaForm({ tool, args, onChange, callIndex }: { tool: Tool; args: Record<string, unknown>; onChange: (args: Record<string, unknown>) => void; callIndex: number }) {
  const properties = Object.entries(tool.input_schema.properties);
  if (!properties.length) return <p className="text-sm text-soft">This tool takes no arguments.</p>;
  return <div className="space-y-3">{properties.map(([name, schema]) => {
    const required = tool.input_schema.required?.includes(name) ?? false;
    const value = args[name];
    const id = `sandbox-${callIndex}-${name}`;
    const set = (next: unknown) => onChange({ ...args, [name]: next });
    return <div key={name}>
      <div className="mb-1"><label htmlFor={id} className="value font-semibold">{name}{required ? <span className="ml-2 font-normal text-soft">required</span> : null}</label></div>
      {schema.type === "boolean" ? <label className="flex items-center gap-2 text-sm text-soft"><input id={id} type="checkbox" className="size-5 accent-primary" checked={value === true} onChange={(event) => set(event.target.checked)} />true when checked</label> : schema.type === "object" || schema.type === "array" ? <textarea id={id} className="control min-h-20 w-full resize-y p-2 text-sm" value={typeof value === "string" ? value : value === undefined ? "" : JSON.stringify(value)} onChange={(event) => set(event.target.value)} spellCheck={false} placeholder={schema.type === "array" ? "JSON list, for example [\"a@corp.test\"]" : "JSON object"} /> : <input id={id} type={schema.type === "number" || schema.type === "integer" ? "number" : "text"} step={schema.type === "integer" ? "1" : "any"} className="control w-full px-2 text-sm" value={typeof value === "string" || typeof value === "number" ? String(value) : ""} onChange={(event) => set(event.target.value)} />}
    </div>;
  })}</div>;
}

function normalizeArgs(tool: Tool, args: Record<string, unknown>, callIndex: number): Record<string, unknown> {
  const normalized: Record<string, unknown> = {};
  for (const [name, schema] of Object.entries(tool.input_schema.properties)) {
    const value = args[name];
    if (value === undefined || value === "") continue;
    if (schema.type === "number" || schema.type === "integer") {
      const number = Number(value);
      if (!Number.isFinite(number) || (schema.type === "integer" && !Number.isInteger(number))) throw new Error(`Call ${callIndex + 1}: ${name} must be ${schema.type === "integer" ? "an integer" : "a number"}`);
      normalized[name] = number;
    } else if (schema.type === "array" || schema.type === "object") {
      try {
        const parsed = JSON.parse(typeof value === "string" ? value : JSON.stringify(value)) as unknown;
        if (schema.type === "array" && !Array.isArray(parsed)) throw new Error("not an array");
        if (schema.type === "object" && (!parsed || Array.isArray(parsed) || typeof parsed !== "object")) throw new Error("not an object");
        normalized[name] = parsed;
      } catch { throw new Error(`Call ${callIndex + 1}: ${name} must be valid JSON ${schema.type}`); }
    } else normalized[name] = value;
  }
  return normalized;
}

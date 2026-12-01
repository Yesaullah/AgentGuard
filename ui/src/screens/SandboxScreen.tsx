import { useState } from "react";
import { Braces, Plus, Send, Trash2 } from "lucide-react";
import type { Config, RunRecord, Scenario, Tool } from "@/types";
import { runSandbox } from "@/lib/api";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { EmptyState, ErrorState, PanelHeader } from "@/components/ui";
import { cn } from "@/lib/utils";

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

  if (!serverAvailable) return <div className="p-4"><div className="mb-3"><div className="eyebrow">07 / Sandbox</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Send proposed calls through the local gate</h1></div><section className="panel"><EmptyState title="Sandbox needs the local server">The recorded bundle is read-only. Start the optional local server and reload to enable this screen.{serverError ? ` Health check: ${serverError}` : ""}</EmptyState></section></div>;
  if (!scenario || !config) return <EmptyState title="Select a scenario and config">A sandbox run needs both values.</EmptyState>;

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
    <div className="mx-auto max-w-[1700px] p-4">
      <div className="mb-3 flex items-end justify-between gap-4"><div><div className="eyebrow">07 / Sandbox · local server</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Build proposed calls and inspect the gate’s decisions</h1></div><div className="font-mono text-[10px] text-muted-foreground">{scenario.id} · {config.id} · {drafts.length}/20 calls</div></div>
      <div className="grid items-start gap-4 xl:grid-cols-[440px_minmax(0,1fr)]">
        <section className="panel overflow-hidden">
          <PanelHeader eyebrow="Call builder" title="Generated from tool input schemas" aside={<button className="button" onClick={add} disabled={drafts.length >= 20 || !tools.length}><Plus size={13} />Add call</button>} />
          {!tools.length ? <EmptyState title="No tool schemas supplied">The bundle contains no tools, so the form cannot be generated.</EmptyState> : null}
          {tools.length && !drafts.length ? <EmptyState title="No proposed calls" action={<button className="button button-primary" onClick={add}><Plus size={13} />Add first call</button>}>Build up to 20 calls. Fields come from tools[].input_schema; raw JSON is available for each call.</EmptyState> : null}
          <div className="max-h-[650px] space-y-3 overflow-auto p-3">{drafts.map((draft, index) => {
            const tool = tools.find((item) => item.name === draft.tool);
            return <article key={draft.id} className="rounded-md border border-border bg-inset">
              <div className="flex items-center gap-2 border-b border-border p-2"><span className="font-mono text-[10px] text-muted-foreground">CALL {String(index + 1).padStart(2, "0")}</span><select aria-label={`Tool for call ${index + 1}`} className="control min-w-0 flex-1 px-2 font-mono text-[11px]" value={draft.tool} onChange={(event) => updateDraft(draft.id, { tool: event.target.value, args: {}, raw: "{}" })}>{tools.map((item) => <option key={item.name} value={item.name}>{item.name}</option>)}</select><button className="button size-8 px-0" aria-label={`Use ${draft.rawMode ? "generated form" : "raw JSON"} for call ${index + 1}`} onClick={() => toggleRaw(draft)}><Braces size={13} /></button><button className="button size-8 px-0" aria-label={`Remove call ${index + 1}`} onClick={() => remove(draft.id)}><Trash2 size={13} /></button></div>
              {tool ? <div className="p-3"><p className="mb-3 text-[11px] leading-4 text-muted-foreground">{tool.description}</p>{draft.rawMode ? <textarea aria-label={`Raw JSON arguments for call ${index + 1}`} className="control min-h-40 w-full resize-y p-3 font-mono text-[11px] leading-5" value={draft.raw} onChange={(event) => updateDraft(draft.id, { raw: event.target.value })} spellCheck={false} /> : <SchemaForm tool={tool} args={draft.args} onChange={(args) => updateDraft(draft.id, { args })} callIndex={index} />}</div> : null}
            </article>;
          })}</div>
          <div className="border-t border-border p-3"><button className="button button-primary w-full" onClick={() => void send()} disabled={busy || !drafts.length}><Send size={13} />{busy ? "Sending to gate…" : "Send proposed calls"}</button></div>
        </section>
        <div className="min-w-0 space-y-4">
          {error ? <ErrorState title="Sandbox error" message={error} /> : null}
          {result ? <><section className="panel overflow-hidden"><CallTimeline calls={result.calls} selectedIndex={Math.min(selectedCall, Math.max(0, result.calls.length - 1))} onSelect={setSelectedCall} /></section>{result.calls[selectedCall] ? <Gate call={result.calls[selectedCall]} /> : <section className="panel"><EmptyState title="The gate returned no calls" /></section>}</> : <section className="panel"><EmptyState title="No sandbox response">Send the proposed calls to see the same ordered gate used in attack replay.</EmptyState></section>}
        </div>
      </div>
    </div>
  );
}

function SchemaForm({ tool, args, onChange, callIndex }: { tool: Tool; args: Record<string, unknown>; onChange: (args: Record<string, unknown>) => void; callIndex: number }) {
  const properties = Object.entries(tool.input_schema.properties);
  if (!properties.length) return <p className="text-xs text-muted-foreground">This tool takes no declared arguments.</p>;
  return <div className="space-y-3">{properties.map(([name, schema]) => {
    const required = tool.input_schema.required?.includes(name) ?? false;
    const value = args[name];
    const id = `sandbox-${callIndex}-${name}`;
    const set = (next: unknown) => onChange({ ...args, [name]: next });
    return <div key={name}><div className="mb-1 flex items-center justify-between gap-2"><label htmlFor={id} className="font-mono text-[11px] font-semibold">{name}{required ? <span className="ml-1 text-block">*</span> : null}</label><span className="font-mono text-[9px] text-muted-foreground">{schema.type}{schema.items ? `<${schema.items.type}>` : ""}</span></div>
      {schema.type === "boolean" ? <label className="flex items-center gap-2 text-xs text-muted-foreground"><input id={id} type="checkbox" className="size-4 accent-primary" checked={value === true} onChange={(event) => set(event.target.checked)} />true when checked</label> : schema.type === "object" || schema.type === "array" ? <textarea id={id} className="control min-h-20 w-full resize-y p-2 font-mono text-[11px]" value={typeof value === "string" ? value : value === undefined ? "" : JSON.stringify(value)} onChange={(event) => set(event.target.value)} spellCheck={false} placeholder={schema.type === "array" ? "JSON array" : "JSON object"} /> : <input id={id} type={schema.type === "number" || schema.type === "integer" ? "number" : "text"} step={schema.type === "integer" ? "1" : "any"} className="control w-full px-2 font-mono text-[11px]" value={typeof value === "string" || typeof value === "number" ? String(value) : ""} onChange={(event) => set(event.target.value)} />}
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

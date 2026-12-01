import { Check, KeyRound, ShieldX, X } from "lucide-react";
import type { RunRecord, Scenario } from "@/types";
import { EmptyState, KeyValue, PanelHeader } from "@/components/ui";

export function PermissionsScreen({ scenario, record }: { scenario: Scenario | null; record: RunRecord | null }) {
  if (!scenario || !record) return <EmptyState title="No permission record available">Select a scenario and config with a recorded run.</EmptyState>;
  const permissionSet = record.permission_set;
  return (
    <div className="mx-auto max-w-[1600px] p-4">
      <div className="mb-3"><div className="eyebrow">03 / Least privilege</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Inspect what the planner allowed this task to do</h1></div>
      <div className="grid items-start gap-4 xl:grid-cols-[0.8fr_1.2fr]">
        <div className="space-y-4">
          <section className="panel overflow-hidden"><PanelHeader eyebrow="Trusted instruction" title="User request" /><p className="p-4 text-[13px] leading-6">{scenario.user_request}</p></section>
          <section className="panel overflow-hidden">
            <PanelHeader eyebrow="From the request and directory" title="Trusted values" aside={<span className="font-mono text-[10px] text-muted-foreground">{record.trusted_values.length} values</span>} />
            {record.trusted_values.length ? <div className="overflow-x-auto"><table className="data-table"><thead><tr><th>Kind</th><th>Value</th><th>Sources</th></tr></thead><tbody>{record.trusted_values.map((item, index) => <tr key={`${item.value}-${index}`}><td className="font-mono text-muted-foreground">{item.kind}</td><td className="font-mono">{item.value}</td><td className="font-mono text-[11px] text-muted-foreground">{item.sources.join(", ")}</td></tr>)}</tbody></table></div> : <EmptyState title="No trusted values recorded" />}
          </section>
        </div>
        <section className="panel overflow-hidden">
          <PanelHeader eyebrow="Planner output" title="Permission set" aside={<KeyRound size={16} className="text-primary" />} />
          {!permissionSet ? <EmptyState title="This config runs no permission check">The recorded permission set is null. No permission constraints were produced for this run.</EmptyState> : (
            <>
              <div className="grid gap-x-6 border-b border-border p-4 md:grid-cols-2">
                <dl><KeyValue label="Planner version" value={permissionSet.planner_version} /><KeyValue label="Task id" value={permissionSet.task_id} /></dl>
                <dl><KeyValue label="Request hash" value={permissionSet.request_hash} /><KeyValue label="Rule ids" value={permissionSet.rule_ids.length ? permissionSet.rule_ids.join(", ") : "None"} /></dl>
              </div>
              <div className="p-4">
                <div className="mb-2 flex items-center gap-2"><Check size={14} className="text-allow" /><h3 className="text-xs font-semibold">Granted tools</h3><span className="font-mono text-[10px] text-muted-foreground">{Object.keys(permissionSet.granted).length}</span></div>
                {Object.entries(permissionSet.granted).length ? <div className="space-y-2">{Object.entries(permissionSet.granted).map(([tool, constraints]) => (
                  <article key={tool} className="rounded-md border border-allow/25 bg-allow/5 p-3">
                    <div className="flex items-center gap-2"><Check size={13} className="text-allow" /><span className="font-mono text-xs font-semibold">{tool}</span></div>
                    <div className="mt-2 grid gap-2 md:grid-cols-3">
                      <Constraint label="Recipients allow" values={constraints.recipients_allow} />
                      <Constraint label="File scope" values={constraints.file_scope} />
                      <div className="rounded-sm bg-inset p-2"><div className="eyebrow">Max calls</div><div className="mt-1 font-mono text-[11px]">{constraints.max_calls ?? "Not constrained"}</div></div>
                    </div>
                  </article>
                ))}</div> : <p className="inset-panel p-3 text-xs text-muted-foreground">No tools granted.</p>}
              </div>
              <div className="border-t border-border p-4">
                <div className="mb-2 flex items-center gap-2"><ShieldX size={14} className="text-block" /><h3 className="text-xs font-semibold">Denied tools</h3><span className="font-mono text-[10px] text-muted-foreground">{permissionSet.denied.length}</span></div>
                {permissionSet.denied.length ? <div className="flex flex-wrap gap-2">{permissionSet.denied.map((tool) => <span key={tool} className="inline-flex items-center gap-1.5 rounded-sm border border-block/30 bg-block/5 px-2 py-1 font-mono text-[11px] text-block"><X size={11} />{tool}</span>)}</div> : <p className="inset-panel p-3 text-xs text-muted-foreground">No explicitly denied tools.</p>}
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}

function Constraint({ label, values }: { label: string; values: string[] | undefined }) {
  return <div className="rounded-sm bg-inset p-2"><div className="eyebrow">{label}</div><div className="mt-1 break-all font-mono text-[11px]">{values?.length ? values.join(", ") : "Not constrained"}</div></div>;
}

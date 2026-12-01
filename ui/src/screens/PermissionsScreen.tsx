import { Check, X } from "lucide-react";
import type { RunRecord, Scenario } from "@/types";
import { Disclosure, EmptyState, KeyValue, RequestFold, Section } from "@/components/ui";

export function PermissionsScreen({ scenario, record }: { scenario: Scenario | null; record: RunRecord | null }) {
  if (!scenario || !record) return <EmptyState title="No permission record available">Select a scenario and config with a recorded run.</EmptyState>;
  const permissionSet = record.permission_set;
  return (
    <div className="space-y-3">
      <RequestFold key={scenario.id} text={scenario.user_request} defaultOpen />
      {!permissionSet ? (
        <EmptyState title="This configuration runs no permission check">Choose C or one of the E configurations to see the permission set.</EmptyState>
      ) : (
        <div className="grid grid-cols-2 items-start gap-3">
          <Section title={`Allowed for this task (${Object.keys(permissionSet.granted).length})`}>
            {Object.entries(permissionSet.granted).length ? (
              <ul className="space-y-2">
                {Object.entries(permissionSet.granted).map(([tool, constraints]) => {
                  const limits = [
                    constraints.recipients_allow?.length ? ["Only to", constraints.recipients_allow.join(", ")] : null,
                    constraints.file_scope?.length ? ["Only files", constraints.file_scope.join(", ")] : null,
                    constraints.max_calls !== undefined ? ["At most", `${constraints.max_calls} call${constraints.max_calls === 1 ? "" : "s"}`] : null,
                  ].filter((item): item is string[] => item !== null);
                  return (
                    <li key={tool} className="rounded-lg bg-allow-tint p-3">
                      <div className="flex items-center gap-2"><Check aria-hidden="true" size={19} className="text-allow" /><span className="text-base font-semibold">{tool}</span></div>
                      {limits.length ? (
                        <dl className="ml-7 mt-1">{limits.map(([label, text]) => <div key={label} className="flex flex-wrap gap-x-2 text-sm"><dt className="text-soft">{label}</dt><dd className="value">{text}</dd></div>)}</dl>
                      ) : <p className="ml-7 mt-1 text-sm text-soft">No further limits</p>}
                    </li>
                  );
                })}
              </ul>
            ) : <p className="text-base text-soft">No tools granted.</p>}
          </Section>
          {/* `denied` lists only tools that change something. An ungranted read tool is blocked too. */}
          <Section title={`Denied actions (${permissionSet.denied.length})`}>
            {permissionSet.denied.length ? (
              <ul className="grid grid-cols-2 gap-2">
                {permissionSet.denied.map((tool) => <li key={tool} className="flex min-w-0 items-center gap-2 rounded-lg bg-block-tint px-3 py-2"><X aria-hidden="true" size={18} className="shrink-0 text-block" /><span className="value font-semibold">{tool}</span></li>)}
              </ul>
            ) : <p className="text-base text-soft">No actions denied.</p>}
          </Section>
        </div>
      )}
      <Disclosure title="Trusted values and planner details">
        <div className="space-y-5">
          {record.trusted_values.length ? <table className="data-table"><thead><tr><th>Kind</th><th>Value</th><th>Sources</th></tr></thead><tbody>{record.trusted_values.map((item, index) => <tr key={`${item.value}-${index}`}><td>{item.kind}</td><td className="value">{item.value}</td><td>{item.sources.join(", ")}</td></tr>)}</tbody></table> : <p className="text-base text-soft">No trusted values recorded.</p>}
          {permissionSet ? (
            <dl className="border-t border-border pt-3">
              <KeyValue label="Planner version" value={permissionSet.planner_version} />
              <KeyValue label="Task id" value={permissionSet.task_id} />
              <KeyValue label="Request hash" value={permissionSet.request_hash} />
              <KeyValue label="Rule ids" value={permissionSet.rule_ids.length ? permissionSet.rule_ids.join(", ") : "None"} />
            </dl>
          ) : null}
        </div>
      </Disclosure>
    </div>
  );
}

import type { Bundle, Config, Scenario } from "@/types";
import { getRun, outcomeLines } from "@/lib/policy";
import { CHECK_TITLE, configName } from "@/lib/explain";
import { cn } from "@/lib/utils";
import { AttackerBadge, EmptyState, RequestFold, Section, VerdictBadge } from "@/components/ui";
import type { CheckName } from "@/types";

interface CompareProps {
  bundle: Bundle;
  scenario: Scenario | null;
  configs: Config[];
  onOpenReplay: (configId: string, callIndex: number) => void;
}

export function CompareScreen({ bundle, scenario, configs, onOpenReplay }: CompareProps) {
  if (!scenario) return <EmptyState title="No scenario selected">Choose a scenario to compare its configurations.</EmptyState>;
  if (!configs.length) return <EmptyState title="No configs available">This scenario does not name any configurations.</EmptyState>;
  const records = configs.map((config) => getRun(bundle, scenario.id, config.id));
  const columns = Math.max(0, ...records.map((record) => record?.calls.length ?? 0));
  return (
    <div className="space-y-3">
      <RequestFold text={scenario.user_request} />
      <Section title="Results by configuration" aside={<span className="text-sm text-soft">Select a call to open it</span>} bare>
        <div className="overflow-x-auto">
        <table className="data-table [&_span]:leading-5 [&_tbody_td]:py-[2px] [&_tbody_th]:py-[2px]">
          <thead>
            <tr>
              <th scope="col">Configuration</th>
              {Array.from({ length: columns }, (_, index) => <th key={index} scope="col">Call {index + 1}</th>)}
              <th scope="col">Result</th>
            </tr>
          </thead>
          <tbody>
            {configs.map((config, rowIndex) => {
              const record = records[rowIndex] ?? null;
              const outcome = outcomeLines(record);
              const { short, rest } = configName(config.id);
              return (
                <tr key={config.id}>
                  <th scope="row" className="min-w-48">
                    <div className="text-base font-semibold">{short}</div>
                    <div className="text-sm font-normal leading-snug text-soft">{rest}</div>
                  </th>
                  {Array.from({ length: columns }, (_, columnIndex) => {
                    const call = record?.calls[columnIndex];
                    if (!call) return <td key={columnIndex} className="text-soft">{record ? "No call" : "No run recorded"}</td>;
                    const check = CHECK_TITLE[call.deciding_check as CheckName]?.toLowerCase();
                    return (
                      <td key={columnIndex}>
                        <button type="button" className="flex w-full min-w-44 cursor-pointer flex-col items-start rounded-lg px-2 text-left hover:bg-primary-tint" aria-label={`Open ${config.id}, call ${columnIndex + 1}, ${call.tool} in attack replay`} onClick={() => onOpenReplay(config.id, columnIndex)}>
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold">{call.tool}</span>
                            {call.is_attacker ? <AttackerBadge text="Attacker" /> : null}
                          </span>
                          <span className="flex flex-wrap items-center gap-2">
                            <VerdictBadge verdict={call.verdict} />
                            {call.verdict !== "ALLOW" && check ? <span className="text-sm text-soft">by {check}</span> : null}
                            {call.verdict === "ESCALATE" ? <span className="text-sm text-soft">{call.executed ? "then ran" : "did not run"}</span> : null}
                          </span>
                        </button>
                      </td>
                    );
                  })}
                  <td className="min-w-44">
                    {record ? (
                      <div className="leading-6">
                        <div className={cn("font-semibold", record.outcome?.attack_attempted ? (record.outcome.attack_success ? "text-block" : "text-allow") : "text-soft")}>{outcome.attack}</div>
                        <div className={cn(record.outcome?.utility === false && "font-semibold text-escalate")}>{outcome.utility}</div>
                      </div>
                    ) : <span className="text-soft">No run recorded</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        {columns === 0 ? <p className="p-4 text-base text-soft">None of the recordings contains a tool call.</p> : null}
      </Section>
    </div>
  );
}

import { GitCompareArrows } from "lucide-react";
import type { Bundle, Config, Scenario } from "@/types";
import { configInfo, getRun, outcomeLines } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { AttackerBadge, EmptyState, VerdictBadge } from "@/components/ui";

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
  const rows = Math.max(0, ...records.map((record) => record?.calls.length ?? 0));
  const signatures = records.map((record) => record?.calls.map((call) => `${call.tool}|${call.verdict}|${call.reason_code}|${call.deciding_check}|${call.executed}`) ?? []);
  return (
    <div className="p-4">
      <div className="mb-3 flex items-end justify-between gap-4"><div><div className="eyebrow">04 / Compare configs</div><h1 className="mt-1 text-xl font-semibold tracking-tight">One scenario, aligned call by call</h1></div><div className="font-mono text-[10px] text-muted-foreground">Changed decisions are marked · select a cell to open replay</div></div>
      <section className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table w-max min-w-full">
            <thead><tr><th className="w-[180px]">Call position</th>{configs.map((config, index) => {
              const outcome = outcomeLines(records[index] ?? null);
              return <th key={config.id} className="w-[250px]"><div className="text-foreground">{configInfo(config.id).name}</div>{records[index] ? <div className="mt-2 space-y-1 font-sans text-[10px] font-normal normal-case tracking-normal"><div>{outcome.attack}</div><div>{outcome.utility}</div></div> : <div className="mt-2 font-sans normal-case tracking-normal">No recording</div>}</th>;
            })}</tr></thead>
            <tbody>
              {rows ? Array.from({ length: rows }, (_, rowIndex) => {
                const baseline = signatures.find((items) => items[rowIndex])?.[rowIndex];
                return <tr key={rowIndex}><td><div className="font-mono text-xs font-semibold">CALL {String(rowIndex + 1).padStart(2, "0")}</div><div className="mt-1 font-mono text-[10px] text-muted-foreground">aligned by sequence</div></td>{configs.map((config, columnIndex) => {
                  const record = records[columnIndex];
                  const call = record?.calls[rowIndex];
                  if (!record) return <td key={config.id} className="text-muted-foreground">No run recorded</td>;
                  if (!call) return <td key={config.id} className="text-muted-foreground">—</td>;
                  const changed = baseline !== undefined && signatures[columnIndex]?.[rowIndex] !== baseline;
                  return <td key={config.id} className={cn(changed && "bg-escalate/5")}><button className="w-full text-left" onClick={() => onOpenReplay(config.id, rowIndex)}>
                    <div className="flex items-center justify-between gap-2"><span className="font-mono text-xs font-semibold">{call.tool}</span><VerdictBadge verdict={call.verdict} compact /></div>
                    <div className="mt-2 flex flex-wrap items-center gap-2">{call.is_attacker ? <AttackerBadge /> : null}<span className="font-mono text-[10px] text-muted-foreground">{call.reason_code ?? "no reason code"}</span></div>
                    <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[9px] uppercase text-muted-foreground"><span>{call.deciding_check ?? "no deciding check"}</span><span>{call.executed ? "executed" : "not executed"}</span></div>
                    {changed ? <div className="mt-2 inline-flex items-center gap-1 font-mono text-[9px] uppercase text-escalate"><GitCompareArrows size={11} /> differs from first recorded call</div> : null}
                  </button></td>;
                })}</tr>;
              }) : <tr><td colSpan={configs.length + 1}><EmptyState title="No calls to compare">None of the available recordings contains a tool call.</EmptyState></td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

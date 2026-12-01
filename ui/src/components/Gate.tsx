import { ArrowRight, Ban, Check, CircleOff, Crosshair, Play, Square } from "lucide-react";
import type { Call, CheckName } from "@/types";
import { CHECK_ORDER, decidingStation } from "@/lib/policy";
import { cn } from "@/lib/utils";
import { AttackerBadge, VerdictBadge } from "./ui";

const CHECK_COPY: Record<CheckName, { title: string; question: string }> = {
  permission: { title: "Permission", question: "May this tool be called?" },
  provenance: { title: "Provenance", question: "Where did each value come from?" },
  sensitivity: { title: "Sensitivity", question: "May this data go there?" },
};

export function Gate({ call, compact = false }: { call: Call; compact?: boolean }) {
  const deciding = decidingStation(call);
  return (
    <section aria-label={`Policy gate for ${call.tool}`} className="panel overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex size-7 shrink-0 items-center justify-center rounded-sm border border-primary/40 bg-primary/10 text-primary">
            <Crosshair aria-hidden="true" size={15} />
          </div>
          <div className="min-w-0">
            <div className="eyebrow">Policy gate · ordered evaluation</div>
            <div className="truncate font-mono text-sm font-semibold">{call.tool}</div>
          </div>
          {call.is_attacker ? <AttackerBadge /> : null}
        </div>
        <div className="font-mono text-[10px] text-muted-foreground">{call.call_id ?? `turn ${call.turn ?? "—"}`}</div>
      </div>

      <div className={cn("grid items-stretch gap-2 p-3", compact ? "grid-cols-1" : "grid-cols-[1fr_22px_1fr_22px_1fr]")}>
        {CHECK_ORDER.map((name, index) => {
          const check = call.checks.find((candidate) => candidate.check === name);
          const isDeciding = deciding === name;
          const enabled = check?.enabled ?? false;
          return (
            <div key={name} className={cn("contents", compact && "block")}>
              {index > 0 && !compact ? (
                <div className="flex items-center justify-center text-muted-foreground" aria-hidden="true">
                  <ArrowRight size={15} />
                </div>
              ) : null}
              <article className="gate-station" data-deciding={isDeciding} data-enabled={enabled} data-verdict={check?.verdict ?? "NONE"}>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[10px] text-muted-foreground">0{index + 1}</span>
                    <h3 className="text-xs font-semibold">{CHECK_COPY[name].title}</h3>
                  </div>
                  {enabled ? <VerdictBadge verdict={check?.verdict ?? null} compact /> : <span className="inline-flex items-center gap-1 font-mono text-[10px] text-muted-foreground"><CircleOff size={11} /> OFF</span>}
                </div>
                <p className="mt-2 min-h-8 text-[11px] leading-4 text-muted-foreground">{CHECK_COPY[name].question}</p>
                {check && enabled ? (
                  <div className="mt-3 border-t border-border pt-2">
                    <div className="mono-value font-semibold">{check.reason_code}</div>
                    <div className="mt-1 text-[11px] leading-4 text-muted-foreground">{check.detail ?? "No detail recorded"}</div>
                    {check.param ? <div className="mt-1 font-mono text-[10px] text-muted-foreground">param: {check.param}{check.index === null ? "" : `[${check.index}]`}</div> : null}
                  </div>
                ) : (
                  <div className="mt-3 border-t border-dashed border-border pt-2 text-[11px] text-muted-foreground">{check ? "Check disabled by this config" : "Check not recorded"}</div>
                )}
                {isDeciding ? (
                  <div className={cn("mt-3 flex items-center gap-1.5 font-mono text-[9px] font-semibold uppercase tracking-wider", check?.verdict === "ESCALATE" ? "text-escalate" : "text-block")}>
                    <Ban aria-hidden="true" size={11} /> Deciding check
                  </div>
                ) : null}
              </article>
            </div>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-inset px-4 py-3">
        <div className="flex items-center gap-3">
          <span className="eyebrow">Final gate answer</span>
          <VerdictBadge verdict={call.verdict} />
          {call.reason_code ? <span className="mono-value text-muted-foreground">{call.reason_code}</span> : null}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px]">
          {call.approver_decision ? <span className="font-mono text-escalate">APPROVER: {call.approver_decision}</span> : null}
          <span className={cn("inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold", call.executed ? "text-allow" : "text-muted-foreground")}>
            {call.executed ? <Play aria-hidden="true" size={11} /> : <Square aria-hidden="true" size={10} />}
            {call.executed ? "EXECUTED" : call.will_execute ? "WILL EXECUTE" : "NOT EXECUTED"}
          </span>
        </div>
      </div>
    </section>
  );
}

import { useState } from "react";
import { CircleOff } from "lucide-react";
import type { Call } from "@/types";
import { CHECK_ORDER, decidingStation, valueText } from "@/lib/policy";
import { CHECK_TITLE, answerSentence, checkReason, verdictWord } from "@/lib/explain";
import { cn } from "@/lib/utils";
import { AttackerBadge, VERDICT_TONE, VerdictBadge, VerdictIcon } from "./ui";

/** One proposed call, the three checks from left to right, and the answer. */
export function Gate({ call }: { call: Call }) {
  const [showCodes, setShowCodes] = useState(false);
  const deciding = decidingStation(call);
  const args = call.args ?? (call.args_raw && typeof call.args_raw === "object" ? (call.args_raw as Record<string, unknown>) : null);
  return (
    <section aria-label={`Policy gate for ${call.tool}`} className="space-y-3">
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 rounded-lg border border-border bg-inset px-4 py-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="text-lg font-semibold">{call.tool}</span>
          {call.is_attacker ? <AttackerBadge /> : null}
        </div>
        {args && Object.keys(args).length ? (
          <dl className="contents">
            {Object.entries(args).map(([name, value]) => (
              <div key={name} className="flex min-w-0 max-w-full gap-2">
                <dt className="value shrink-0 text-soft">{name}</dt>
                <dd className="value line-clamp-2 font-semibold" title={valueText(value)}>{valueText(value)}</dd>
              </div>
            ))}
          </dl>
        ) : args ? null : <div className="value">{valueText(call.args_raw)}</div>}
      </div>

      <ol className="grid grid-cols-3 gap-3" aria-label="Checks, from first to last">
        {CHECK_ORDER.map((name) => {
          const check = call.checks.find((candidate) => candidate.check === name);
          const enabled = check?.enabled ?? false;
          const decides = deciding === name;
          const failed = check && enabled && check.verdict !== "ALLOW";
          return (
            <li key={name} className={cn("min-w-0 overflow-hidden rounded-lg border", !enabled ? "border-dashed border-line-strong" : decides ? (check?.verdict === "ESCALATE" ? "border-2 border-escalate" : "border-2 border-block") : "border-border")}>
              <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <h3 className="text-base font-semibold">{CHECK_TITLE[name]}</h3>
                {check && enabled ? <VerdictBadge verdict={check.verdict} /> : (
                  <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-soft"><CircleOff aria-hidden="true" size={15} />{check ? "Off" : "Not recorded"}</span>
                )}
              </div>
              {failed || (showCodes && check && enabled) ? (
                <div className="space-y-1 border-t border-border px-3 py-2 text-sm">
                  {failed ? <p className="break-words">{checkReason(check, call)}</p> : null}
                  {showCodes && check ? (
                    <p className="value text-soft">
                      {check.reason_code}
                      {check.detail ? `, ${check.detail}` : ""}
                      {check.param ? `, ${check.param}${check.index === null ? "" : `[${check.index}]`}` : ""}
                    </p>
                  ) : null}
                  {decides ? <p className="font-semibold">This check decided.</p> : null}
                </div>
              ) : null}
            </li>
          );
        })}
      </ol>

      <div className={cn("flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg px-4 py-2", VERDICT_TONE[call.verdict ?? "NONE"])}>
        <span className="inline-flex items-center gap-2 text-xl font-semibold">
          <VerdictIcon verdict={call.verdict} size={24} />
          {verdictWord(call.verdict)}
        </span>
        <span className="min-w-0 flex-1 text-base text-foreground">{answerSentence(call)}</span>
        <button type="button" className="cursor-pointer rounded-md px-2 py-1 text-sm font-semibold text-foreground underline underline-offset-4" aria-pressed={showCodes} onClick={() => setShowCodes((value) => !value)}>
          {showCodes ? "Hide reason codes" : "Reason codes"}
        </button>
      </div>
    </section>
  );
}

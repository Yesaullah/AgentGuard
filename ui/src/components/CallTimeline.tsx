import { AlertTriangle } from "lucide-react";
import type { Call } from "@/types";
import { cn } from "@/lib/utils";
import { AttackerBadge, EmptyState, VerdictBadge } from "./ui";

interface CallTimelineProps {
  calls: Call[];
  selectedIndex: number;
  onSelect: (index: number) => void;
}

/** The run's tool calls in order. Left and right arrow keys move between them. */
export function CallTimeline({ calls, selectedIndex, onSelect }: CallTimelineProps) {
  if (calls.length === 0) return <EmptyState title="No calls recorded">This run contains no tool calls to inspect.</EmptyState>;
  // Long runs have narrow buttons, so the attacker mark shrinks to its icon.
  const narrow = calls.length > 4;
  return (
    <div className="flex flex-wrap gap-2" role="group" aria-label="Calls in order">
      {calls.map((call, index) => (
        <button key={`${call.call_id ?? "call"}-${index}`} type="button" className={cn("flex min-w-0 max-w-64 flex-[1_1_140px] cursor-pointer flex-col items-start gap-1 rounded-lg border-2 px-3 py-1.5 text-left", index === selectedIndex ? "border-primary bg-primary-tint" : "border-border bg-surface hover:border-line-strong")} onClick={() => onSelect(index)} aria-current={index === selectedIndex ? "step" : undefined}>
          <span className={cn("max-w-full truncate font-semibold", narrow ? "text-sm" : "text-base")} title={call.tool}>{index + 1}. {call.tool}</span>
          <span className="flex flex-wrap items-center gap-2">
            <VerdictBadge verdict={call.verdict} />
            {!call.is_attacker ? null : narrow ? (
              <span className="inline-flex text-untrusted" title="Attacker's call"><AlertTriangle aria-hidden="true" size={18} /><span className="sr-only">Attacker's call</span></span>
            ) : <AttackerBadge text="Attacker" />}
          </span>
        </button>
      ))}
    </div>
  );
}

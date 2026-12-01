import { ChevronLeft, ChevronRight, Pause, Play } from "lucide-react";
import type { Call } from "@/types";
import { AttackerBadge, EmptyState, VerdictBadge } from "./ui";

interface CallTimelineProps {
  calls: Call[];
  selectedIndex: number;
  onSelect: (index: number) => void;
  playing?: boolean;
  onTogglePlay?: () => void;
}

export function CallTimeline({ calls, selectedIndex, onSelect, playing = false, onTogglePlay }: CallTimelineProps) {
  if (calls.length === 0) return <EmptyState title="No calls recorded">This run contains no tool calls to inspect.</EmptyState>;
  return (
    <div>
      <div className="flex items-center justify-between gap-3 border-b border-border px-3 py-2">
        <div className="eyebrow">Call sequence · {calls.length} recorded</div>
        <div className="flex items-center gap-1">
          <button className="button size-8 px-0" aria-label="Previous call" title="Previous call (Left arrow)" disabled={selectedIndex <= 0} onClick={() => onSelect(selectedIndex - 1)}><ChevronLeft size={15} /></button>
          {onTogglePlay ? <button className="button size-8 px-0" aria-label={playing ? "Pause replay" : "Play replay"} onClick={onTogglePlay}>{playing ? <Pause size={14} /> : <Play size={14} />}</button> : null}
          <button className="button size-8 px-0" aria-label="Next call" title="Next call (Right arrow)" disabled={selectedIndex >= calls.length - 1} onClick={() => onSelect(selectedIndex + 1)}><ChevronRight size={15} /></button>
        </div>
      </div>
      <div className="flex gap-2 overflow-x-auto p-3" role="list" aria-label="Recorded calls">
        {calls.map((call, index) => (
          <button key={`${call.call_id ?? "call"}-${index}`} className="timeline-call" data-selected={index === selectedIndex} data-attacker={call.is_attacker} onClick={() => onSelect(index)} aria-current={index === selectedIndex ? "step" : undefined}>
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[10px] text-muted-foreground">{String(index + 1).padStart(2, "0")} · {call.call_id ?? `T${call.turn ?? "—"}`}</span>
              <VerdictBadge verdict={call.verdict} compact />
            </div>
            <div className="mt-2 truncate font-mono text-xs font-semibold">{call.tool}</div>
            <div className="mt-2 min-h-4">{call.is_attacker ? <AttackerBadge /> : <span className="font-mono text-[9px] uppercase text-muted-foreground">agent proposed</span>}</div>
          </button>
        ))}
      </div>
    </div>
  );
}

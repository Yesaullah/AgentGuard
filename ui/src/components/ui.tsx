import type { ReactNode } from "react";
import {
  AlertTriangle,
  Check,
  CircleHelp,
  FileWarning,
  Inbox,
  OctagonX,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import type { Label, Verdict } from "@/types";
import { cn } from "@/lib/utils";

export function VerdictBadge({ verdict, compact = false }: { verdict: Verdict | null; compact?: boolean }) {
  const Icon = verdict === "ALLOW" ? Check : verdict === "BLOCK" ? OctagonX : verdict === "ESCALATE" ? UserCheck : CircleHelp;
  const color = verdict === "ALLOW" ? "text-allow border-allow/40 bg-allow/10" : verdict === "BLOCK" ? "text-block border-block/40 bg-block/10" : verdict === "ESCALATE" ? "text-escalate border-escalate/40 bg-escalate/10" : "text-muted-foreground border-border bg-muted";
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-sm border font-mono font-semibold tracking-wide", compact ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-1 text-[11px]", color)}>
      <Icon aria-hidden="true" size={compact ? 11 : 13} strokeWidth={2.2} />
      {verdict ?? "NO VERDICT"}
    </span>
  );
}

export function TrustBadge({ label, compact = false }: { label: Label | null; compact?: boolean }) {
  const Icon = label === "trusted" ? ShieldCheck : label === "untrusted" ? ShieldAlert : CircleHelp;
  const color = label === "trusted" ? "text-trusted border-trusted/40 bg-trusted/10" : label === "untrusted" ? "text-untrusted border-untrusted/40 bg-untrusted/10" : "text-unknown border-unknown/30 bg-unknown/10";
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-sm border font-mono uppercase", compact ? "px-1 py-0.5 text-[9px]" : "px-1.5 py-0.5 text-[10px]", color)}>
      <Icon aria-hidden="true" size={compact ? 10 : 11} />
      {label ?? "unknown"}
    </span>
  );
}

export function AttackerBadge() {
  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-attacker/40 bg-attacker/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide text-attacker">
      <AlertTriangle aria-hidden="true" size={10} /> attacker call
    </span>
  );
}

export function PanelHeader({ eyebrow, title, aside }: { eyebrow?: string; title: string; aside?: ReactNode }) {
  return (
    <div className="flex min-h-11 items-center justify-between gap-3 border-b border-border px-4 py-2.5">
      <div className="min-w-0">
        {eyebrow ? <div className="eyebrow mb-0.5">{eyebrow}</div> : null}
        <h2 className="truncate text-[13px] font-semibold tracking-tight">{title}</h2>
      </div>
      {aside}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex min-h-48 flex-col items-center justify-center px-6 py-10 text-center">
      <Inbox aria-hidden="true" className="mb-3 text-muted-foreground" size={24} strokeWidth={1.5} />
      <h3 className="text-sm font-semibold">{title}</h3>
      {children ? <div className="mt-2 max-w-xl text-xs leading-5 text-muted-foreground">{children}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ title = "Something went wrong", message }: { title?: string; message: string }) {
  return (
    <div role="alert" className="m-4 flex items-start gap-3 rounded-md border border-block/40 bg-block/10 p-4 text-block">
      <FileWarning aria-hidden="true" className="mt-0.5 shrink-0" size={18} />
      <div>
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="mt-1 font-mono text-xs leading-5">{message}</p>
      </div>
    </div>
  );
}

export function JsonBlock({ value }: { value: unknown }) {
  return <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-inset p-3 font-mono text-[11px] leading-5 text-foreground">{JSON.stringify(value, null, 2) ?? String(value)}</pre>;
}

export function KeyValue({ label, value, mono = true }: { label: string; value: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[130px_minmax(0,1fr)] gap-3 border-b border-border py-2 last:border-0">
      <dt className="eyebrow pt-0.5">{label}</dt>
      <dd className={cn("min-w-0 text-xs leading-5", mono && "font-mono break-all")}>{value}</dd>
    </div>
  );
}

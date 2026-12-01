import { useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Check,
  ChevronRight,
  CircleHelp,
  FileWarning,
  OctagonX,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import type { Label, Verdict } from "@/types";
import { verdictWord } from "@/lib/explain";
import { cn } from "@/lib/utils";

export const VERDICT_TONE: Record<Verdict | "NONE", string> = {
  ALLOW: "text-allow bg-allow-tint",
  BLOCK: "text-block bg-block-tint",
  ESCALATE: "text-escalate bg-escalate-tint",
  NONE: "text-soft bg-inset",
};

export function VerdictIcon({ verdict, size = 18 }: { verdict: Verdict | null; size?: number }) {
  const Icon = verdict === "ALLOW" ? Check : verdict === "BLOCK" ? OctagonX : verdict === "ESCALATE" ? UserCheck : CircleHelp;
  return <Icon aria-hidden="true" className="shrink-0" size={size} strokeWidth={2.4} />;
}

export function VerdictBadge({ verdict }: { verdict: Verdict | null }) {
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-md px-2 py-0.5 text-sm font-semibold", VERDICT_TONE[verdict ?? "NONE"])}>
      <VerdictIcon verdict={verdict} size={15} />
      {verdictWord(verdict)}
    </span>
  );
}

export function TrustBadge({ label }: { label: Label | null }) {
  const Icon = label === "trusted" ? ShieldCheck : label === "untrusted" ? ShieldAlert : CircleHelp;
  const tone = label === "trusted" ? "text-trusted bg-trusted-tint" : label === "untrusted" ? "text-untrusted bg-untrusted-tint" : "text-soft bg-inset";
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-md px-2 py-0.5 text-sm font-semibold", tone)}>
      <Icon aria-hidden="true" size={15} />
      {label === "trusted" ? "Trusted" : label === "untrusted" ? "Untrusted" : "Unknown"}
    </span>
  );
}

export function AttackerBadge({ text = "Attacker's call" }: { text?: string }) {
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-untrusted-tint px-2 py-0.5 text-sm font-semibold text-untrusted">
      <AlertTriangle aria-hidden="true" size={15} /> {text}
    </span>
  );
}

/** A titled block. `bare` drops the body padding for tables and stacked rows. */
export function Section({ title, aside, bare = false, className, children }: { title: string; aside?: ReactNode; bare?: boolean; className?: string; children: ReactNode }) {
  return (
    <section className={cn("card overflow-hidden", className)}>
      <div className="section-head justify-between border-b border-border">
        <h2 className="text-base font-semibold">{title}</h2>
        {aside}
      </div>
      <div className={cn(!bare && "p-3")}>{children}</div>
    </section>
  );
}

/** One row of a dropdown stack. The parent decides which row is open. */
export function Fold({ title, aside, open, onToggle, children }: { title: string; aside?: ReactNode; open: boolean; onToggle: () => void; children: ReactNode }) {
  return (
    <div className="border-b border-border last:border-0">
      <button type="button" aria-expanded={open} onClick={onToggle} className="section-head w-full cursor-pointer text-left hover:bg-primary-tint">
        <ChevronRight aria-hidden="true" size={20} className={cn("shrink-0 text-primary transition-transform", open && "rotate-90")} />
        <span className="text-base font-semibold">{title}</span>
        {aside ? <span className="ml-auto">{aside}</span> : null}
      </button>
      {open ? <div className="border-t border-border px-4 py-3">{children}</div> : null}
    </div>
  );
}

/** The user's request as its own dropdown. */
export function RequestFold({ text, defaultOpen = false }: { text: string; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="card overflow-hidden">
      <Fold title="What the user asked" open={open} onToggle={() => setOpen((value) => !value)}>
        <p className="text-lg">{text}</p>
      </Fold>
    </div>
  );
}

/** Secondary detail stays closed until someone asks for it. */
export function Disclosure({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="card group overflow-hidden">
      <summary className="section-head cursor-pointer list-none hover:bg-primary-tint [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" size={20} className="shrink-0 text-primary transition-transform group-open:rotate-90" />
        <span className="text-base font-semibold">{title}</span>
      </summary>
      <div className="border-t border-border p-4">{children}</div>
    </details>
  );
}

export function Choices<T extends string>({ label, options, value, onChange }: { label: string; options: { id: T; title: string; disabled?: boolean; note?: string }[]; value: T; onChange: (id: T) => void }) {
  return (
    <div role="group" aria-label={label} className="inline-flex flex-wrap gap-1 rounded-lg border border-line-strong bg-surface p-1">
      {options.map((option) => (
        <button key={option.id} type="button" aria-pressed={value === option.id} disabled={option.disabled} title={option.note} onClick={() => onChange(option.id)} className={cn("min-h-9 cursor-pointer rounded-md px-3.5 text-sm font-semibold disabled:cursor-not-allowed disabled:opacity-50", value === option.id ? "bg-primary text-primary-foreground" : "text-foreground hover:bg-primary-tint")}>
          {option.title}
        </button>
      ))}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="card flex min-h-48 flex-col items-center justify-center px-6 py-10 text-center">
      <h3 className="text-lg font-semibold">{title}</h3>
      {children ? <div className="mt-2 max-w-xl text-base text-soft">{children}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ title = "Something went wrong", message }: { title?: string; message: string }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-xl border border-block bg-block-tint p-4 text-block">
      <FileWarning aria-hidden="true" className="mt-0.5 shrink-0" size={20} />
      <div className="min-w-0">
        <h3 className="text-base font-semibold">{title}</h3>
        <p className="mt-1 break-words text-sm">{message}</p>
      </div>
    </div>
  );
}

export function JsonBlock({ value }: { value: unknown }) {
  return <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-inset p-3 text-sm">{JSON.stringify(value, null, 2) ?? String(value)}</pre>;
}

export function KeyValue({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="grid grid-cols-[160px_minmax(0,1fr)] gap-3 border-b border-border py-2 last:border-0">
      <dt className="text-sm text-soft">{label}</dt>
      <dd className="min-w-0 break-words text-sm">{value}</dd>
    </div>
  );
}

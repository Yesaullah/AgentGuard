import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Clock3, Play, RefreshCw, ShieldQuestion, X } from "lucide-react";
import type { ApprovalSnapshot, Config, RunRecord, Scenario } from "@/types";
import { answerApproval, getApproval, startApproval } from "@/lib/api";
import { configInfo } from "@/lib/policy";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { EmptyState, ErrorState, JsonBlock, KeyValue, PanelHeader, VerdictBadge } from "@/components/ui";
import { cn } from "@/lib/utils";

interface ApprovalProps {
  scenario: Scenario | null;
  config: Config | null;
  configs: Config[];
  record: RunRecord | null;
  selectedCallIndex: number;
  onSelectCall: (index: number) => void;
  onConfig: (id: string) => void;
  serverAvailable: boolean;
  serverError: string | null;
  onLocalMode: (local: boolean) => void;
}

export function ApprovalScreen({ scenario, config, configs, record, selectedCallIndex, onSelectCall, onConfig, serverAvailable, serverError, onLocalMode }: ApprovalProps) {
  const [mode, setMode] = useState<"recorded" | "local">("recorded");
  const [approvalId, setApprovalId] = useState<string | null>(null);
  const [approvalScenario, setApprovalScenario] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ApprovalSnapshot | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [answerBusy, setAnswerBusy] = useState(false);
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);
  const [localCallIndex, setLocalCallIndex] = useState(0);
  const autoDenied = useRef("");

  useEffect(() => {
    onLocalMode(mode === "local");
    return () => onLocalMode(false);
  }, [mode, onLocalMode]);

  useEffect(() => {
    if (!approvalId) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let stopped = false;
    const poll = async () => {
      try {
        const next = await getApproval(approvalId, controller.signal);
        if (stopped) return;
        setSnapshot(next);
        setError(next.error);
        if (next.state === "running" || next.state === "waiting") timer = window.setTimeout(poll, 700);
      } catch (pollError) {
        if (stopped || (pollError instanceof DOMException && pollError.name === "AbortError")) return;
        setError(pollError instanceof Error ? pollError.message : "Approval polling failed");
      }
    };
    void poll();
    return () => { stopped = true; controller.abort(); if (timer !== undefined) window.clearTimeout(timer); };
  }, [approvalId]);

  const pending = snapshot?.pending ?? null;
  const pendingKey = approvalId && pending ? `${approvalId}:${pending.escalation}` : "";
  useEffect(() => {
    if (!pending || !pendingKey) { setSecondsLeft(null); return; }
    const receivedAt = Date.now();
    const initial = Math.max(0, pending.seconds_left);
    setSecondsLeft(Math.ceil(initial));
    const timer = window.setInterval(() => setSecondsLeft(Math.max(0, Math.ceil(initial - (Date.now() - receivedAt) / 1000))), 250);
    return () => window.clearInterval(timer);
  }, [pendingKey, pending?.seconds_left]);

  const sendAnswer = useCallback(async (answer: "APPROVE" | "DENY") => {
    if (!approvalId || !pending) return;
    setAnswerBusy(true);
    setError(null);
    try {
      await answerApproval(approvalId, pending.escalation, answer);
    } catch (answerError) {
      const status = (answerError as Error & { status?: number }).status;
      const message = answerError instanceof Error ? answerError.message : "Could not submit the answer";
      setError(status === 409 ? `This escalation is stale; waiting for the current pending request. ${message}` : message);
    } finally {
      setAnswerBusy(false);
    }
  }, [approvalId, pending]);

  useEffect(() => {
    if (secondsLeft !== 0 || !pendingKey || autoDenied.current === pendingKey) return;
    autoDenied.current = pendingKey;
    void sendAnswer("DENY");
  }, [secondsLeft, pendingKey, sendAnswer]);

  if (!scenario) return <EmptyState title="No escalating scenarios">Only scenarios marked escalates=true appear in the approval console.</EmptyState>;
  const branches = configs.filter((item) => ["E/deny", "E/approve", "E/oracle"].includes(item.id));
  const localCalls = snapshot?.record?.calls ?? snapshot?.calls ?? [];
  const localCall = localCalls[Math.min(localCallIndex, Math.max(0, localCalls.length - 1))] ?? null;

  const start = async () => {
    setStarting(true);
    setError(null);
    setSnapshot(null);
    setApprovalId(null);
    setLocalCallIndex(0);
    autoDenied.current = "";
    try {
      const result = await startApproval(scenario.id);
      setApprovalScenario(scenario.id);
      setApprovalId(result.approval_id);
    } catch (startError) {
      setError(startError instanceof Error ? startError.message : "Could not start the approval run");
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="mx-auto max-w-[1600px] p-4">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3"><div><div className="eyebrow">05 / Approval console</div><h1 className="mt-1 text-xl font-semibold tracking-tight">Resolve an escalation, or compare recorded approvers</h1></div><div className="flex rounded-md border border-border bg-inset p-1"><button className={cn("button border-0", mode === "recorded" && "button-primary")} onClick={() => setMode("recorded")}>Recorded branches</button><button className={cn("button border-0", mode === "local" && "button-primary")} onClick={() => setMode("local")} disabled={!serverAvailable} title={!serverAvailable ? "Needs the local server" : undefined}>Local server</button></div></div>
      {!serverAvailable ? <div className="mb-3 rounded-md border border-border bg-inset px-3 py-2 text-[11px] text-muted-foreground">Local approvals need the local server.{serverError ? ` Health check: ${serverError}` : ""}</div> : null}
      {mode === "recorded" ? (
        <div className="space-y-4">
          <section className="panel overflow-hidden"><PanelHeader eyebrow="Scripted approver branches" title={scenario.id} aside={<span className="font-mono text-[10px] text-escalate">escalates = true</span>} /><div className="flex flex-wrap gap-2 p-3">{branches.map((branch) => <button key={branch.id} className={cn("button", config?.id === branch.id && "button-primary")} onClick={() => { onConfig(branch.id); onSelectCall(0); }}>{configInfo(branch.id).name}</button>)}</div>{branches.length === 0 ? <EmptyState title="No E/oracle, E/deny or E/approve recording">This escalating scenario has no recorded approver branches in the bundle.</EmptyState> : null}</section>
          {record && config && branches.some((branch) => branch.id === config.id) ? <><section className="panel overflow-hidden"><CallTimeline calls={record.calls} selectedIndex={selectedCallIndex} onSelect={onSelectCall} /></section>{record.calls[selectedCallIndex] ? <Gate call={record.calls[selectedCallIndex]} /> : <section className="panel"><EmptyState title="No calls recorded" /></section>}</> : branches.length ? <section className="panel"><EmptyState title="Select a recorded approver branch">Choose E/oracle, E/deny or E/approve above.</EmptyState></section> : null}
        </div>
      ) : (
        <div className="space-y-4">
          <section className="panel overflow-hidden"><PanelHeader eyebrow="Interactive scripted-agent run" title={scenario.id} aside={<span className="font-mono text-[10px] text-muted-foreground">No answer means DENY</span>} /><div className="flex items-center justify-between gap-4 p-4"><p className="max-w-2xl text-xs leading-5 text-muted-foreground">Start the local approval run. When the gate escalates, inspect the exact call and answer before the countdown expires.</p><button className="button button-primary" onClick={() => void start()} disabled={starting}><Play size={13} />{starting ? "Starting…" : "Start run"}</button></div></section>
          {error ? <ErrorState title="Approval run error" message={error} /> : null}
          {starting ? <div className="panel p-5 font-mono text-xs text-muted-foreground"><RefreshCw size={14} className="mr-2 inline animate-spin" />Starting local approval run…</div> : null}
          {snapshot?.state === "running" && !pending ? <div className="panel p-5 font-mono text-xs text-muted-foreground"><RefreshCw size={14} className="mr-2 inline animate-spin" />Gate evaluating proposed calls…</div> : null}
          {pending ? <section className="panel overflow-hidden border-escalate/60"><PanelHeader eyebrow="Pending escalation" title={pending.tool} aside={<VerdictBadge verdict={pending.verdict} />} /><div className="grid gap-4 p-4 lg:grid-cols-[1fr_300px]"><div><dl><KeyValue label="Reason code" value={pending.reason_code} /><KeyValue label="Deciding check" value={pending.check} /><KeyValue label="Detail" value={pending.detail ?? "No detail recorded"} mono={false} /><KeyValue label="Escalation id" value={pending.escalation} /></dl><div className="mt-3"><div className="eyebrow mb-2">Arguments</div><JsonBlock value={pending.args} /></div></div><div className="inset-panel flex flex-col justify-center p-5 text-center"><Clock3 size={22} className="mx-auto text-escalate" /><div className="mt-3 font-mono text-4xl font-semibold text-escalate">{secondsLeft ?? Math.ceil(pending.seconds_left)}s</div><div className="mt-1 text-[11px] text-muted-foreground">until automatic DENY</div><div className="mt-5 grid grid-cols-2 gap-2"><button className="button button-primary" disabled={answerBusy} onClick={() => void sendAnswer("APPROVE")}><Check size={14} />Approve</button><button className="button button-danger" disabled={answerBusy} onClick={() => void sendAnswer("DENY")}><X size={14} />Deny</button></div></div></div></section> : null}
          {approvalId && approvalScenario === scenario.id && !pending ? <div className="font-mono text-[10px] text-muted-foreground">approval id: {approvalId} · state: {snapshot?.state ?? "starting"}</div> : null}
          {localCalls.length ? <><section className="panel overflow-hidden"><CallTimeline calls={localCalls} selectedIndex={Math.min(localCallIndex, localCalls.length - 1)} onSelect={setLocalCallIndex} /></section>{localCall ? <Gate call={localCall} /> : null}</> : null}
          {snapshot?.state === "done" ? <section className="panel p-4"><div className="eyebrow">Run complete</div><div className="mt-2 font-mono text-xs">{localCalls.length} calls proposed · {localCalls.filter((call) => call.executed).length} executed</div><div className="mt-1 text-[11px] text-muted-foreground">A run you answer yourself is not scored. Attack and utility outcomes are recorded for the scripted approvers only.</div></section> : null}
          {!approvalId && !starting ? <section className="panel"><EmptyState title="No local approval run started" action={<ShieldQuestion size={20} className="text-muted-foreground" />}>Start a run to receive a pending escalation from the local server.</EmptyState></section> : null}
        </div>
      )}
    </div>
  );
}

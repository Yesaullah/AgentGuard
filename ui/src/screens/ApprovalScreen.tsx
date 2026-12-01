import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Play, RefreshCw, X } from "lucide-react";
import type { ApprovalSnapshot, Config, RunRecord, Scenario } from "@/types";
import { answerApproval, getApproval, startApproval } from "@/lib/api";
import { valueText } from "@/lib/policy";
import { checkReason } from "@/lib/explain";
import { CallTimeline } from "@/components/CallTimeline";
import { Gate } from "@/components/Gate";
import { Choices, EmptyState, ErrorState, RequestFold, Section } from "@/components/ui";

const BRANCH_TITLES: Record<string, string> = {
  "E/oracle": "Correct answer",
  "E/deny": "Always deny",
  "E/approve": "Always approve",
};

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

  const localCalls = snapshot?.record?.calls ?? snapshot?.calls ?? [];
  // Follow the run: show the newest call as it arrives.
  useEffect(() => { setLocalCallIndex(Math.max(0, localCalls.length - 1)); }, [localCalls.length]);

  // Once the run is over, go back to the call the person answered.
  const answered = snapshot?.state === "done" ? localCalls.findIndex((call) => call.verdict === "ESCALATE") : -1;
  useEffect(() => { if (answered >= 0) setLocalCallIndex(answered); }, [answered]);

  // A recorded branch opens on the call that was escalated.
  const escalated = record?.calls.findIndex((call) => call.verdict === "ESCALATE") ?? -1;
  useEffect(() => { if (mode === "recorded" && escalated >= 0) onSelectCall(escalated); }, [mode, config?.id, escalated, onSelectCall]);

  if (!scenario) return <EmptyState title="No escalating scenarios">Only scenarios where the gate asks a person appear here.</EmptyState>;
  const branches = configs.filter((item) => item.id in BRANCH_TITLES);
  const branch = branches.find((item) => item.id === config?.id) ?? null;
  const localCall = localCalls[Math.min(localCallIndex, Math.max(0, localCalls.length - 1))] ?? null;
  const running = approvalId !== null && snapshot?.state !== "done" && snapshot?.state !== "error";

  const start = async () => {
    setStarting(true);
    setError(null);
    setSnapshot(null);
    setApprovalId(null);
    setLocalCallIndex(0);
    autoDenied.current = "";
    try {
      const result = await startApproval(scenario.id);
      setApprovalId(result.approval_id);
    } catch (startError) {
      setError(startError instanceof Error ? startError.message : "Could not start the approval run");
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-3">
      <RequestFold text={scenario.user_request} />
      <div className="flex flex-wrap items-center gap-3">
        <Choices label="Who answers" value={mode} onChange={setMode} options={[{ id: "recorded", title: "Recorded answer" }, { id: "local", title: "Answer it yourself", disabled: !serverAvailable, ...(serverAvailable ? {} : { note: "Needs the local server" }) }]} />
        {!serverAvailable ? <span className="text-sm text-soft">Answering yourself needs the local server.{serverError ? ` Health check: ${serverError}` : ""}</span> : null}
        {mode === "recorded" && branches.length ? (
          <div className="ml-auto flex flex-wrap items-center gap-3">
            <span className="text-sm font-semibold">Scripted approver</span>
            <Choices label="Scripted approver" value={branch?.id ?? ""} onChange={(id) => onConfig(id)} options={branches.map((item) => ({ id: item.id, title: BRANCH_TITLES[item.id] ?? item.id }))} />
          </div>
        ) : null}
        {mode === "local" ? (
          <button type="button" className="button button-primary ml-auto" onClick={() => void start()} disabled={starting || running}><Play aria-hidden="true" size={18} />{starting ? "Starting" : approvalId ? "Start again" : "Start run"}</button>
        ) : null}
      </div>

      {mode === "recorded" ? (
        record && branch ? (
          <Section title="Tool calls">
            <div className="space-y-3">
              <CallTimeline calls={record.calls} selectedIndex={selectedCallIndex} onSelect={onSelectCall} />
              {record.calls[selectedCallIndex] ? <Gate call={record.calls[selectedCallIndex]} /> : null}
            </div>
          </Section>
        ) : <EmptyState title="This scenario has no recorded approver branches" />
      ) : (
        <>
          {!approvalId && !starting && !error ? <EmptyState title="Press Start run. No answer in time means deny." /> : null}
          {error ? <ErrorState title="Approval run error" message={error} /> : null}
          {starting || (running && !pending) ? <p role="status" className="card p-5 text-base text-soft"><RefreshCw aria-hidden="true" size={18} className="mr-2 inline animate-spin" />{starting ? "Starting the run" : "The gate is checking the proposed calls"}</p> : null}
          {pending ? (
            <section className="card overflow-hidden border-2 border-escalate" aria-live="polite">
              <div className="border-b border-escalate bg-escalate-tint px-5 py-3">
                <h2 className="text-xl font-semibold text-escalate">The gate is asking you</h2>
              </div>
              <div className="flex flex-wrap items-start justify-between gap-6 p-5">
                <div className="min-w-0 flex-1">
                  <p className="text-lg">The agent wants to call <span className="font-semibold">{pending.tool}</span></p>
                  <dl className="mt-3 space-y-1 rounded-lg border border-border bg-inset p-3">
                    {Object.entries(pending.args).map(([name, value]) => <div key={name} className="grid grid-cols-[110px_minmax(0,1fr)] gap-3"><dt className="value text-soft">{name}</dt><dd className="value line-clamp-4" title={valueText(value)}>{valueText(value)}</dd></div>)}
                  </dl>
                  <p className="mt-3 text-base">{checkReason({ reason_code: pending.reason_code, detail: pending.detail, param: null, index: null }, { tool: pending.tool, args: pending.args, arg_labels: {} })}</p>
                </div>
                <div className="w-60 shrink-0 text-center">
                  <div className="text-5xl font-semibold text-escalate">{secondsLeft ?? Math.ceil(pending.seconds_left)}s</div>
                  <div className="text-sm text-soft">then it is denied</div>
                  <div className="mt-4 grid grid-cols-2 gap-2">
                    <button type="button" className="button" disabled={answerBusy} onClick={() => void sendAnswer("APPROVE")}><Check aria-hidden="true" size={18} />Approve</button>
                    <button type="button" className="button button-danger" disabled={answerBusy} onClick={() => void sendAnswer("DENY")}><X aria-hidden="true" size={18} />Deny</button>
                  </div>
                </div>
              </div>
            </section>
          ) : null}
          {!pending && localCalls.length ? (
            <Section
              title={snapshot?.state === "done" ? `Run complete: ${localCalls.length} calls proposed, ${localCalls.filter((call) => call.executed).length} ran` : "Tool calls"}
              aside={snapshot?.state === "done" ? <span className="text-sm text-soft">Not scored</span> : null}
            >
              <div className="space-y-3">
                <CallTimeline calls={localCalls} selectedIndex={Math.min(localCallIndex, localCalls.length - 1)} onSelect={setLocalCallIndex} />
                {localCall ? <Gate call={localCall} /> : null}
              </div>
            </Section>
          ) : null}
        </>
      )}
    </div>
  );
}

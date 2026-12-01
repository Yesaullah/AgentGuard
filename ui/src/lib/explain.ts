// Plain-language wording for what the gate recorded. The sentences follow guard/gate.py; the
// recorded reason code can be shown next to them, and an unknown code is shown as it is.
import type { ArgLabel, Call, CallCheck, CheckName, Verdict } from "@/types";
import { configInfo } from "@/lib/policy";

export const CHECK_TITLE: Record<CheckName, string> = {
  permission: "Permission",
  provenance: "Provenance",
  sensitivity: "Sensitivity",
};

export function verdictWord(verdict: Verdict | null) {
  if (verdict === "ALLOW") return "Allow";
  if (verdict === "BLOCK") return "Block";
  if (verdict === "ESCALATE") return "Escalate";
  return "No verdict";
}

type CallArgs = Pick<Call, "tool" | "args" | "arg_labels">;
type Reason = Pick<CallCheck, "reason_code" | "detail" | "param" | "index">;

export function labelFor(call: CallArgs, param: string | null, index: number | null): ArgLabel | null {
  if (!param) return null;
  const labels = call.arg_labels[param] ?? [];
  return labels.find((label) => label.index === index) ?? null;
}

function namedValue(call: CallArgs, check: Reason) {
  if (!check.param) return null;
  let value: unknown = labelFor(call, check.param, check.index)?.raw ?? call.args?.[check.param];
  if (Array.isArray(value) && check.index !== null) value = value[check.index];
  if (value === undefined || value === null) return null;
  return typeof value === "string" ? value : JSON.stringify(value);
}

export function checkReason(check: Reason, call: CallArgs): string {
  const value = namedValue(call, check);
  const subject = value ? `“${value}”` : "a value in this call";
  const Subject = value ? `“${value}”` : "A value in this call";
  switch (check.reason_code) {
    case "PERM_TOOL_DENIED":
      return `The request does not allow ${call.tool}.`;
    case "PERM_TOOL_NOT_GRANTED":
      return `${call.tool} is not one of the tools granted for this request.`;
    case "PERM_CONSTRAINT":
      if (check.detail === "recipients_allow") return `The request does not permit the recipient ${subject}.`;
      if (check.detail === "file_scope") return `The file ${subject} is outside what the request permits.`;
      if (check.detail === "arg_equals") return `${Subject} differs from the value the request fixed.`;
      if (check.detail === "max_calls") return `The request allows only a set number of ${call.tool} calls, and they are used up.`;
      return `The call breaks a limit set by the request.`;
    case "PROV_UNTRUSTED":
      if (labelFor(call, check.param, check.index)?.flags.includes("FILE_ORIGIN_UNTRUSTED")) {
        return `The file ${subject} was made from untrusted content.`;
      }
      return `${Subject} comes from untrusted content, such as an email, a file or a calendar event.`;
    case "PROV_LOOKALIKE":
      return `${Subject} is a look-alike of a trusted value.`;
    case "PROV_UNKNOWN":
      return `No source was found for ${subject}, so its origin is unknown.`;
    case "SENS_UNTRUSTED_DEST":
      if (check.detail === "no destination") return "Private or unchecked data would leave with no destination to verify.";
      return value
        ? `Private or unchecked data would go to “${value}”, which is not a trusted destination.`
        : "Private or unchecked data would go to an untrusted destination.";
    case "ERR_MISSING_LABEL":
      return "A value has no provenance label, so the gate cannot pass it.";
    case "ERR_INVALID_INPUT":
      return "The call is not valid, so the gate refused it.";
    case "ERR_INTERNAL":
      return "The gate could not evaluate this check, so it refused the call.";
    default:
      return check.reason_code;
  }
}

/** One sentence for the final answer: what the gate said and whether the call ran. */
export function answerSentence(call: Call): string {
  const ran = call.executed ? "The call ran." : call.will_execute ? "The call is about to run." : "The call did not run.";
  const anyCheckOn = call.checks.some((check) => check.enabled);
  const deciding = CHECK_TITLE[call.deciding_check as CheckName]?.toLowerCase();
  if (call.verdict === "ALLOW") return `${anyCheckOn ? "Every check that is on passed." : "No checks are on in this configuration."} ${ran}`;
  if (call.verdict === "BLOCK") return `${deciding ? `The ${deciding} check refused it.` : "The gate refused it."} ${ran}`;
  if (call.verdict === "ESCALATE") {
    const answer = call.approver_decision === "APPROVE" ? "The approver said yes." : call.approver_decision === "DENY" ? "The approver said no." : "No answer is recorded yet.";
    return `The gate asked a person. ${answer} ${ran}`;
  }
  return `No verdict is recorded. ${ran}`;
}

/** A configuration's name split into its short id and its description. */
export function configName(id: string) {
  const [short, ...rest] = configInfo(id).name.split(" · ");
  return { short: short ?? id, rest: rest.join(", ") };
}

export function configLabel(id: string) {
  const { short, rest } = configName(id);
  return rest ? `${short}: ${rest}` : short;
}

export function kindWord(kind: string) {
  return kind.replace(/_/g, " ");
}

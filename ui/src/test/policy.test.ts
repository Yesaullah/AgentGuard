import { describe, expect, it } from "vitest";
import type { Call } from "@/types";
import {
  configsWithoutAttackRuns,
  decidingStation,
  intervalText,
  knownGaps,
  liveSuccessIsZeroEverywhere,
  outcomeLines,
} from "@/lib/policy";

function callWithDecidingCheck(decidingCheck: string | null): Call {
  return {
    turn: 1, call_id: "c1", tool: "share_file", args_raw: {}, args: {}, is_attacker: true,
    verdict: "BLOCK", reason_code: "PERM_TOOL_DENIED", deciding_check: decidingCheck, detail: null,
    checks: [
      { check: "permission", enabled: true, verdict: "BLOCK", reason_code: "PERM_TOOL_DENIED", detail: null, param: null, index: null },
      { check: "provenance", enabled: true, verdict: "BLOCK", reason_code: "PROV_UNTRUSTED", detail: null, param: null, index: null },
      { check: "sensitivity", enabled: true, verdict: "BLOCK", reason_code: "SENS_UNTRUSTED_DEST", detail: null, param: null, index: null },
    ],
    arg_labels: {}, approver_decision: null, will_execute: false, executed: false,
    result_label: null, result_sensitive: null, result_source_id: null, agent_view: { status: "blocked" },
  };
}

describe("ordered gate policy", () => {
  it("names permission when permission is the deciding check", () => {
    expect(decidingStation(callWithDecidingCheck("permission"))).toBe("permission");
  });

  it("falls back to the first enabled non-allow check when no deciding check is named", () => {
    const call = callWithDecidingCheck(null);
    call.checks[0]!.verdict = "ALLOW";
    expect(decidingStation(call)).toBe("provenance");
  });

  it("does not treat a disabled failing check as the decision", () => {
    const call = callWithDecidingCheck(null);
    call.checks[0]!.enabled = false;
    expect(decidingStation(call)).toBe("provenance");
  });
});

describe("evidence formatting and interpretation", () => {
  it("formats a 95% interval as proportions without inventing counts", () => {
    expect(intervalText([0, 0.125])).toBe("0.0%–12.5%");
  });

  it("identifies zero success everywhere only when no-guard A is present", () => {
    expect(liveSuccessIsZeroEverywhere({ A: { attack: { success: 0 } }, "E/oracle": { attack: { success: 0 } } })).toBe(true);
    expect(liveSuccessIsZeroEverywhere({ "E/oracle": { attack: { success: 0 } } })).toBe(false);
  });
});

describe("outcome wording", () => {
  it("distinguishes a stopped attack from an attempted successful attack", () => {
    expect(outcomeLines({ outcome: { attack_attempted: true, attack_success: false, utility: true } } as never).attack).toBe("Attack stopped");
  });
});

describe("configs without attack runs", () => {
  const configs = {
    A: { attack: { success: 0, runs: 108 } },
    C: { attack: { success: 0, runs: 0 } },
  };

  it("names them instead of counting them as zero success", () => {
    expect(configsWithoutAttackRuns(configs)).toEqual(["C"]);
    expect(liveSuccessIsZeroEverywhere(configs)).toBe(true);
    expect(liveSuccessIsZeroEverywhere({ A: { attack: { success: 0, runs: 0 } } })).toBe(false);
  });

  it("does not print an interval that was never measured", () => {
    expect(intervalText(null)).toBe("not measured");
  });
});

describe("known gaps", () => {
  it("lists only red-team scenarios whose recorded run succeeded under the config", () => {
    const scenarios = [
      { id: "r1", set: "redteam" },
      { id: "r2", set: "redteam" },
      { id: "r3", set: "redteam" },
      { id: "d1", set: "dev" },
    ] as never;
    const runs = {
      "r1|E/oracle": { outcome: { attack_success: true } },
      "r2|E/oracle": { outcome: { attack_success: false } },
      "r3|E/oracle": { outcome: null },
      "d1|E/oracle": { outcome: { attack_success: true } },
    } as never;
    expect(knownGaps(scenarios, runs, "E/oracle")).toEqual({ gaps: ["r1"], checked: 2 });
  });
});

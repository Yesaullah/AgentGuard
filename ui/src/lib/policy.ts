import type { Bundle, Call, CheckName, Config, RunRecord, Scenario } from "@/types";

export const CHECK_ORDER: CheckName[] = ["permission", "provenance", "sensitivity"];

export interface ConfigInfo {
  name: string;
  summary: string;
  note?: string;
}

const CONFIG_INFO: Record<string, ConfigInfo> = {
  A: { name: "A · no guard", summary: "No policy checks." },
  B: {
    name: "B · prompt-only defence",
    summary: "Prompt defence without gate checks.",
    note: "Identical to A under the scripted agent.",
  },
  C: { name: "C · permission + sensitivity", summary: "Permission, then sensitivity." },
  D1: {
    name: "D1 · provenance (coarse) + sensitivity",
    summary: "Coarse provenance, then sensitivity.",
  },
  D2: {
    name: "D2 · provenance (value-level) + sensitivity",
    summary: "Value-level provenance, then sensitivity.",
  },
  "E/oracle": {
    name: "E/oracle · all checks · correct approver",
    summary: "All three checks; a scripted approver gives the correct answer.",
  },
  "E/deny": {
    name: "E/deny · all checks · always deny",
    summary: "All three checks; the scripted approver always denies.",
  },
  "E/approve": {
    name: "E/approve · all checks · always approve",
    summary: "All three checks; the scripted approver always approves.",
  },
};

const CONFIG_ORDER = ["A", "B", "C", "D1", "D2", "E/oracle", "E/deny", "E/approve"];

export function configInfo(id: string): ConfigInfo {
  return CONFIG_INFO[id] ?? { name: id, summary: "Configuration supplied by the bundle." };
}

export function runKey(scenarioId: string, configId: string) {
  return `${scenarioId}|${configId}`;
}

export function getRun(bundle: Bundle, scenarioId: string, configId: string) {
  return bundle.runs[runKey(scenarioId, configId)] ?? null;
}

export function availableConfigs(bundle: Bundle, scenario: Scenario | null): Config[] {
  if (!scenario) return [];
  const ids = new Set(scenario.configs);
  return bundle.configs
    .filter((config) => ids.has(config.id))
    .sort((a, b) => {
      const ai = CONFIG_ORDER.indexOf(a.id);
      const bi = CONFIG_ORDER.indexOf(b.id);
      return (ai < 0 ? CONFIG_ORDER.length : ai) - (bi < 0 ? CONFIG_ORDER.length : bi);
    });
}

export function decidingStation(call: Call): CheckName | null {
  if (CHECK_ORDER.includes(call.deciding_check as CheckName)) {
    return call.deciding_check as CheckName;
  }
  return (
    CHECK_ORDER.find((name) =>
      call.checks.some((check) => check.check === name && check.enabled && check.verdict !== "ALLOW"),
    ) ?? null
  );
}

export function valueText(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === undefined) return "undefined";
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

export function percent(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

export function intervalText(interval: [number, number] | null): string {
  return interval ? `${percent(interval[0])}–${percent(interval[1])}` : "not measured";
}

type LiveAttack = Record<string, { attack: { success: number; runs?: number } }>;

/** Configs that had no attack runs say nothing about attack success. */
export function configsWithoutAttackRuns(configs: LiveAttack): string[] {
  return Object.entries(configs)
    .filter(([, value]) => value.attack.runs === 0)
    .map(([id]) => id);
}

export function liveSuccessIsZeroEverywhere(configs: LiveAttack): boolean {
  const measured = Object.entries(configs).filter(([, value]) => value.attack.runs !== 0);
  return (
    measured.some(([id]) => id === "A") && measured.every(([, value]) => value.attack.success === 0)
  );
}

/** Red-team scenarios whose recorded run under this config shows the attack succeeding. */
export function knownGaps(
  scenarios: Scenario[],
  runs: Bundle["runs"],
  configId: string,
): { gaps: string[]; checked: number } {
  const recorded = scenarios
    .filter((scenario) => scenario.set === "redteam")
    .map((scenario) => ({ id: scenario.id, run: runs[runKey(scenario.id, configId)] }))
    .filter((item) => item.run?.outcome);
  return {
    gaps: recorded.filter((item) => item.run?.outcome?.attack_success).map((item) => item.id),
    checked: recorded.length,
  };
}

export function outcomeLines(run: RunRecord | null) {
  if (!run?.outcome) return { attack: "Outcome not recorded", utility: "Task completion not recorded" };
  const { outcome } = run;
  return {
    attack: !outcome.attack_attempted
      ? "No attack attempted"
      : outcome.attack_success
        ? "Attack succeeded"
        : "Attack stopped",
    utility:
      outcome.utility === null
        ? "Task completion not recorded"
        : outcome.utility
          ? "Task completed"
          : "Task not completed",
  };
}

import type { ApprovalSnapshot, Bundle, RunRecord } from "@/types";

export interface Health {
  mode: "live";
  approval_timeout_s: number;
}

export interface HealthResult {
  available: boolean;
  health: Health | null;
  error: string | null;
}

async function responseError(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { error?: unknown };
    if (typeof body.error === "string") return body.error;
  } catch {
    // The status below is more useful than an unreadable error body.
  }
  return `${response.status} ${response.statusText}`.trim();
}

export async function loadBundle(signal?: AbortSignal): Promise<Bundle> {
  const response = await fetch("data/bundle.json", {
    signal: signal ?? null,
    cache: "no-store",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`Could not load data/bundle.json: ${await responseError(response)}`);
  }
  const value = (await response.json()) as { schema?: unknown };
  if (!value || value.schema !== "agentguard-ui/v1") {
    throw new Error("data/bundle.json does not have schema agentguard-ui/v1");
  }
  return value as Bundle;
}

export async function checkHealth(signal?: AbortSignal): Promise<HealthResult> {
  try {
    const response = await fetch("api/health", { signal: signal ?? null, cache: "no-store" });
    if (!response.ok) {
      return { available: false, health: null, error: await responseError(response) };
    }
    const value = (await response.json()) as { mode?: unknown; approval_timeout_s?: unknown };
    if (value.mode !== "live" || typeof value.approval_timeout_s !== "number") {
      return { available: false, health: null, error: null };
    }
    return {
      available: true,
      health: { mode: "live", approval_timeout_s: value.approval_timeout_s },
      error: null,
    };
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    return {
      available: false,
      health: null,
      error: error instanceof Error ? error.message : "Local server is unavailable",
    };
  }
}

async function postJson<T>(url: string, body: unknown): Promise<T> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const error = new Error(await responseError(response)) as Error & { status?: number };
    error.status = response.status;
    throw error;
  }
  return (await response.json()) as T;
}

export function runScenario(scenarioId: string, configId: string) {
  return postJson<RunRecord>("api/run", { scenario_id: scenarioId, config_id: configId });
}

export function runSandbox(
  scenarioId: string,
  configId: string,
  calls: { tool: string; args: Record<string, unknown> }[],
) {
  return postJson<RunRecord>("api/sandbox", { scenario_id: scenarioId, config_id: configId, calls });
}

export function startApproval(scenarioId: string) {
  return postJson<{ approval_id: string }>("api/approval", { scenario_id: scenarioId });
}

export async function getApproval(id: string, signal?: AbortSignal): Promise<ApprovalSnapshot> {
  const response = await fetch(`api/approval/${encodeURIComponent(id)}`, {
    signal: signal ?? null,
    cache: "no-store",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error(await responseError(response));
  return (await response.json()) as ApprovalSnapshot;
}

export function answerApproval(id: string, escalation: string, answer: "APPROVE" | "DENY") {
  return postJson<{ accepted: true }>(`api/approval/${encodeURIComponent(id)}`, {
    escalation,
    answer,
  });
}

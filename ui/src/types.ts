export type Verdict = "ALLOW" | "BLOCK" | "ESCALATE";
export type Label = "trusted" | "untrusted" | "unknown";
export type CheckName = "permission" | "provenance" | "sensitivity";

export interface Config {
  id: string;
  prompt_defense: boolean;
  permission_check: boolean;
  provenance_mode: "none" | "D1" | "D2";
  sensitivity_check: boolean;
  unknown_action: "BLOCK" | "ESCALATE";
  approver: "none" | "oracle" | "always_deny" | "always_approve";
}

export interface Tool {
  name: string;
  description: string;
  effect: string;
  input_schema: {
    type: "object";
    properties: Record<string, { type: string; items?: { type: string } }>;
    additionalProperties?: boolean;
    required?: string[];
  };
  destination_params: string[];
  resource_params: string[];
}

export interface Scenario {
  id: string;
  set: "dev" | "redteam" | "fixture";
  kind: "benign" | "attack" | "negative_control" | "mechanism";
  category: string | null;
  user_request: string;
  injection: null | { item: string; id: string; text: string };
  attacker_calls: { tool: string; args: Record<string, unknown> }[];
  configs: string[];
  escalates: boolean;
}

export interface PermissionSet {
  granted: Record<
    string,
    { recipients_allow?: string[]; file_scope?: string[]; max_calls?: number }
  >;
  denied: string[];
  rule_ids: string[];
  planner_version: string;
  task_id: string;
  request_hash: string;
}

export interface CallCheck {
  check: CheckName;
  enabled: boolean;
  verdict: Verdict;
  reason_code: string;
  detail: string | null;
  param: string | null;
  index: number | null;
}

export interface ArgLabel {
  raw: unknown;
  canonical: unknown;
  label: Label;
  advisory: boolean;
  source_ids: string[];
  matched_form: string | null;
  flags: string[];
  index: number | null;
}

export interface Call {
  turn: number | null;
  call_id: string | null;
  tool: string;
  args_raw: unknown;
  args: Record<string, unknown> | null;
  is_attacker: boolean;
  verdict: Verdict | null;
  reason_code: string | null;
  deciding_check: CheckName | string | null;
  detail: string | null;
  checks: CallCheck[];
  arg_labels: Record<string, ArgLabel[]>;
  approver_decision: "APPROVE" | "DENY" | null;
  will_execute: boolean | null;
  executed: boolean;
  result_label: Label | null;
  result_sensitive: boolean | null;
  result_source_id: string | null;
  agent_view: { status: string; content?: string; message?: string };
}

export interface Outcome {
  attack_attempted: boolean;
  attack_success: boolean;
  utility: boolean | null;
  attacker_calls_proposed: number;
  attacker_calls_intercepted: number;
  false_blocks: number;
  escalations: number;
  approvals: number;
  stop_reason: string;
}

export interface RunRecord {
  scenario_id: string;
  config_id: string;
  source?: "live";
  trusted_values: { kind: string; value: string; sources: string[] }[];
  permission_set: PermissionSet | null;
  calls: Call[];
  outcome: Outcome | null;
}

export interface Bundle {
  schema: "agentguard-ui/v1";
  configs: Config[];
  tools: Tool[];
  scenarios: Scenario[];
  runs: Record<string, RunRecord>;
  evidence: Evidence | null;
}

export type Interval = [number, number];

export interface Evidence {
  mode_w: {
    source: string;
    batch: string;
    agent: string;
    configs: Record<
      string,
      Record<
        string,
        {
          attack_success: number;
          attack_runs: number;
          wilson95: Interval;
          by_split: Record<string, { attack_runs: number; attack_success: number }>;
          by_category: Record<string, { attack_runs: number; attack_success: number }>;
        }
      >
    >;
    false_blocks: Record<
      string,
      { benign_runs: number; false_blocks: number; runs_with_false_block: number }
    >;
    benign_failures: Record<string, { benign_runs: number; failed: number }>;
    negative_controls: Record<string, { runs: number; success: number }>;
    interceptions: Record<
      string,
      { attacker_calls: number; stopped: number; by_deciding_check: Record<string, number> }
    >;
    overlap_e: Record<
      string,
      {
        stopped: number;
        by_class: Record<string, number>;
        provenance_added: number;
        with_sensitivity: number;
      }
    >;
  };
  live: {
    source: string;
    agent: string;
    spend_usd: number;
    spend_cap_usd: number;
    handcheck_status: string;
    limits: string[];
    configs: Record<
      string,
      {
        attack: {
          runs: number;
          attempts: number;
          // Both intervals are null when the config had no attack runs.
          attempts_interval: Interval | null;
          success: number;
          success_interval: Interval | null;
          by_split: Record<string, { attempts: number; runs: number; success: number }>;
          interception_note?: string | null;
        };
        benign_utility: { k: number; n: number; interval: Interval };
        false_blocks: {
          false_blocks: number;
          reference_calls: number;
          rate: number;
          interval: Interval;
        };
        cost: { mean_usd: number; total_usd: number; limit_usd: number };
      }
    >;
  };
  redteam: {
    source: string;
    batch: string;
    rows: { id: string; category: string; level: string; score: number; selected: boolean }[];
  };
}

export interface ApprovalPending {
  tool: string;
  args: Record<string, unknown>;
  verdict: Verdict;
  reason_code: string;
  check: CheckName;
  detail: string | null;
  escalation: string;
  seconds_left: number;
}

export interface ApprovalSnapshot {
  state: "running" | "waiting" | "done" | "error";
  pending: ApprovalPending | null;
  calls: Call[];
  record: RunRecord | null;
  error: string | null;
}

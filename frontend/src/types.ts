// Mirrors backend/privtrace/models/results.py (subset used by the UI).

export type Status = "passed" | "failed" | "needs_review" | "not_assessable";
export type Severity = "critical" | "high" | "medium" | "low";
export type Answer = "yes" | "no" | "not_sure";

export interface PackSummary {
  id: string;
  name: string;
  short_name: string;
  jurisdiction: string;
  version: string;
  source_url: string;
  description: string;
  rule_count: number;
  automated: number;
  hybrid: number;
  manual: number;
  unverified_references: number;
  status: "in_force" | "upcoming" | "voluntary" | "standard";
  effective_date: string | null;
  next_effective_date: string | null;
  applies_to: string[];
}

export interface SectorProfile {
  id: string;
  name: string;
  description: string;
  packs: string[];
}

export interface ChecklistItem {
  pack_id: string;
  pack: string;
  rule_id: string;
  title: string;
  question: string;
  check_type: "manual" | "hybrid";
  severity: Severity;
  reference: string;
}

export interface ScanStatus {
  scan_id: string;
  status: "queued" | "running" | "done" | "error";
  stage: string;
  message: string;
  source_type: "github" | "zip";
  source_ref: string;
  packs: string[];
  overall_score: number | null;
  risk_level: string | null;
  baseline_id: string | null;
  created_at: string;
}

export interface Evidence {
  file: string;
  line: number;
  snippet: string;
  detail: string;
}

export interface AIEnrichment {
  explanation: string | null;
  suggested_fix: string | null;
  suggested_diff: string | null;
  model: string | null;
}

export interface RuleResult {
  pack_id: string;
  rule_id: string;
  title: string;
  status: Status;
  severity: Severity;
  check_type: "automated" | "manual" | "hybrid";
  reference: string;
  reference_verified: boolean;
  source_url: string;
  why_it_matters: string;
  remediation: string;
  message: string;
  evidence: Evidence[];
  question: string | null;
  manual_answer: Answer | null;
  fix_diff: string | null;
  fix_prompt?: string | null;
  fix_prompt_ai_enriched?: boolean;
  ai: AIEnrichment | null;
}

export interface Finding {
  id: string;
  fingerprint: string;
  pack_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: Status;
  file: string;
  line: number;
  function: string;
  snippet: string;
  detail: string;
  fix_prompt: string | null;
}

export interface Coverage {
  total: number;
  automated_checked: number;
  manual_answered: number;
  not_assessable: number;
  needs_review: number;
}

export interface PackScore {
  pack_id: string;
  name: string;
  short_name: string;
  score: number | null;
  passed: number;
  failed: number;
  needs_review: number;
  not_assessable: number;
  coverage: Coverage;
}

export interface FlowNode {
  id: string;
  type: "source" | "code" | "sink";
  label: string;
  category: string | null;
}

export interface FlowEdge {
  source: string;
  target: string;
  risky: boolean;
  label: string;
  locations: string[];
}

export interface DiffItem {
  rule_id: string;
  title: string;
  from: Status;
  to: Status;
}

export interface ScanDiff {
  previous_scan_id: string;
  overall_before: number | null;
  overall_after: number | null;
  overall_delta: number | null;
  risk_before: string;
  risk_after: string;
  packs: { pack_id: string; short_name: string; before: number | null; after: number | null; delta: number | null }[];
  fixed: DiffItem[];
  regressed: DiffItem[];
  still_failing: DiffItem[];
}

export interface ScanResult {
  scan_id: string;
  created_at: string;
  target: string;
  packs: string[];
  overall_score: number | null;
  risk_level: "Low" | "Medium" | "High" | "Critical";
  pack_scores: PackScore[];
  results: RuleResult[];
  summary: { files_scanned: number; python_files: number; models_with_pii: number; pii_sinks: number; risky_flows: number };
  data_flow: { nodes: FlowNode[]; edges: FlowEdge[] };
  ai_used: boolean;
  ai_model: string | null;
  ai_classifications: { name: string; category: string; reason: string; file: string | null; line: number | null }[];
  diff: ScanDiff | null;
  findings?: Finding[];
  file_prompts?: Record<string, string>;
  fix_all_prompt?: string | null;
  scoring_formula: string;
  disclaimer: string;
}

export interface CiRun {
  id: string;
  received_at: string;
  repo: string;
  ref: string | null;
  sha: string | null;
  pr_number: number | null;
  provider: string;
  passed: boolean;
  overall_score: number | null;
  overall_delta: number | null;
  new: number;
  fixed: number;
  packs: { pack_id: string; short_name: string; score: number | null; delta: number | null }[];
  reasons: string[];
  run_url: string | null;
}

export interface CiRepo {
  repo: string;
  runs: number;
  last: CiRun;
}

export interface AutopilotTarget {
  detector: string;
  rule_ids: string[];
  title: string;
  severity: Severity;
  status: "pending" | "fixed" | "gave_up";
  strategy: "template" | "agent" | null;
  attempts: number;
  reason: string;
  explanation: string;
  files: string[];
}

export interface AutopilotRun {
  id: string;
  scan_id: string;
  status: "queued" | "running" | "done" | "error";
  stage: string;
  message: string;
  pr_url: string | null;
  created_at: string;
  pr_body: string | null;
  report: {
    before_score: number | null;
    after_score: number | null;
    targets: AutopilotTarget[];
    model: string | null;
    tests_before_ok: boolean | null;
    changed_files: string[];
  } | null;
}

export interface StatBlock { n: number; avg: number | null; median: number | null; p90: number | null; max: number | null }

export interface Economics {
  currency: { usd_inr: number; fx_source: string; fx_retrieved_on: string };
  pricing: { source_url: string; retrieved_on: string; contains_estimates: boolean };
  totals: { ai_calls: number; cost_usd: number; cost_inr: number; scans_with_ai: number; scans_total: number; autopilot_runs: number };
  per_scan_usd: StatBlock;
  per_scan_inr: StatBlock;
  per_autopilot_fix_usd: StatBlock;
  per_1k_loc_usd: StatBlock;
  by_task_model: { task: string; model: string; calls: number; input_tokens: number; output_tokens: number; cached_tokens: number; cost_usd: number; cost_inr: number; share: number; avg_latency_ms: number }[];
  projection: { customers: number; scans_per_month: number; fixes_per_month: number; monthly_usd: number; monthly_inr: number; formula: string };
}

export interface EvalAutopilot {
  model: string; mode: string; targets: number; fixed: number; fix_rate: number | null; avg_attempts_per_fix: number | null;
  cost_usd: number; cost_per_fix_usd: number | null; cost_is_estimate: boolean; avg_latency_s: number | null; errors: string[];
}

export interface EvalResults {
  latest: null | {
    run_at: string; cases: string[];
    detection: { precision: number | null; recall: number | null; review_accuracy: number | null };
    autopilot: EvalAutopilot[];
  };
  history: { run_at: string; precision: number | null; recall: number | null }[];
}

export interface FeedbackSummary {
  total: number;
  per_rule: { rule_id: string; useful: number; false_positive: number; unclear: number; total: number; precision: number | null }[];
  recent: { at: string; rule_id: string; verdict: string; comment: string }[];
  suggestions: { at: string; text: string }[];
  changes: { date: string; source: string; feedback: string; change: string; rules: string[]; commit: string }[];
}

export interface StoreSummary { id: string; label: string; kind: string | null; writers: number; risky: boolean }

export interface BlastReport {
  store_id: string; store: string; kind: string; third_party: boolean;
  fields: { name: string; category: string; sensitive: boolean; weight: number }[];
  categories: string[];
  writers: { code: string; locations: string[] }[];
  rules: { pack_id: string; rule_id: string; title: string; status: string; severity: string; reference: string }[];
  exposure_score: number;
  penalties: { framework: string; obligation: string; reference: string; max_amount: number; currency: string; turnover_pct: number | null; verified: boolean; source_url: string; why: string }[];
  max_penalty_inr: number | null;
  suggestions: { action: string; fields: string[]; projected_score: number; reduction: number }[];
  disclaimer: string;
}

export interface NoticeSet {
  store: string; reference: string; source_url: string; label: string; notes: string[];
  notices: { audience: "board" | "data_principals"; language: string; subject: string; body: string; placeholders: string[]; generated_by: string }[];
}

export interface ReadinessData {
  today: string;
  deadlines: { pack_id: string; pack: string; date: string; days_left: number; label: string; failed_due: number }[];
  groups: { date: string; days_left: number | null; in_force: boolean;
    failed: { pack_id: string; rule_id: string; title: string; severity: string }[];
    needs_review: { pack_id: string; rule_id: string; title: string; severity: string }[] }[];
}

export interface PrivacyNoticeResult {
  notices: { language: string; title: string; body: string; generated_by: string }[];
  facts: Record<string, unknown>;
  mismatches: string[];
  notes: string[];
  reference: string;
  label: string;
}

export interface PublicStats { repos_scanned: number; scans: number; findings_fixed: number; autopilot_fixes: number; autopilot_prs: number; certificates_issued: number; waitlist: number; as_of: string; note: string }
export interface ChangelogEntry { date: string; commit: string; kind: string; scope: string | null; title: string; milestone: string | null }
export interface StateOfDpdp { pack: string; scans: number; published: boolean; median_score?: number | null; share_below_50?: number | null; top_failures?: { rule_id: string; fail_rate: number; scans: number }[] }
export interface Traction {
  days: number;
  per_day: { day: string; scans: number; signups: number; views: number }[];
  totals: { scans: number; signups: number; views: number; scanned_targets: number; activated_targets: number; activation_rate: number | null };
  feedback: { useful: number; false_positive: number; unclear: number };
}

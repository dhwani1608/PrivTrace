import type { Answer, AutopilotRun, BlastReport, ChangelogEntry, PublicStats, StateOfDpdp, Traction, NoticeSet, PrivacyNoticeResult, ReadinessData, StoreSummary, ChecklistItem, CiRepo, CiRun, Economics, EvalResults, FeedbackSummary, PackSummary, SectorProfile, ScanResult, ScanStatus } from "./types";

const BASE = (import.meta.env.VITE_API_URL as string | undefined) ?? "";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, init);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* not JSON */
    }
    throw new Error(detail || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => req<{ status: string; ai_configured: boolean }>("/health"),
  packs: () => req<PackSummary[]>("/api/packs"),
  profiles: () => req<SectorProfile[]>("/api/profiles"),
  checklist: (packs: string[]) => req<ChecklistItem[]>(`/api/checklist?packs=${encodeURIComponent(packs.join(","))}`),
  startScan: (opts: {
    packs: string[];
    answers: Record<string, Answer>;
    githubUrl?: string;
    file?: File;
    baselineId?: string;
    useAi: boolean;
  }) => {
    const fd = new FormData();
    fd.set("packs", opts.packs.join(","));
    fd.set("answers", JSON.stringify(opts.answers));
    fd.set("use_ai", String(opts.useAi));
    if (opts.githubUrl) fd.set("github_url", opts.githubUrl);
    if (opts.file) fd.set("file", opts.file);
    if (opts.baselineId) fd.set("baseline_id", opts.baselineId);
    return req<ScanStatus>("/api/scans", { method: "POST", body: fd });
  },
  startAutopilot: (scanId: string, body: { top: number; rule_ids: string[] | null }) =>
    req<AutopilotRun>(`/api/scans/${scanId}/autopilot`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  autopilot: (runId: string) => req<AutopilotRun>(`/api/autopilot/${runId}`),
  feedback: (scanId: string, body: { rule_id: string; pack_id: string; verdict: string; comment: string }) =>
    req<{ id: number }>(`/api/scans/${scanId}/feedback`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  suggest: (text: string) =>
    req<{ id: number }>("/api/suggestions", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) }),
  share: (scanId: string, days: number) => req<{ token: string; url: string; expires_at: string }>(`/api/scans/${scanId}/share?days=${days}`, { method: "POST" }),
  shared: (token: string) => req<ScanResult>(`/api/shared/${encodeURIComponent(token)}`),
  stores: (scanId: string) => req<StoreSummary[]>(`/api/scans/${scanId}/stores`),
  blast: (scanId: string, store: string) => req<BlastReport>(`/api/scans/${scanId}/blast?store=${encodeURIComponent(store)}`),
  breachNotices: (scanId: string, store: string, languages: string) =>
    req<NoticeSet>(`/api/scans/${scanId}/breach-notices?store=${encodeURIComponent(store)}&languages=${languages}`),
  readiness: (scanId: string) => req<ReadinessData>(`/api/scans/${scanId}/readiness`),
  ask: (scanId: string, question: string) =>
    req<{ answer: string; citations: string[]; tools_used: string[] }>(`/api/scans/${scanId}/ask`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question }) }),
  privacyNotice: (scanId: string, languages: string[], existing: string | null) =>
    req<PrivacyNoticeResult>(`/api/scans/${scanId}/privacy-notice`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ languages, existing_notice: existing }) }),
  waitlist: (email: string, sector: string | null, consent: boolean) =>
    req<{ status: string; delete_url?: string }>("/api/waitlist", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, sector, consent }) }),
  hit: (path: string) => fetch(BASE + "/api/hit", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path }), keepalive: true }).catch(() => undefined),
  stats: () => req<PublicStats>("/api/stats"),
  changelog: () => req<ChangelogEntry[]>("/api/changelog"),
  stateOfDpdp: () => req<StateOfDpdp>("/api/state-of-dpdp"),
  rescan: (scanId: string) => req<ScanStatus>(`/api/scans/${scanId}/rescan`, { method: "POST" }),
  scan: (scanId: string) => req<ScanStatus>(`/api/scans/${scanId}`),
  report: (scanId: string) => req<ScanResult>(`/api/scans/${scanId}/report.json`),
  reportHtmlUrl: (scanId: string, download = false) => `${BASE}/api/scans/${scanId}/report.html${download ? "?download=true" : ""}`,
  reportJsonUrl: (scanId: string) => `${BASE}/api/scans/${scanId}/report.json`,
  ciRepos: () => req<CiRepo[]>("/api/ci/repos"),
  ciRuns: (repo: string) => req<CiRun[]>(`/api/ci/runs?repo=${encodeURIComponent(repo)}&limit=200`),
  reportPdfUrl: (scanId: string) => `${BASE}/api/scans/${scanId}/report.pdf`,
};

const auth = (token: string): RequestInit => (token ? { headers: { Authorization: `Bearer ${token}` } } : {});

export const adminApi = {
  economics: (token: string, customers: number, scans: number, fixes: number) =>
    req<Economics>(`/api/admin/economics?customers=${customers}&scans_per_month=${scans}&fixes_per_month=${fixes}`, auth(token)),
  evals: (token: string) => req<EvalResults>("/api/admin/evals", auth(token)),
  feedback: (token: string) => req<FeedbackSummary>("/api/admin/feedback", auth(token)),
  traction: (token: string) => req<Traction>("/api/admin/traction", auth(token)),
};

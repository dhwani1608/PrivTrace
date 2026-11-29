import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "../api";
import type { AutopilotRun } from "../types";
import { Icon } from "./ui";

type Ctx = { available: boolean; reason: string; run: AutopilotRun | null; busy: boolean; start: (ruleIds?: string[]) => void };
const AutopilotCtx = createContext<Ctx>({ available: false, reason: "", run: null, busy: false, start: () => undefined });
export const useAutopilot = () => useContext(AutopilotCtx);

/** Owns one Autopilot run for a scan: start, poll, expose to the panel and per-finding buttons. */
export function AutopilotProvider({ scanId, canRun, children }: { scanId: string; canRun: boolean; children: ReactNode }) {
  const [run, setRun] = useState<AutopilotRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const busy = !!run && (run.status === "queued" || run.status === "running");

  useEffect(() => {
    if (!run || !busy) return;
    timer.current = window.setTimeout(() => api.autopilot(run.id).then(setRun).catch((e) => setErr(String(e.message ?? e))), 1500);
    return () => window.clearTimeout(timer.current);
  }, [run, busy]);

  const start = (ruleIds?: string[]) => {
    setErr(null);
    api.startAutopilot(scanId, { top: ruleIds?.length ? ruleIds.length : 3, rule_ids: ruleIds ?? null })
      .then(setRun).catch((e) => setErr(String(e.message ?? e)));
  };
  const reason = canRun ? "" : "Autopilot works on GitHub scans (uploaded code is deleted after the scan). Locally: privtrace autopilot ./repo";
  return (
    <AutopilotCtx.Provider value={{ available: canRun, reason, run, busy, start }}>
      {children}
      {err && <p className="rounded-2xl border border-rose-400/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">Autopilot: {err}</p>}
    </AutopilotCtx.Provider>
  );
}

export function AutopilotButton({ ruleIds, compact = false }: { ruleIds?: string[]; compact?: boolean }) {
  const { available, reason, busy, start } = useAutopilot();
  return (
    <button className={compact ? "btn-ghost !px-3 !py-1.5 text-xs" : "btn-violet"} disabled={!available || busy}
      title={available ? "Patch in a sandbox, keep only changes that re-scan clean, open a PR" : reason}
      onClick={() => start(ruleIds)}>
      <Icon name="sparkle" size={compact ? 13 : 15} /> {busy ? "Autopilot running…" : ruleIds ? "Fix with Autopilot" : "Fix top 3 with Autopilot"}
    </button>
  );
}

export function AutopilotPanel() {
  const { run } = useAutopilot();
  if (!run) return null;
  const rep = run.report;
  const done = run.status === "done";
  return (
    <section className="glass p-5 sm:p-6" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="kicker">Autopilot · find → fix → prove</span>
          <h3 className="mt-1 font-display text-xl font-semibold text-white">
            {run.status === "error" ? "Autopilot stopped" : done ? run.message : `${run.stage}…`}
          </h3>
        </div>
        {run.pr_url && <a className="btn-primary" href={run.pr_url} target="_blank" rel="noreferrer"><Icon name="arrow-right" size={15} /> Open pull request</a>}
      </div>
      {run.status === "error" && <p className="mt-2 text-sm text-rose-200">{run.message}</p>}
      {rep && (
        <>
          <p className="mt-3 text-sm text-zinc-300">
            Score <b className="text-white">{rep.before_score?.toFixed(1) ?? "n/a"}</b> → <b className="text-lime">{rep.after_score?.toFixed(1) ?? "n/a"}</b>
            {" "}· every accepted change was re-checked by the deterministic scanner{rep.tests_before_ok ? " and the test suite" : ""}.
            {rep.model ? ` Agent model: ${rep.model}.` : " Fix templates only (no AI)."}
          </p>
          <ul className="mt-4 space-y-2">
            {rep.targets.map((t) => (
              <li key={t.detector} className="flex flex-wrap items-start gap-2 rounded-xl bg-white/[.03] px-3.5 py-2.5 ring-1 ring-white/[.06]">
                <span className={`badge ${t.status === "fixed" ? "bg-lime/15 text-lime" : "bg-sun/15 text-sun"}`}>{t.status === "fixed" ? "fixed" : "needs a human"}</span>
                <span className="font-mono text-xs text-zinc-400">{t.rule_ids.join(", ")}</span>
                <span className="text-sm text-zinc-200">{t.title}</span>
                <span className="w-full text-xs text-zinc-500">{t.status === "fixed" ? t.explanation : t.reason}</span>
              </li>
            ))}
          </ul>
          {run.pr_body && !run.pr_url && (
            <details className="mt-4">
              <summary className="cursor-pointer text-sm text-zinc-300">Pull request description (AI-generated, review before merging)</summary>
              <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap rounded-xl bg-ink-950 p-3 text-xs text-zinc-300">{run.pr_body}</pre>
            </details>
          )}
        </>
      )}
    </section>
  );
}

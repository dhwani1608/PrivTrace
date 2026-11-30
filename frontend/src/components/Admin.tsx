import { useEffect, useState, type ReactNode } from "react";
import { adminApi } from "../api";
import type { Economics, EvalResults } from "../types";
import { Icon, SectionHead, Spinner } from "./ui";

type Tab = "economics" | "evals" | "feedback" | "traction";
const TABS: [Tab, string][] = [["economics", "AI Economics"], ["evals", "Evals"], ["feedback", "Feedback"], ["traction", "Traction"]];

const usd = (v: number | null | undefined, digits = 4) => (v == null ? "—" : `$${v.toFixed(digits)}`);
const inr = (v: number | null | undefined, digits = 2) => (v == null ? "—" : `₹${v.toLocaleString("en-IN", { maximumFractionDigits: digits, minimumFractionDigits: digits })}`);
const pct = (v: number | null | undefined) => (v == null ? "—" : `${Math.round(v * 100)}%`);

function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="glass p-4">
      <div className="kicker">{label}</div>
      <div className="mt-1 font-display text-2xl font-semibold text-white tabular-nums">{value}</div>
      {sub && <div className="mt-1 text-xs text-zinc-400">{sub}</div>}
    </div>
  );
}

export function useAdminToken(): [string, (t: string) => void] {
  const [token, setToken] = useState(() => sessionStorage.getItem("pt_admin") ?? "");
  return [token, (t: string) => { sessionStorage.setItem("pt_admin", t); setToken(t); }];
}

function EconomicsTab({ token }: { token: string }) {
  const [data, setData] = useState<Economics | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [form, setForm] = useState({ customers: 50, scans: 60, fixes: 10 });
  useEffect(() => {
    setErr(null);
    adminApi.economics(token, form.customers, form.scans, form.fixes).then(setData).catch((e) => setErr(String(e.message ?? e)));
  }, [token, form]);
  if (err) return <p className="text-sm text-rose-300">{err}</p>;
  if (!data) return <Spinner />;
  const fx = data.currency.usd_inr;
  const maxCost = Math.max(...data.by_task_model.map((r) => r.cost_usd), 1e-9);
  return (
    <div className="space-y-6">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Cost per scan (avg)" value={inr(data.per_scan_inr.avg)} sub={`${usd(data.per_scan_usd.avg)} · median ${usd(data.per_scan_usd.median)} · n=${data.per_scan_usd.n}`} />
        <Stat label="Cost per Autopilot fix" value={inr(data.per_autopilot_fix_usd.avg != null ? data.per_autopilot_fix_usd.avg * fx : null)} sub={`${usd(data.per_autopilot_fix_usd.avg)} · n=${data.per_autopilot_fix_usd.n}`} />
        <Stat label="Per 1k lines of code" value={usd(data.per_1k_loc_usd.avg, 5)} sub={inr(data.per_1k_loc_usd.avg != null ? data.per_1k_loc_usd.avg * fx : null, 3)} />
        <Stat label="AI spend so far" value={inr(data.totals.cost_inr)} sub={`${data.totals.ai_calls} Gemini calls · ${data.totals.scans_with_ai}/${data.totals.scans_total} scans used AI`} />
      </div>

      <section className="glass p-5">
        <SectionHead n="01" title="Cost by task and model" />
        {data.by_task_model.length === 0 ? <p className="text-sm text-zinc-500">No AI calls logged yet. Run a scan with AI on.</p> : (
          <table className="mt-3 w-full text-sm">
            <thead className="text-left text-xs text-zinc-500"><tr><th className="py-1.5">Task</th><th>Model</th><th className="text-right">Calls</th><th className="text-right">Tokens in / out / cached</th><th className="w-1/4">Share</th><th className="text-right">Cost</th></tr></thead>
            <tbody>
              {data.by_task_model.map((r) => (
                <tr key={r.task + r.model} className="border-t border-white/[.05]">
                  <td className="py-2 font-medium text-white">{r.task}</td>
                  <td className="font-mono text-xs text-zinc-300">{r.model}</td>
                  <td className="text-right tabular-nums">{r.calls}</td>
                  <td className="text-right font-mono text-xs tabular-nums text-zinc-400">{r.input_tokens.toLocaleString()} / {r.output_tokens.toLocaleString()} / {r.cached_tokens.toLocaleString()}</td>
                  <td><div className="h-2 rounded-full bg-white/[.06]"><div className="h-2 rounded-full bg-violet-400" style={{ width: `${(r.cost_usd / maxCost) * 100}%` }} /></div></td>
                  <td className="text-right tabular-nums">{usd(r.cost_usd)} <span className="text-zinc-500">{inr(r.cost_inr, 3)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="glass p-5">
        <SectionHead n="02" title="Projection" />
        <div className="mt-3 flex flex-wrap items-end gap-3 text-sm">
          {([["customers", "Customers"], ["scans", "Scans / month each"], ["fixes", "Autopilot fixes / month each"]] as const).map(([k, label]) => (
            <label key={k} className="flex flex-col gap-1 text-xs text-zinc-400">{label}
              <input type="number" min={0} value={form[k]} onChange={(e) => setForm({ ...form, [k]: Math.max(0, Number(e.target.value) || 0) })}
                className="w-32 rounded-xl bg-ink-950 px-3 py-2 text-sm text-white ring-1 ring-white/10" />
            </label>
          ))}
          <div className="ml-auto text-right">
            <div className="kicker">AI compute per month</div>
            <div className="font-display text-3xl font-semibold text-lime tabular-nums">{inr(data.projection.monthly_inr, 0)}</div>
            <div className="text-xs text-zinc-400">{usd(data.projection.monthly_usd, 2)} · {data.projection.formula}</div>
          </div>
        </div>
      </section>

      <p className="text-xs text-zinc-500">
        Prices: <a className="underline" href={data.pricing.source_url} target="_blank" rel="noreferrer">{data.pricing.source_url}</a> (retrieved {data.pricing.retrieved_on}).
        {data.pricing.contains_estimates && " Some costs are estimates (unverified or Vertex prices assumed equal to Gemini API prices)."} FX: ₹{fx} per USD, {data.currency.fx_source}.
      </p>
    </div>
  );
}

function EvalsTab({ token }: { token: string }) {
  const [data, setData] = useState<EvalResults | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { adminApi.evals(token).then(setData).catch((e) => setErr(String(e.message ?? e))); }, [token]);
  if (err) return <p className="text-sm text-rose-300">{err}</p>;
  if (!data) return <Spinner />;
  const run = data.latest;
  if (!run) return <p className="text-sm text-zinc-500">No eval results yet. Run <code>privtrace eval --models templates,…</code>.</p>;
  return (
    <div className="space-y-6">
      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Detection precision" value={pct(run.detection.precision)} sub="deterministic: same for every model" />
        <Stat label="Detection recall" value={pct(run.detection.recall)} sub={`${run.cases.length} golden repos`} />
        <Stat label="Needs-review accuracy" value={pct(run.detection.review_accuracy)} sub={`run ${new Date(run.run_at).toLocaleString()}`} />
      </div>
      <section className="glass p-5">
        <SectionHead n="01" title="Autopilot fix rate by model" />
        <div className="mt-4 space-y-3">
          {run.autopilot.map((a) => (
            <div key={a.model}>
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
                <span><span className="font-mono text-white">{a.model}</span> <span className="text-xs text-zinc-500">{a.mode}</span></span>
                <span className="tabular-nums text-zinc-300">{a.fixed}/{a.targets} fixed · {a.avg_attempts_per_fix ?? "—"} attempts · {usd(a.cost_per_fix_usd)} per fix{a.cost_is_estimate ? " (est.)" : ""} · {a.avg_latency_s ?? "—"} s</span>
              </div>
              <div className="mt-1.5 h-3 rounded-full bg-white/[.06]"><div className="h-3 rounded-full bg-lime" style={{ width: `${(a.fix_rate ?? 0) * 100}%` }} /></div>
              {a.errors.length > 0 && <div className="mt-1 text-xs text-amber-200/80">{a.errors.join("; ")}</div>}
            </div>
          ))}
        </div>
        <p className="mt-4 text-xs text-zinc-500">When Gemini improves, these bars go up; the detection numbers above do not move.</p>
      </section>
    </div>
  );
}

export default function Admin({ onBack, extraTabs }: { onBack: () => void; extraTabs?: Partial<Record<Tab, (token: string) => ReactNode>> }) {
  const [token, setToken] = useAdminToken();
  const [tab, setTab] = useState<Tab>("economics");
  const [draft, setDraft] = useState(token);
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="kicker">Admin</span>
          <h1 className="mt-2 font-display text-4xl font-semibold tracking-tight text-white">Operations</h1>
        </div>
        <div className="flex items-center gap-2">
          <input type="password" placeholder="Admin token" value={draft} onChange={(e) => setDraft(e.target.value)}
            className="rounded-full bg-ink-950 px-4 py-2 text-sm text-white ring-1 ring-white/10" />
          <button className="btn-ghost" onClick={() => setToken(draft)}>Use token</button>
          <button className="btn-ghost" onClick={onBack}><Icon name="arrow-left" size={15} /> Back</button>
        </div>
      </div>
      <div className="flex flex-wrap gap-2" role="tablist">
        {TABS.filter(([k]) => k === "economics" || k === "evals" || extraTabs?.[k]).map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
            className={`rounded-full px-4 py-1.5 text-sm font-medium ring-1 transition ${tab === k ? "bg-lime text-ink-950 ring-lime" : "text-zinc-300 ring-white/10 hover:bg-white/[.06]"}`}>{label}</button>
        ))}
      </div>
      {tab === "economics" && <EconomicsTab token={token} />}
      {tab === "evals" && <EvalsTab token={token} />}
      {tab !== "economics" && tab !== "evals" && extraTabs?.[tab]?.(token)}
    </div>
  );
}

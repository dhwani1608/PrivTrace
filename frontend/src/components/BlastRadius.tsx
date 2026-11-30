import { useEffect, useState } from "react";
import { api } from "../api";
import type { BlastReport, NoticeSet, StoreSummary } from "../types";
import { Icon, SectionHead, Spinner } from "./ui";

const crore = (inr: number) => `₹${(inr / 1e7).toLocaleString("en-IN")} crore`;
const money = (amount: number, currency: string) => (currency === "INR" ? crore(amount) : `${currency} ${amount.toLocaleString()}`);
const LANGS: [string, string][] = [["en", "English"], ["hi", "हिन्दी"], ["gu", "ગુજરાતી"]];

export default function BlastRadius({ scanId }: { scanId: string }) {
  const [stores, setStores] = useState<StoreSummary[] | null>(null);
  const [sel, setSel] = useState<string | null>(null);
  const [rep, setRep] = useState<BlastReport | null>(null);
  const [notices, setNotices] = useState<NoticeSet | null>(null);
  const [drafting, setDrafting] = useState(false);
  const [lang, setLang] = useState("en");
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => { api.stores(scanId).then(setStores).catch((e) => setErr(String(e.message ?? e))); }, [scanId]);
  useEffect(() => {
    if (!sel) return;
    setRep(null); setNotices(null);
    api.blast(scanId, sel).then(setRep).catch((e) => setErr(String(e.message ?? e)));
  }, [scanId, sel]);

  const draft = () => {
    if (!sel) return;
    setDrafting(true);
    api.breachNotices(scanId, sel, "en,hi,gu").then(setNotices).catch((e) => setErr(String(e.message ?? e))).finally(() => setDrafting(false));
  };

  if (err) return <p className="text-sm text-rose-300">{err}</p>;
  if (!stores) return <Spinner />;
  if (!stores.length) return null;
  const shown = notices?.notices.filter((n) => n.language === lang) ?? [];

  return (
    <section className="glass p-5 sm:p-6">
      <SectionHead n="⚠" title="Breach Blast Radius" sub="Pick a store and simulate a breach: what is exposed, which rules apply, the maximum statutory penalty, and how to shrink the radius." />
      <div className="mt-4 flex flex-wrap gap-2">
        {stores.map((s) => (
          <button key={s.id} onClick={() => setSel(s.id)} aria-pressed={sel === s.id}
            className={`rounded-full px-3.5 py-1.5 text-sm ring-1 transition ${sel === s.id ? "bg-rose-500 text-white ring-rose-400" : "text-zinc-300 ring-white/10 hover:bg-white/[.06]"}`}>
            <Icon name="alert" size={13} /> Simulate breach: {s.label}{s.risky ? " ·" : ""}
          </button>
        ))}
      </div>
      {sel && !rep && <div className="mt-4"><Spinner /></div>}
      {rep && (
        <div className="mt-5 space-y-5">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="rounded-2xl bg-rose-500/10 p-4 ring-1 ring-rose-400/30">
              <div className="kicker">Exposure score</div>
              <div className="mt-1 font-display text-4xl font-semibold text-white tabular-nums">{rep.exposure_score}<span className="text-lg text-zinc-400">/100</span></div>
              <div className="text-xs text-zinc-400">{rep.third_party ? "third party: leaves your systems" : "your infrastructure"}</div>
            </div>
            <div className="rounded-2xl bg-white/[.03] p-4 ring-1 ring-white/[.06] md:col-span-2">
              <div className="kicker">Exposed fields</div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {rep.fields.map((f) => <span key={f.name} className={`rounded-full px-2.5 py-0.5 text-xs ${f.sensitive ? "bg-rose-500/20 text-rose-200" : "bg-white/[.06] text-zinc-300"}`}>{f.name} · {f.category.replace("_", " ")}</span>)}
              </div>
              <div className="mt-2 text-xs text-zinc-500">Written by: {rep.writers.map((w) => `${w.code} (${w.locations.join(", ")})`).join("; ")}</div>
            </div>
          </div>

          {rep.penalties.length > 0 && (
            <div>
              <div className="kicker">Maximum statutory penalty exposure (not a prediction)</div>
              <ul className="mt-2 space-y-1.5 text-sm">
                {rep.penalties.map((p, i) => (
                  <li key={i} className="flex flex-wrap items-baseline justify-between gap-2 rounded-xl bg-white/[.03] px-3.5 py-2 ring-1 ring-white/[.06]">
                    <span><b className="text-white">{p.framework}</b> · {p.obligation} <span className="text-xs text-zinc-500">({p.reference}; {p.why}){p.verified ? "" : " · amount to verify"}</span></span>
                    <span className="font-display font-semibold text-rose-200">up to {money(p.max_amount, p.currency)}{p.turnover_pct ? ` or ${p.turnover_pct}% of turnover` : ""}</span>
                  </li>
                ))}
              </ul>
              {rep.max_penalty_inr && <p className="mt-2 text-xs text-zinc-500">Sum of applicable DPDP maxima: {crore(rep.max_penalty_inr)}. Whether maxima can be combined for one incident is for the Board to decide. {rep.disclaimer} <a className="underline" href={rep.penalties[0].source_url} target="_blank" rel="noreferrer">Source</a></p>}
            </div>
          )}

          <div>
            <div className="kicker">Reduce the radius</div>
            <ul className="mt-2 space-y-1.5 text-sm">
              {rep.suggestions.map((s, i) => (
                <li key={i} className="flex items-center justify-between gap-3 rounded-xl bg-lime/[.06] px-3.5 py-2 ring-1 ring-lime/20">
                  <span className="text-zinc-200">{s.action}</span>
                  <span className="shrink-0 font-mono text-xs text-lime">{rep.exposure_score} → {s.projected_score} (−{s.reduction})</span>
                </li>
              ))}
            </ul>
          </div>

          {rep.rules.length > 0 && (
            <div className="text-xs text-zinc-400">Affected rules: {rep.rules.map((r) => `${r.rule_id} (${r.status.replace("_", " ")})`).join(", ")}</div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button className="btn-violet" onClick={draft} disabled={drafting}><Icon name="file" size={15} /> {drafting ? "Drafting…" : "Draft breach notices (Rule 7)"}</button>
            <span className="text-xs text-zinc-500">Board intimation + notice to affected people in English, Hindi and Gujarati. DRAFT: legal review required.</span>
          </div>
          {notices && (
            <div className="rounded-2xl bg-ink-950/60 p-4 ring-1 ring-white/[.06]">
              <div className="flex flex-wrap gap-2">
                {LANGS.map(([k, label]) => <button key={k} onClick={() => setLang(k)} aria-pressed={lang === k}
                  className={`rounded-full px-3 py-1 text-xs ring-1 ${lang === k ? "bg-white text-ink-950" : "text-zinc-300 ring-white/10"}`}>{label}</button>)}
              </div>
              {notices.notes.map((n, i) => <p key={i} className="mt-2 text-xs text-amber-200/80">{n}</p>)}
              {shown.map((n) => (
                <details key={n.audience} className="mt-3" open>
                  <summary className="cursor-pointer text-sm font-medium text-white">{n.audience === "board" ? "Intimation to the Data Protection Board" : "Notice to affected Data Principals"} · {n.generated_by}</summary>
                  <div className="mt-1 text-xs text-zinc-400">Subject: {n.subject}</div>
                  <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap rounded-xl bg-ink-950 p-3 text-xs text-zinc-200">{n.body}</pre>
                </details>
              ))}
              <p className="mt-3 text-[11px] text-zinc-500">{notices.reference} · <a className="underline" href={notices.source_url} target="_blank" rel="noreferrer">source</a> · {notices.label}</p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

import { useEffect, useState } from "react";
import { api } from "../api";
import type { PrivacyNoticeResult, ReadinessData } from "../types";
import { Icon, SectionHead, Spinner } from "./ui";

const fmt = (iso: string) => new Date(iso + "T00:00:00").toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

export function ReadinessPanel({ scanId }: { scanId: string }) {
  const [data, setData] = useState<ReadinessData | null>(null);
  useEffect(() => { api.readiness(scanId).then(setData).catch(() => setData(null)); }, [scanId]);
  if (!data || !data.deadlines.length) return null;
  const upcoming = data.groups.filter((g) => g.days_left !== null && g.days_left > 0 && g.failed.length + g.needs_review.length > 0);
  return (
    <section className="glass p-5" aria-labelledby="readiness">
      <h2 id="readiness" className="sr-only">Readiness timeline</h2>
      <div className="grid gap-3 md:grid-cols-3">
        {data.deadlines.map((d) => (
          <div key={d.pack_id + d.date} className="rounded-2xl bg-sky-400/10 p-4 ring-1 ring-sky-300/25">
            <div className="kicker">{d.label}</div>
            <div className="mt-1 font-display text-4xl font-semibold text-white tabular-nums">{d.days_left}<span className="ml-1 text-base text-zinc-400">days left</span></div>
            <div className="text-xs text-zinc-400">{d.failed_due} failed finding{d.failed_due === 1 ? "" : "s"} to fix by then</div>
          </div>
        ))}
      </div>
      {upcoming.map((g) => (
        <div key={g.date} className="mt-4">
          <div className="text-sm font-semibold text-white">Fix before {fmt(g.date)}</div>
          <ul className="mt-1.5 flex flex-wrap gap-1.5">
            {g.failed.map((r) => <li key={r.pack_id + r.rule_id} className="rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs text-rose-200">{r.rule_id} · {r.title}</li>)}
            {g.needs_review.map((r) => <li key={r.pack_id + r.rule_id} className="rounded-full bg-sun/10 px-2.5 py-0.5 text-xs text-amber-100">{r.rule_id} (review)</li>)}
          </ul>
        </div>
      ))}
      <p className="mt-3 text-[11px] text-zinc-500">Countdown computed from today ({fmt(data.today)}) and each rule's effective date.</p>
    </section>
  );
}

const EXAMPLES = ["Where does Aadhaar go?", "What breaks if a user withdraws consent?", "Which findings block the May 2027 deadline?"];

export function AskPanel({ scanId }: { scanId: string }) {
  const [q, setQ] = useState("");
  const [log, setLog] = useState<{ q: string; a?: string; cites?: string[]; err?: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const send = (question: string) => {
    if (question.trim().length < 3 || busy) return;
    setBusy(true);
    setLog((l) => [...l, { q: question }]);
    setQ("");
    api.ask(scanId, question)
      .then((r) => setLog((l) => l.map((x, i) => (i === l.length - 1 ? { ...x, a: r.answer, cites: r.citations } : x))))
      .catch((e) => setLog((l) => l.map((x, i) => (i === l.length - 1 ? { ...x, err: String(e.message ?? e) } : x))))
      .finally(() => setBusy(false));
  };
  return (
    <section className="glass p-5 sm:p-6">
      <SectionHead n="?" title="Ask PrivTrace" sub="Questions about this scan, answered from the findings and data-flow map, with file:line and rule citations." />
      <div className="mt-3 flex flex-wrap gap-2">
        {EXAMPLES.map((e) => <button key={e} className="rounded-full px-3 py-1 text-xs text-zinc-300 ring-1 ring-white/10 hover:bg-white/[.06]" onClick={() => send(e)}>{e}</button>)}
      </div>
      <div className="mt-4 space-y-3">
        {log.map((m, i) => (
          <div key={i} className="space-y-1.5">
            <div className="ml-auto w-fit max-w-[85%] rounded-2xl bg-violet-500/20 px-3.5 py-2 text-sm text-white">{m.q}</div>
            {m.a && <div className="w-fit max-w-[95%] whitespace-pre-wrap rounded-2xl bg-white/[.04] px-3.5 py-2 text-sm text-zinc-200 ring-1 ring-white/[.06]">{m.a}
              {m.cites && m.cites.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{m.cites.map((c) => <span key={c} className="rounded bg-ink-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">{c}</span>)}</div>}
            </div>}
            {m.err && <div className="text-xs text-rose-300">{m.err}</div>}
            {!m.a && !m.err && <Spinner />}
          </div>
        ))}
      </div>
      <form className="mt-4 flex gap-2" onSubmit={(e) => { e.preventDefault(); send(q); }}>
        <input value={q} onChange={(e) => setQ(e.target.value)} maxLength={1000} placeholder="Ask about this scan…"
          className="min-w-0 flex-1 rounded-full bg-ink-950 px-4 py-2 text-sm text-white ring-1 ring-white/10" />
        <button className="btn-primary" disabled={busy}><Icon name="arrow-right" size={15} /> Ask</button>
      </form>
      <p className="mt-2 text-[11px] text-zinc-500">Gemini sees only the redacted report (code is deleted after the scan). Engineering evidence, not legal advice.</p>
    </section>
  );
}

export function NoticePanel({ scanId }: { scanId: string }) {
  const [existing, setExisting] = useState("");
  const [res, setRes] = useState<PrivacyNoticeResult | null>(null);
  const [lang, setLang] = useState("en");
  const [busy, setBusy] = useState(false);
  const run = () => {
    setBusy(true);
    api.privacyNotice(scanId, ["en", "hi", "gu"], existing || null).then(setRes).finally(() => setBusy(false));
  };
  const n = res?.notices.find((x) => x.language === lang);
  return (
    <section className="glass p-5 sm:p-6">
      <SectionHead n="§" title="Privacy notice generator" sub="A DPDP notice drafted from what your code actually collects and shares. Paste your current notice to see what it misses." />
      <textarea value={existing} onChange={(e) => setExisting(e.target.value)} rows={4} placeholder="Optional: paste your current privacy notice"
        className="mt-3 w-full rounded-2xl bg-ink-950 p-3 text-sm text-white ring-1 ring-white/10" />
      <button className="btn-violet mt-2" onClick={run} disabled={busy}><Icon name="file" size={15} /> {busy ? "Drafting…" : "Generate notice (English, Hindi, Gujarati)"}</button>
      {res && (
        <div className="mt-4 space-y-3">
          {res.mismatches.length > 0 && (
            <div className="rounded-2xl bg-rose-500/10 p-3 ring-1 ring-rose-400/30">
              <div className="text-sm font-semibold text-rose-200">Your notice vs. your code</div>
              <ul className="mt-1 list-disc pl-5 text-sm text-rose-100">{res.mismatches.map((m, i) => <li key={i}>{m}</li>)}</ul>
            </div>
          )}
          <div className="flex gap-2">
            {[["en", "English"], ["hi", "हिन्दी"], ["gu", "ગુજરાતી"]].map(([k, l]) => <button key={k} onClick={() => setLang(k)} aria-pressed={lang === k}
              className={`rounded-full px-3 py-1 text-xs ring-1 ${lang === k ? "bg-white text-ink-950" : "text-zinc-300 ring-white/10"}`}>{l}</button>)}
          </div>
          {res.notes.map((x, i) => <p key={i} className="text-xs text-amber-200/80">{x}</p>)}
          {n && <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap rounded-xl bg-ink-950 p-3 text-xs text-zinc-200">{n.body}</pre>}
          <p className="text-[11px] text-zinc-500">{res.reference} · {res.label}</p>
        </div>
      )}
    </section>
  );
}

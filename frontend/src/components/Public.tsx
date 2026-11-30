import { useEffect, useState, type ReactNode } from "react";
import { adminApi, api } from "../api";
import type { ChangelogEntry, PackSummary, PublicStats, StateOfDpdp, Traction } from "../types";
import { Icon, SectionHead, Spinner } from "./ui";

const GITHUB_APP_URL = (import.meta.env.VITE_GITHUB_APP_URL as string | undefined) ?? "";

function daysUntil(iso: string): number {
  const d = new Date(iso + "T00:00:00+05:30").getTime();
  return Math.max(0, Math.ceil((d - Date.now()) / 86_400_000));
}

function Countdown({ date }: { date: string }) {
  const [days, setDays] = useState(daysUntil(date));
  useEffect(() => { const t = window.setInterval(() => setDays(daysUntil(date)), 60_000); return () => window.clearInterval(t); }, [date]);
  return <span className="tabular-nums">{days}</span>;
}

export function Landing({ onScan, onStart }: { onScan: (githubUrl: string) => void; onStart: () => void }) {
  const [dpdp, setDpdp] = useState<PackSummary | null>(null);
  const [url, setUrl] = useState("");
  useEffect(() => { api.packs().then((p) => setDpdp(p.find((x) => x.id === "dpdp-2023") ?? null)).catch(() => undefined); }, []);
  const deadline = dpdp?.next_effective_date;
  return (
    <div className="space-y-16">
      <section className="pt-6 text-center">
        <span className="kicker">DPDP · RBI · CERT-In · OWASP LLM · PCI · GDPR</span>
        <h1 className="mx-auto mt-4 max-w-4xl font-display text-5xl font-semibold leading-[1.05] tracking-tight text-white sm:text-7xl">
          Find it. Fix it. <span className="text-lime">Prove it.</span>
        </h1>
        <p className="mx-auto mt-5 max-w-2xl text-lg text-zinc-300">
          PrivTrace scans your code for personal-data risks under India's DPDP Act and 15 other frameworks, opens pull requests that fix them, and proves deletion works with a signed certificate.
        </p>
        {deadline && (
          <div className="mx-auto mt-8 inline-flex flex-wrap items-baseline justify-center gap-3 rounded-3xl bg-rose-500/10 px-6 py-4 ring-1 ring-rose-400/30">
            <span className="font-display text-6xl font-semibold text-white"><Countdown date={deadline} /></span>
            <span className="text-left text-sm text-rose-100">days until most DPDP Rules obligations apply<br /><span className="text-zinc-400">({new Date(deadline + "T00:00:00").toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}; penalties up to ₹250 crore per breach of security safeguards)</span></span>
          </div>
        )}
        <form className="mx-auto mt-8 flex max-w-xl flex-col gap-2 sm:flex-row" onSubmit={(e) => { e.preventDefault(); if (url.trim()) onScan(url.trim()); }}>
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/you/your-public-repo" aria-label="Public GitHub repository URL"
            className="min-w-0 flex-1 rounded-full bg-ink-950 px-5 py-3 text-white ring-1 ring-white/15" />
          <button className="btn-primary justify-center" type="submit"><Icon name="arrow-right" size={16} /> Free scan</button>
        </form>
        <p className="mt-2 text-xs text-zinc-500">Public repos, no sign-up. Code is deleted after the scan. <button className="underline" onClick={onStart}>Private repo or ZIP? Start here</button></p>
      </section>

      <section className="grid gap-4 md:grid-cols-3">
        {[
          ["The problem", "AI apps leak personal data into prompts, logs and vector stores. One logged PAN is a DPDP security failure, and most teams can't see where their data goes."],
          ["Find → fix", "Deterministic scanning against 166 rules with file:line evidence. Autopilot patches the top findings and keeps only fixes that re-scan clean, then opens a PR. It never auto-merges."],
          ["Prove", "Verify plants a fake user, calls your delete API and searches every store. On PASS you get an Erasure Proof Certificate signed with Cloud KMS that anyone can verify."],
        ].map(([t, b]) => (
          <div key={t} className="glass p-6"><h2 className="font-display text-xl font-semibold text-white">{t}</h2><p className="mt-2 text-sm text-zinc-300">{b}</p></div>
        ))}
      </section>

      <Pricing />
      <Waitlist />

      <section className="glass p-6 text-center">
        <h2 className="font-display text-2xl font-semibold text-white">Built by</h2>
        <p className="mt-2 text-zinc-300">Dhwani Vyas · Anant Kalra · Dhwani Bhut</p>
        <p className="mt-1 text-xs text-zinc-500">Startup Buildathon 2026 · built on Google Cloud (Cloud Run, Vertex AI in Mumbai, Cloud KMS)</p>
      </section>
    </div>
  );
}

function Pricing() {
  const tiers: [string, string, string, string[]][] = [
    ["Free", "₹0", "Public repos", ["Scans + report", "Fix prompts", "MCP server"]],
    ["Startup", "₹4,999", "per repo / month (placeholder)", ["CI gate + PR comments", "All India packs", "Feedback-tuned rules"]],
    ["Pro", "₹19,999", "per repo / month (placeholder)", ["Autopilot PRs", "Verify + signed certificates", "All 16 packs, Blast Radius, notices"]],
  ];
  return (
    <section id="pricing">
      <SectionHead n="₹" title="Pricing" sub="Placeholder tiers while we finalise with pilot users." />
      <div className="mt-4 grid gap-4 md:grid-cols-3">
        {tiers.map(([name, price, unit, feats]) => (
          <div key={name} className="glass flex flex-col p-6">
            <div className="kicker">{name}</div>
            <div className="mt-2 font-display text-4xl font-semibold text-white">{price}</div>
            <div className="text-xs text-zinc-400">{unit}</div>
            <ul className="mt-4 space-y-1.5 text-sm text-zinc-300">{feats.map((f) => <li key={f}><Icon name="check" size={13} className="mr-1 inline text-lime" />{f}</li>)}</ul>
          </div>
        ))}
      </div>
    </section>
  );
}

function Waitlist() {
  const [email, setEmail] = useState("");
  const [sector, setSector] = useState("");
  const [consent, setConsent] = useState(false);
  const [state, setState] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const submit = () => {
    setErr(null);
    api.waitlist(email, sector || null, consent)
      .then((r) => setState(r.status === "joined" ? "You're on the list. We sent nothing yet: no newsletters, just early access." : "You're already on the list."))
      .catch((e) => setErr(String(e.message ?? e)));
  };
  return (
    <section className="glass p-6" id="waitlist">
      <div className="grid gap-6 md:grid-cols-2">
        <div>
          <h2 className="font-display text-2xl font-semibold text-white">Get early access</h2>
          <p className="mt-2 text-sm text-zinc-300">Autopilot PRs and certificates for private repos. Install the GitHub App or join the waitlist.</p>
          {GITHUB_APP_URL
            ? <a className="btn-violet mt-4 inline-flex" href={GITHUB_APP_URL}><Icon name="plus" size={15} /> Install the GitHub App</a>
            : <span className="mt-4 inline-flex rounded-full bg-white/[.06] px-4 py-2 text-xs text-zinc-400">GitHub App: opening to pilot users soon</span>}
        </div>
        {state ? <p className="self-center text-sm text-lime">{state}</p> : (
          <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); submit(); }}>
            <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="work email" aria-label="Email"
              className="w-full rounded-full bg-ink-950 px-4 py-2.5 text-sm text-white ring-1 ring-white/10" />
            <select value={sector} onChange={(e) => setSector(e.target.value)} aria-label="Sector" className="w-full rounded-full bg-ink-950 px-4 py-2.5 text-sm text-white ring-1 ring-white/10">
              <option value="">Sector (optional)</option>
              {["AI SaaS", "Fintech / lending", "Payments", "Broking / advisory", "Insurance", "Health", "Other"].map((s) => <option key={s}>{s}</option>)}
            </select>
            <label className="flex items-start gap-2 text-xs text-zinc-400">
              <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} className="mt-0.5" />
              I agree that PrivTrace may email me about early access to PrivTrace. I can delete this sign-up at any time.
            </label>
            <button className="btn-primary" disabled={!consent || !email}>Join the waitlist</button>
            {err && <p className="text-xs text-rose-300">{err}</p>}
            <p className="text-[11px] text-zinc-500">We store your email and sector only, for this purpose only. No trackers on this site.</p>
          </form>
        )}
      </div>
    </section>
  );
}

export function StatsPage() {
  const [s, setS] = useState<PublicStats | null>(null);
  useEffect(() => { api.stats().then(setS).catch(() => undefined); }, []);
  if (!s) return <Spinner />;
  const items: [string, number][] = [["Repos scanned", s.repos_scanned], ["Scans", s.scans], ["Findings fixed", s.findings_fixed],
    ["Autopilot PRs", s.autopilot_prs], ["Certificates issued", s.certificates_issued], ["Waitlist", s.waitlist]];
  return (
    <div className="space-y-6">
      <h1 className="font-display text-4xl font-semibold text-white">PrivTrace in numbers</h1>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {items.map(([k, v]) => <div key={k} className="glass p-6"><div className="kicker">{k}</div><div className="mt-2 font-display text-5xl font-semibold text-white tabular-nums">{v.toLocaleString()}</div></div>)}
      </div>
      <p className="text-xs text-zinc-500">{s.note} As of {new Date(s.as_of).toLocaleString()}.</p>
    </div>
  );
}

export function ChangelogPage() {
  const [items, setItems] = useState<ChangelogEntry[] | null>(null);
  useEffect(() => { api.changelog().then(setItems).catch(() => setItems([])); }, []);
  if (!items) return <Spinner />;
  const byDate = items.reduce<Record<string, ChangelogEntry[]>>((m, e) => ({ ...m, [e.date]: [...(m[e.date] ?? []), e] }), {});
  return (
    <div className="space-y-6">
      <h1 className="font-display text-4xl font-semibold text-white">Changelog</h1>
      <p className="text-sm text-zinc-400">Generated from our git history. {items.length} changes shipped.</p>
      {Object.entries(byDate).map(([d, es]) => (
        <section key={d} className="glass p-5">
          <div className="kicker">{new Date(d + "T00:00:00").toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}</div>
          <ul className="mt-2 space-y-1.5 text-sm">
            {es.map((e) => (
              <li key={e.commit} className="flex flex-wrap items-baseline gap-2">
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${e.kind === "feat" ? "bg-lime/15 text-lime" : e.kind === "fix" ? "bg-rose-500/15 text-rose-200" : "bg-white/[.06] text-zinc-300"}`}>{e.kind}</span>
                <span className="text-zinc-200">{e.title}</span>
                {e.milestone && <span className="text-xs text-violet-300">{e.milestone}</span>}
                <span className="font-mono text-[11px] text-zinc-500">{e.commit}</span>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

export function StateOfDpdpPage() {
  const [s, setS] = useState<StateOfDpdp | null>(null);
  useEffect(() => { api.stateOfDpdp().then(setS).catch(() => undefined); }, []);
  if (!s) return <Spinner />;
  return (
    <div className="space-y-6">
      <span className="kicker">Report</span>
      <h1 className="font-display text-4xl font-semibold text-white">The State of DPDP readiness</h1>
      <p className="max-w-2xl text-sm text-zinc-300">Aggregate, anonymised results from public repositories scanned with PrivTrace. No repository names, no code, no findings text. Per-rule numbers appear only once at least 5 scans back them.</p>
      <div className="grid gap-4 sm:grid-cols-3">
        <div className="glass p-6"><div className="kicker">Public scans</div><div className="mt-2 font-display text-5xl font-semibold text-white">{s.scans}</div></div>
        <div className="glass p-6"><div className="kicker">Median DPDP score</div><div className="mt-2 font-display text-5xl font-semibold text-white">{s.median_score == null ? "—" : Math.round(s.median_score)}</div></div>
        <div className="glass p-6"><div className="kicker">Score below 50</div><div className="mt-2 font-display text-5xl font-semibold text-white">{s.share_below_50 == null ? "—" : `${Math.round(s.share_below_50 * 100)}%`}</div></div>
      </div>
      {s.published && s.top_failures ? (
        <section className="glass p-5">
          <SectionHead n="1" title="Most common failures" />
          <ul className="mt-3 space-y-2">{s.top_failures.map((t) => (
            <li key={t.rule_id} className="text-sm"><div className="flex justify-between"><span className="font-mono text-white">{t.rule_id}</span><span className="text-zinc-400">{Math.round(t.fail_rate * 100)}% of {t.scans} scans</span></div>
              <div className="mt-1 h-2 rounded-full bg-white/[.06]"><div className="h-2 rounded-full bg-rose-400" style={{ width: `${t.fail_rate * 100}%` }} /></div></li>))}</ul>
        </section>
      ) : <p className="text-sm text-zinc-500">Not enough public scans yet to publish per-rule statistics (minimum 5).</p>}
      <p className="text-xs text-zinc-500">Engineering evidence from automated scans, not legal advice.</p>
    </div>
  );
}

export function TractionTab({ token }: { token: string }) {
  const [t, setT] = useState<Traction | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { adminApi.traction(token).then(setT).catch((e) => setErr(String(e.message ?? e))); }, [token]);
  if (err) return <p className="text-sm text-rose-300">{err}</p>;
  if (!t) return <Spinner />;
  const max = Math.max(1, ...t.per_day.map((d) => d.scans));
  const Card = ({ k, v }: { k: string; v: ReactNode }) => <div className="glass p-4"><div className="kicker">{k}</div><div className="mt-1 font-display text-3xl font-semibold text-white tabular-nums">{v}</div></div>;
  return (
    <div className="space-y-6">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <Card k={`Scans (${t.days}d)`} v={t.totals.scans} />
        <Card k="Waitlist sign-ups" v={t.totals.signups} />
        <Card k="Page views" v={t.totals.views} />
        <Card k="Activation (scan → fix)" v={t.totals.activation_rate == null ? "—" : `${Math.round(t.totals.activation_rate * 100)}%`} />
        <Card k="Feedback 👍 / 👎 / 🤷" v={`${t.feedback.useful} / ${t.feedback.false_positive} / ${t.feedback.unclear}`} />
      </div>
      <section className="glass p-5">
        <SectionHead n="01" title="Scans per day" />
        <div className="mt-4 flex h-40 items-end gap-1">
          {t.per_day.map((d) => <div key={d.day} title={`${d.day}: ${d.scans} scans, ${d.signups} sign-ups, ${d.views} views`} className="flex-1 rounded-t bg-violet-400" style={{ height: `${(d.scans / max) * 100}%`, minHeight: d.scans ? 4 : 1 }} />)}
        </div>
        <p className="mt-2 text-xs text-zinc-500">Activation = a scanned repo that later got a fix (an Autopilot fix or a rescan with a higher score).</p>
      </section>
    </div>
  );
}

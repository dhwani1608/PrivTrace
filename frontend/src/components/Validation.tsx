import { createContext, useContext, useState } from "react";
import { api } from "../api";
import type { RuleResult, ScanResult, Severity } from "../types";
import { Icon } from "./ui";

/** Which scan the report shows, and whether it is a read-only share view. */
export const ScanCtx = createContext<{ scanId: string; readOnly: boolean }>({ scanId: "", readOnly: false });

type Verdict = "useful" | "false_positive" | "unclear";
const VERDICTS: [Verdict, string, string][] = [["useful", "👍", "Useful"], ["false_positive", "👎", "False positive"], ["unclear", "🤷", "Unclear"]];

export function FeedbackBar({ r }: { r: RuleResult }) {
  const { scanId, readOnly } = useContext(ScanCtx);
  const [sent, setSent] = useState<Verdict | null>(null);
  const [picked, setPicked] = useState<Verdict | null>(null);
  const [comment, setComment] = useState("");
  const [err, setErr] = useState<string | null>(null);
  if (readOnly || r.status === "passed" || r.status === "not_assessable") return null;
  const send = (v: Verdict, text = "") => {
    setErr(null);
    api.feedback(scanId, { rule_id: r.rule_id, pack_id: r.pack_id, verdict: v, comment: text })
      .then(() => setSent(v)).catch((e) => setErr(String(e.message ?? e)));
  };
  if (sent) return <p className="text-xs text-lime">Thanks: your feedback on {r.rule_id} helps us tune this rule.</p>;
  return (
    <div className="rounded-xl bg-white/[.03] px-3.5 py-2.5 ring-1 ring-white/[.06]">
      <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
        <span>Was this finding right?</span>
        {VERDICTS.map(([v, emoji, label]) => (
          <button key={v} onClick={() => setPicked(v)} aria-pressed={picked === v}
            className={`rounded-full px-2.5 py-1 ring-1 transition ${picked === v ? "bg-violet-500/25 text-white ring-violet-400/50" : "ring-white/10 hover:bg-white/[.06]"}`}>
            <span aria-hidden="true">{emoji}</span> {label}
          </button>
        ))}
      </div>
      {picked && (
        <div className="mt-2 flex flex-wrap gap-2">
          <input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={1000} placeholder="Optional: what was wrong or unclear? (don't paste personal data)"
            className="min-w-0 flex-1 rounded-full bg-ink-950 px-3 py-1.5 text-xs text-white ring-1 ring-white/10" />
          <button className="btn-ghost !px-3 !py-1.5 text-xs" onClick={() => send(picked, comment)}>Send</button>
        </div>
      )}
      {err && <p className="mt-1 text-xs text-rose-300">{err}</p>}
    </div>
  );
}

const SEV: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** The three failed findings to fix first: most severe, code-evidenced, with a ready fix if possible. */
export function FixFirstCard({ result, onOpen }: { result: ScanResult; onOpen: (r: RuleResult) => void }) {
  const seen = new Set<string>();
  const top = result.results
    .filter((r) => r.status === "failed")
    .sort((a, b) => SEV[a.severity] - SEV[b.severity] || Number(!!b.fix_diff) - Number(!!a.fix_diff) || b.evidence.length - a.evidence.length)
    .filter((r) => (seen.has(r.title) ? false : (seen.add(r.title), true)))
    .slice(0, 3);
  if (!top.length) return null;
  return (
    <section className="glass p-5" aria-labelledby="fix-first">
      <div className="flex items-center gap-2"><Icon name="alert" size={16} className="text-rose-300" /><h2 id="fix-first" className="font-display text-lg font-semibold text-white">Fix these 3 first</h2></div>
      <ol className="mt-3 grid gap-3 md:grid-cols-3">
        {top.map((r, i) => (
          <li key={r.pack_id + r.rule_id}>
            <button onClick={() => onOpen(r)} className="flex h-full w-full flex-col rounded-2xl bg-white/[.03] p-4 text-left ring-1 ring-white/[.06] transition hover:bg-white/[.06]">
              <span className="font-mono text-[11px] text-zinc-500">{i + 1} · {r.severity} · {r.rule_id}</span>
              <span className="mt-1 text-sm font-medium text-white">{r.title}</span>
              <span className="mt-auto pt-2 text-xs text-zinc-400">{r.evidence[0] ? `${r.evidence[0].file}:${r.evidence[0].line}` : "checklist"}{r.fix_diff ? " · fix ready" : ""}</span>
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function ShareButton({ scanId }: { scanId: string }) {
  const [url, setUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const share = () => api.share(scanId, 7).then((s) => {
    const link = `${window.location.origin}/#share=${s.token}`;
    setUrl(link);
    navigator.clipboard?.writeText(link).then(() => setCopied(true)).catch(() => undefined);
  });
  return url ? (
    <span className="inline-flex items-center gap-2 rounded-full bg-white/[.06] px-3 py-1.5 text-xs text-zinc-300 ring-1 ring-white/10">
      <Icon name="check" size={13} /> {copied ? "Link copied" : "Read-only link"} (7 days, no code): <a className="underline" href={url}>open</a>
    </span>
  ) : (
    <button className="btn-ghost" onClick={share} title="Read-only link that expires in 7 days. Contains redacted findings, no prompts or code diffs."><Icon name="arrow-right" size={15} /> Share</button>
  );
}

export function SuggestionBox() {
  const [text, setText] = useState("");
  const [done, setDone] = useState(false);
  if (done) return <span className="text-xs text-lime">Thanks: it goes straight to the founders.</span>;
  return (
    <form className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); if (text.trim().length >= 3) api.suggest(text).then(() => setDone(true)); }}>
      <label htmlFor="suggest" className="text-xs text-zinc-400">What should we build next?</label>
      <input id="suggest" value={text} onChange={(e) => setText(e.target.value)} maxLength={2000} placeholder="e.g. a pack for …"
        className="w-56 rounded-full bg-ink-950 px-3 py-1.5 text-xs text-white ring-1 ring-white/10" />
      <button className="btn-ghost !px-3 !py-1.5 text-xs" type="submit">Send</button>
    </form>
  );
}

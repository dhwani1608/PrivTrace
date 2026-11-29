import { useEffect, useState } from "react";
import { adminApi } from "../api";
import type { FeedbackSummary } from "../types";
import { SectionHead, Spinner } from "./ui";

const pct = (v: number | null) => (v == null ? "—" : `${Math.round(v * 100)}%`);

export default function FeedbackTab({ token }: { token: string }) {
  const [data, setData] = useState<FeedbackSummary | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { adminApi.feedback(token).then(setData).catch((e) => setErr(String(e.message ?? e))); }, [token]);
  if (err) return <p className="text-sm text-rose-300">{err}</p>;
  if (!data) return <Spinner />;
  return (
    <div className="space-y-6">
      <section className="glass p-5">
        <SectionHead n="01" title={`Precision per rule (${data.total} votes)`} />
        {data.per_rule.length === 0 ? <p className="mt-2 text-sm text-zinc-500">No feedback yet. Users vote 👍 / 👎 / 🤷 on each finding.</p> : (
          <table className="mt-3 w-full text-sm">
            <thead className="text-left text-xs text-zinc-500"><tr><th className="py-1.5">Rule</th><th className="text-right">👍</th><th className="text-right">👎</th><th className="text-right">🤷</th><th className="w-1/3">Precision (useful ÷ judged)</th></tr></thead>
            <tbody>
              {data.per_rule.map((r) => (
                <tr key={r.rule_id} className="border-t border-white/[.05]">
                  <td className="py-2 font-mono text-xs text-white">{r.rule_id}</td>
                  <td className="text-right tabular-nums">{r.useful}</td>
                  <td className="text-right tabular-nums">{r.false_positive}</td>
                  <td className="text-right tabular-nums">{r.unclear}</td>
                  <td><div className="flex items-center gap-2"><div className="h-2 flex-1 rounded-full bg-white/[.06]"><div className={`h-2 rounded-full ${(r.precision ?? 1) < 0.7 ? "bg-rose-400" : "bg-lime"}`} style={{ width: `${(r.precision ?? 0) * 100}%` }} /></div><span className="w-10 text-right tabular-nums text-xs">{pct(r.precision)}</span></div></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="glass p-5">
        <SectionHead n="02" title="Feedback → change → commit" />
        <ul className="mt-3 space-y-3">
          {data.changes.map((c, i) => (
            <li key={i} className="rounded-xl bg-white/[.03] p-3 text-sm ring-1 ring-white/[.06]">
              <div className="text-xs text-zinc-500">{c.date} · {c.source} · {c.rules.join(", ")} · <span className="font-mono">{c.commit}</span></div>
              <div className="mt-1 text-zinc-300">“{c.feedback}”</div>
              <div className="mt-1 text-lime">→ {c.change}</div>
            </li>
          ))}
        </ul>
      </section>
      <div className="grid gap-4 md:grid-cols-2">
        <section className="glass p-5">
          <SectionHead n="03" title="Recent comments" />
          <ul className="mt-2 space-y-2 text-sm text-zinc-300">{data.recent.length ? data.recent.map((c, i) => <li key={i}><span className="font-mono text-xs text-zinc-500">{c.rule_id} · {c.verdict}</span><br />{c.comment}</li>) : <li className="text-zinc-500">None yet.</li>}</ul>
        </section>
        <section className="glass p-5">
          <SectionHead n="04" title="What should we build next?" />
          <ul className="mt-2 space-y-2 text-sm text-zinc-300">{data.suggestions.length ? data.suggestions.map((s, i) => <li key={i}>{s.text}</li>) : <li className="text-zinc-500">None yet.</li>}</ul>
        </section>
      </div>
    </div>
  );
}

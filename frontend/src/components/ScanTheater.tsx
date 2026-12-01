// Motion for the scan wait: an illustrative code tracer, a stage-driven progress bar and a facts ticker.
// Everything here is decorative or comes from public facts (docs/PITCH_FACTS.md); it never shows customer code.
import { useEffect, useRef, useState } from "react";

type Line = { code: string; tag?: string; indent?: number };

// Generic sample code (no real data) that shows what "tracing personal data" means.
const SAMPLE: Line[] = [
  { code: "def signup(req):" },
  { code: "user = User(email=req.email, phone=req.phone)", indent: 1, tag: "personal data" },
  { code: "db.save(user)", indent: 1 },
  { code: "logger.info(f\"new user {user.email}\")", indent: 1, tag: "PII → log" },
  { code: "return ok(user.id)", indent: 1 },
  { code: "" },
  { code: "def ask_bot(user, question):" },
  { code: "prompt = f\"{user.name}: {question}\"", indent: 1, tag: "PII → prompt" },
  { code: "return llm.generate(prompt)", indent: 1, tag: "LLM sink" },
  { code: "" },
  { code: "def export(rows):" },
  { code: "requests.post(\"http://partner.example/api\", json=rows)", indent: 1, tag: "plain HTTP" },
  { code: "" },
  { code: "def delete_account(uid):" },
  { code: "db.users.delete(uid)", indent: 1 },
  { code: "cache.get(f\"profile:{uid}\")", indent: 1, tag: "erasure gap" },
  { code: "" },
  { code: "API_KEY = os.environ[\"PAYMENTS_KEY\"]", tag: "ok: env secret" },
  { code: "card = vault.tokenize(req.card)" },
  { code: "" },
];

const LH = 26; // px per code row
const ROWS_ABOVE = 4;
const ROWS_BELOW = 5;

export function CodeTracer() {
  const [i, setI] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setI((x) => x + 1), 700);
    return () => clearInterval(t);
  }, []);
  const rows = [];
  for (let k = i - ROWS_ABOVE; k <= i + ROWS_BELOW; k++) {
    const line = SAMPLE[((k % SAMPLE.length) + SAMPLE.length) % SAMPLE.length];
    const passed = k <= i;
    const ok = line.tag?.startsWith("ok");
    rows.push(
      <div key={k} className="absolute inset-x-0 flex items-center gap-3 px-4 font-mono text-[12px] transition-[top,opacity] duration-700 ease-out"
        style={{ top: (k - i + ROWS_ABOVE) * LH, height: LH, opacity: k === i + ROWS_BELOW ? 0 : 1 }}>
        <span className="w-6 shrink-0 text-right text-zinc-600 tabular-nums">{((k % 99) + 99) % 99 + 1}</span>
        <span className={`truncate ${k === i ? "text-white" : passed ? "text-zinc-400" : "text-zinc-500"}`}
          style={{ paddingLeft: (line.indent ?? 0) * 16 }}>{line.code || " "}</span>
        {line.tag && passed && (
          <span className={`ml-auto shrink-0 animate-fade-up rounded-full px-2 py-0.5 text-[10px] font-semibold ${ok
            ? "bg-white/[.06] text-zinc-300 ring-1 ring-white/10" : "bg-lime/15 text-lime ring-1 ring-lime/30"}`}>
            {line.tag}
          </span>
        )}
      </div>,
    );
  }
  return (
    <figure className="mx-auto w-full max-w-md" aria-hidden="true">
      <div className="overflow-hidden rounded-2xl border border-white/10 bg-ink-950/70 shadow-lift backdrop-blur">
        <div className="flex items-center gap-1.5 border-b border-white/[.06] px-4 py-2.5">
          <span className="h-2.5 w-2.5 rounded-full bg-white/10" /><span className="h-2.5 w-2.5 rounded-full bg-white/10" /><span className="h-2.5 w-2.5 rounded-full bg-white/10" />
          <span className="ml-3 font-mono text-[11px] text-zinc-500">tracing personal data…</span>
        </div>
        <div className="relative" style={{ height: (ROWS_ABOVE + ROWS_BELOW) * LH }}>
          {rows}
          {/* the beam sits on the current line */}
          <div className="pointer-events-none absolute inset-x-0" style={{ top: ROWS_ABOVE * LH, height: LH }}>
            <div className="absolute inset-0 bg-gradient-to-r from-violet-500/0 via-violet-500/20 to-violet-500/0" />
            <div className="absolute inset-x-0 bottom-0 h-px shimmer-line" />
            <div className="absolute inset-x-0 top-0 h-px bg-violet-400/40" />
          </div>
          <div className="pointer-events-none absolute inset-x-0 top-0 h-10 bg-gradient-to-b from-ink-950 to-transparent" />
          <div className="pointer-events-none absolute inset-x-0 bottom-0 h-10 bg-gradient-to-t from-ink-950 to-transparent" />
        </div>
      </div>
      <figcaption className="mt-2 text-center text-[11px] text-zinc-500">Illustration of what the scanner looks for</figcaption>
    </figure>
  );
}

// Stage targets for an estimated, never-backwards progress bar.
const TARGET: Record<string, number> = { queued: 6, fetching: 22, analyzing: 55, evaluating: 82, explaining: 93, done: 100 };
const ORDER = ["queued", "fetching", "analyzing", "evaluating", "explaining", "done"];

export function useSmoothProgress(stage: string | undefined) {
  const [p, setP] = useState(2);
  const stageRef = useRef(stage ?? "queued");
  stageRef.current = stage ?? "queued";
  useEffect(() => {
    const t = setInterval(() => {
      setP((cur) => {
        const s = stageRef.current;
        if (s === "done") return 100;
        const floor = TARGET[s] ?? 2;
        const next = ORDER[ORDER.indexOf(s) + 1];
        const cap = (next ? TARGET[next] : 99) - 3; // creep inside the stage, never reach the next one
        const base = Math.max(cur, floor);
        return Math.min(cap, base + (cap - base) * 0.025);
      });
    }, 200);
    return () => clearInterval(t);
  }, []);
  return p;
}

export function ProgressBar({ value }: { value: number }) {
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-white/[.06]" role="progressbar" aria-label="Scan progress (estimated)"
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value)}>
      <div className="relative h-full rounded-full bg-gradient-to-r from-violet-500 to-lime transition-[width] duration-300 ease-out"
        style={{ width: `${value}%` }}>
        <div className="absolute inset-0 shimmer-line opacity-70" />
      </div>
    </div>
  );
}

// Only facts checked against official sources (docs/PITCH_FACTS.md) or true of the product by design.
const FACTS = [
  "DPDP Act: failing to take reasonable security safeguards can cost up to ₹250 crore.",
  "DPDP Act: not notifying a personal-data breach can cost up to ₹200 crore.",
  "DPDP Rules: requests from Data Principals must be answered within 90 days.",
  "RBI: payment system data must be stored only in India (circular of 6 Apr 2018).",
  "OWASP Top 10 for LLM Apps 2025: prompt injection is risk #1 (LLM01).",
  "Your code is copied into a temporary sandbox and deleted right after this scan.",
  "Gemini only ever sees small, redacted snippets, never raw identifiers.",
  "Pass / fail comes from deterministic checks. AI explains; it never flips a result.",
  "Next: Autopilot can fix the top findings and open a pull request for you.",
];

export function FactTicker() {
  const [n, setN] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setN((x) => x + 1), 5000);
    return () => clearInterval(t);
  }, []);
  return (
    <div className="flex min-h-[3rem] items-start gap-3 rounded-2xl border border-white/[.06] bg-white/[.03] px-4 py-3">
      <span className="mt-0.5 shrink-0 rounded-full bg-violet-500/20 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-violet-200">Did you know</span>
      <p key={n} className="animate-fade-up text-sm text-zinc-300">{FACTS[n % FACTS.length]}</p>
    </div>
  );
}

// Keep the browser tab informative so people who switch tabs come back.
export function useTabTitle(label: string, finished: boolean) {
  const original = useRef(document.title);
  useEffect(() => {
    document.title = `⏳ ${label} · PrivTrace`;
  }, [label]);
  useEffect(() => {
    const prev = original.current;
    return () => {
      if (finished || document.hidden) {
        document.title = "✅ Report ready · PrivTrace";
        const restore = () => { if (!document.hidden) { document.title = prev; document.removeEventListener("visibilitychange", restore); } };
        if (document.hidden) document.addEventListener("visibilitychange", restore);
        else setTimeout(() => { document.title = prev; }, 4000);
      } else {
        document.title = prev;
      }
    };
  }, [finished]);
}

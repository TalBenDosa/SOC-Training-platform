"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { ArrowLeft, Flag, Mail, MessageSquareText, Globe, CheckCircle2, XCircle, CircleAlert, RotateCcw, ArrowRight, Wrench, ListChecks, Loader2, Trash2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { companyName } from "@/lib/phishing/company";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, type IndicatorType, type PhishCase, type ResponseAction, type Verdict } from "@/lib/phishing/types";
import { AUTH_FIELDS, type AuthAnswer, type PhishGradeResult } from "@/lib/phishing/grade";
import { recordPhishAttempt } from "@/lib/phishing/progress";
import { SpotContext, type SpotMark } from "./spots";
import { EmailView, SmsView, WebView } from "./ArtifactViews";
import { ToolsPanel } from "./ToolsPanel";

const LEVEL_CLS: Record<string, string> = {
  beginner: "border-cyber-500/40 bg-cyber-500/10 text-cyber-300",
  intermediate: "border-severity-medium/40 bg-severity-medium/10 text-severity-medium",
  advanced: "border-severity-high/40 bg-severity-high/10 text-severity-high",
  expert: "border-severity-critical/40 bg-severity-critical/10 text-severity-critical",
};
export const CHANNEL_META = {
  email: { label: "Email", Icon: Mail },
  sms: { label: "SMS", Icon: MessageSquareText },
  web: { label: "Web page", Icon: Globe },
} as const;

const FAMILIES = [...new Set(Object.values(INDICATOR_TYPES).map(v => v.family))];
const VERDICTS: { v: Verdict; label: string; help: string }[] = [
  { v: "malicious", label: "Malicious", help: "Phishing, fraud or malware. Act on it." },
  { v: "spam", label: "Spam", help: "Unwanted bulk mail, no attack." },
  { v: "legitimate", label: "Legitimate", help: "A real message. Release it." },
];

interface Flagged { type: IndicatorType; label: string }
interface Picker { spot: string; label: string; x: number; y: number }

export function PhishInvestigation({ c, nextId }: { c: PhishCase; nextId?: string }) {
  const [flags, setFlags] = useState<Record<string, Flagged>>({});
  const [picker, setPicker] = useState<Picker | null>(null);
  const [pickType, setPickType] = useState<IndicatorType | "">("");
  const [panel, setPanel] = useState<"tools" | "findings">("tools");
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [actions, setActions] = useState<ResponseAction[]>([]);
  const [auth, setAuth] = useState<AuthAnswer>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PhishGradeResult | null>(null);
  const pickerRef = useRef<HTMLDivElement>(null);

  const pick = useCallback((spot: string, label: string, e: React.MouseEvent | React.KeyboardEvent) => {
    if (result) return;
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const x = Math.min(Math.max(12, r.left), window.innerWidth - 340);
    const y = r.bottom + 6 + 300 > window.innerHeight ? Math.max(12, r.top - 300) : r.bottom + 6;
    setPickType(flags[spot]?.type ?? "");
    setPicker({ spot, label, x, y });
  }, [flags, result]);

  useEffect(() => {
    if (!picker) return;
    pickerRef.current?.querySelector<HTMLSelectElement>("select")?.focus();
    const close = (e: KeyboardEvent) => { if (e.key === "Escape") setPicker(null); };
    const away = (e: MouseEvent) => { if (pickerRef.current && !pickerRef.current.contains(e.target as Node)) setPicker(null); };
    window.addEventListener("keydown", close);
    window.addEventListener("mousedown", away);
    window.addEventListener("scroll", () => setPicker(null), { once: true, capture: true });
    return () => { window.removeEventListener("keydown", close); window.removeEventListener("mousedown", away); };
  }, [picker]);

  const marks = useMemo(() => {
    if (!result) return undefined;
    const m: Record<string, SpotMark> = {};
    for (const ind of result.indicators) for (const s of ind.spots) m[s] = ind.found ? (ind.weight === "bonus" ? "bonus" : "hit") : ind.weight === "required" ? "missed" : m[s];
    for (const f of result.flags) if (f.outcome === "decoy" || f.outcome === "benign") m[f.spot] = f.outcome;
    // Show only the first spot of a missed indicator as missed, so one miss is one mark.
    for (const ind of result.indicators) if (!ind.found && ind.weight === "required") ind.spots.slice(1).forEach(s => { if (m[s] === "missed") delete m[s]; });
    return m;
  }, [result]);

  const submit = async () => {
    if (!verdict) return;
    setBusy(true); setError(null);
    try {
      const res = await fetch(`/api/phishing/${encodeURIComponent(c.id)}/grade`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verdict, actions, ...(c.artifact.kind === "email" ? { auth } : {}), flags: Object.entries(flags).map(([spot, f]) => ({ spot, type: f.type })) }),
      });
      if (!res.ok) throw new Error(res.status === 401 ? "Sign in to submit your investigation." : "The grader did not answer. Try again.");
      const r = (await res.json()) as PhishGradeResult;
      setResult(r); recordPhishAttempt(c.id, r.score); setPanel("findings");
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (e) { setError(e instanceof Error ? e.message : "Something went wrong."); }
    finally { setBusy(false); }
  };

  const reset = () => { setFlags({}); setVerdict(null); setActions([]); setAuth({}); setResult(null); setPanel("tools"); };
  const nFlags = Object.keys(flags).length;
  const Ch = CHANNEL_META[c.channel];
  const a = c.artifact;

  return (
    <div className="mx-auto max-w-[1480px] space-y-5 px-4 py-5 sm:px-6">
      {/* Ticket */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <Link href="/phishing" className="inline-flex items-center gap-1 text-[12px] text-slate-400 hover:text-white"><ArrowLeft className="h-3.5 w-3.5" aria-hidden />All investigations</Link>
          <h1 className="text-[22px] font-semibold tracking-tight text-white">{c.title}</h1>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-0.5 font-medium text-slate-300"><Ch.Icon className="h-3 w-3" aria-hidden />{Ch.label}</span>
            <span className={cn("rounded border px-2 py-0.5 font-bold uppercase", LEVEL_CLS[c.level])}>{c.level}</span>
            <span className="text-slate-400">{companyName(c.company)}</span>
          </div>
        </div>
      </div>
      <div className="rounded-xl border border-border bg-bg-panel px-4 py-3 text-[13.5px] leading-relaxed text-slate-200">
        <span className="mr-2 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-cyber-300">Ticket</span>{c.brief}
        {!result && <span className="mt-1 block text-[12px] text-slate-400">Click anything on the {c.channel === "sms" ? "text message" : Ch.label.toLowerCase()} that you consider an indicator and label it. Use the tools to prove what you see, then close the case.</span>}
      </div>

      {result && <ResultBanner r={result} onRetry={reset} nextId={nextId} />}

      <SpotContext.Provider value={{ flags: Object.fromEntries(Object.entries(flags).map(([k, v]) => [k, v.type])), marks, pick, hover: () => {}, locked: !!result }}>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_440px]">
        {/* Artifact */}
        <div className="min-w-0">
          {a.kind === "email" && <EmailView a={a} company={companyName(c.company)} />}
          {a.kind === "sms" && <SmsView a={a} />}
          {a.kind === "web" && <WebView a={a} />}
          {result && <Legend />}
        </div>

        {/* Side panel */}
        <aside className="min-w-0 xl:sticky xl:top-[84px] xl:max-h-[calc(100vh-100px)] xl:overflow-y-auto">
          <div className="rounded-xl border border-border bg-bg-panel p-4">
            <div role="tablist" aria-label="Investigation panel" className="mb-3 grid grid-cols-2 gap-1 rounded-lg bg-bg p-1">
              <button role="tab" type="button" aria-selected={panel === "tools"} onClick={() => setPanel("tools")}
                className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-[12.5px] font-semibold", panel === "tools" ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
                <Wrench className="h-3.5 w-3.5" aria-hidden />Tools
              </button>
              <button role="tab" type="button" aria-selected={panel === "findings"} onClick={() => setPanel("findings")}
                className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-[12.5px] font-semibold", panel === "findings" ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
                <ListChecks className="h-3.5 w-3.5" aria-hidden />{result ? "Debrief" : `Findings and verdict${nFlags ? ` (${nFlags})` : ""}`}
              </button>
            </div>
            {panel === "tools" ? <ToolsPanel c={c} /> : result ? <Debrief r={result} c={c} /> : (
              <div className="space-y-5">
                <section className="space-y-2">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Indicators you flagged</h3>
                  {nFlags === 0 ? (
                    <p className="rounded-lg border border-dashed border-border px-3 py-4 text-center text-[12.5px] text-slate-400">Nothing flagged yet. Click a part of the message to flag it.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {Object.entries(flags).map(([spot, f]) => (
                        <li key={spot} className="flex items-start gap-2 rounded-lg border border-border bg-bg/60 px-2.5 py-2">
                          <Flag className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden />
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[12px] text-slate-300" title={f.label}>{f.label}</div>
                            <label className="sr-only" htmlFor={`ft-${spot}`}>Indicator type</label>
                            <TypeSelect id={`ft-${spot}`} value={f.type} onChange={t => setFlags(x => ({ ...x, [spot]: { ...x[spot], type: t } }))} compact />
                          </div>
                          <button type="button" aria-label="Remove flag" onClick={() => setFlags(x => { const y = { ...x }; delete y[spot]; return y; })} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-rose-300"><Trash2 className="h-3.5 w-3.5" /></button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
                {a.kind === "email" && <AuthWorksheet value={auth} onChange={setAuth} />}
                <section className="space-y-2">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Verdict</h3>
                  <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="Verdict">
                    {VERDICTS.map(v => (
                      <button key={v.v} type="button" role="radio" aria-checked={verdict === v.v} onClick={() => setVerdict(v.v)} title={v.help}
                        className={cn("rounded-lg border px-2 py-2.5 text-[12.5px] font-semibold transition-colors",
                          verdict === v.v ? (v.v === "malicious" ? "border-rose-500 bg-rose-500/15 text-rose-200" : v.v === "spam" ? "border-amber-500 bg-amber-500/15 text-amber-200" : "border-emerald-500 bg-emerald-500/15 text-emerald-200")
                            : "border-border bg-bg/60 text-slate-300 hover:border-border-strong")}>
                        {v.label}
                      </button>
                    ))}
                  </div>
                </section>
                <section className="space-y-2">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Response actions</h3>
                  <div className="space-y-1">
                    {(Object.keys(RESPONSE_ACTIONS) as ResponseAction[]).map(k => (
                      <label key={k} className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                        <input type="checkbox" className="mt-0.5 accent-cyan-500" checked={actions.includes(k)}
                          onChange={e => setActions(x => e.target.checked ? [...x, k] : x.filter(y => y !== k))} />
                        {RESPONSE_ACTIONS[k]}
                      </label>
                    ))}
                  </div>
                </section>
                {error && <p role="alert" className="text-[12.5px] text-rose-300">{error}</p>}
                <button type="button" disabled={!verdict || busy} onClick={submit}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-500 py-2.5 text-[13.5px] font-semibold text-on-accent hover:bg-cyber-400 disabled:cursor-not-allowed disabled:opacity-50">
                  {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}Close the case
                </button>
                {!verdict && <p className="text-center text-[11.5px] text-slate-500">Choose a verdict to close the case.</p>}
              </div>
            )}
          </div>
        </aside>
      </div>
      </SpotContext.Provider>

      {picker && (
        <div ref={pickerRef} role="dialog" aria-label="Flag an indicator" style={{ left: picker.x, top: picker.y }}
          className="fixed z-50 w-[320px] rounded-xl border border-border-strong bg-bg-elevated p-3 shadow-2xl">
          <div className="mb-2 line-clamp-2 text-[12px] text-slate-300">{picker.label}</div>
          <label className="mb-1 block text-[10.5px] font-semibold uppercase tracking-wider text-slate-400" htmlFor="pick-type">What does it show?</label>
          <TypeSelect id="pick-type" value={pickType} onChange={setPickType} placeholder />
          <div className="mt-3 flex gap-2">
            <button type="button" disabled={!pickType} onClick={() => { if (!pickType) return; setFlags(x => ({ ...x, [picker.spot]: { type: pickType, label: picker.label } })); setPicker(null); }}
              className="disabled:cursor-not-allowed disabled:opacity-50 inline-flex flex-1 items-center justify-center gap-1.5 rounded-md bg-amber-500 py-1.5 text-[12.5px] font-semibold text-black hover:bg-amber-400">
              <Flag className="h-3.5 w-3.5" aria-hidden />{flags[picker.spot] ? "Update flag" : "Flag"}
            </button>
            {flags[picker.spot] && (
              <button type="button" onClick={() => { setFlags(x => { const y = { ...x }; delete y[picker.spot]; return y; }); setPicker(null); }}
                className="rounded-md border border-border px-3 py-1.5 text-[12.5px] text-slate-300 hover:bg-white/5">Remove</button>
            )}
            <button type="button" onClick={() => setPicker(null)} className="rounded-md px-3 py-1.5 text-[12.5px] text-slate-400 hover:text-white">Cancel</button>
          </div>
        </div>
      )}
    </div>
  );
}

function TypeSelect({ id, value, onChange, compact, placeholder }: { id: string; value: IndicatorType | ""; onChange: (t: IndicatorType) => void; compact?: boolean; placeholder?: boolean }) {
  return (
    <select id={id} value={value} onChange={e => onChange(e.target.value as IndicatorType)}
      className={cn("w-full rounded-md border border-border bg-bg text-slate-100 outline-none focus:border-cyber-500", compact ? "mt-1 px-1.5 py-1 text-[11.5px]" : "px-2 py-1.5 text-[12.5px]")}>
      {placeholder && <option value="" disabled>Choose what it shows...</option>}
      {FAMILIES.map(fam => (
        <optgroup key={fam} label={fam}>
          {(Object.keys(INDICATOR_TYPES) as IndicatorType[]).filter(k => INDICATOR_TYPES[k].family === fam).map(k => (
            <option key={k} value={k}>{INDICATOR_TYPES[k].label}</option>
          ))}
        </optgroup>
      ))}
    </select>
  );
}

function ResultBanner({ r, onRetry, nextId }: { r: PhishGradeResult; onRetry: () => void; nextId?: string }) {
  const tone = r.score >= 80 ? "text-emerald-300" : r.score >= 50 ? "text-amber-300" : "text-rose-300";
  return (
    <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-border bg-bg-panel px-5 py-4">
      <div className="flex items-center gap-4">
        <div className={cn("text-[34px] font-bold tabular-nums leading-none", tone)}>{r.score}<span className="text-[14px] text-slate-500">/100</span></div>
        <div className="space-y-0.5 text-[12.5px]">
          <div className="flex items-center gap-1.5 text-slate-200">
            {r.verdictCorrect ? <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden /> : <XCircle className="h-4 w-4 text-rose-400" aria-hidden />}
            Verdict: this is <strong className="capitalize">{r.truth}</strong>{r.verdictCorrect ? ", as you said." : "."}
          </div>
          <div className="tabular-nums text-slate-400">
            Verdict {r.parts.verdict}/{r.max.verdict} · Indicators {r.parts.indicators}/{r.max.indicators}
            {r.max.auth !== undefined && <> · Authentication {r.parts.auth}/{r.max.auth}</>} · Actions {r.parts.actions}/{r.max.actions}
          </div>
          {r.guessed && <div className="text-amber-300">Right verdict, but nothing you cited proves it, so it counts as a guess (half the verdict points).</div>}
        </div>
      </div>
      <div className="flex gap-2">
        <button type="button" onClick={onRetry} className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-[12.5px] text-slate-200 hover:bg-white/5"><RotateCcw className="h-3.5 w-3.5" aria-hidden />Investigate again</button>
        {nextId && <Link href={`/phishing/${nextId}`} className="inline-flex items-center gap-1.5 rounded-md bg-cyber-500 px-3 py-1.5 text-[12.5px] font-semibold text-on-accent hover:bg-cyber-400">Next case<ArrowRight className="h-3.5 w-3.5" aria-hidden /></Link>}
      </div>
    </div>
  );
}

function Legend() {
  const items: [string, string][] = [["bg-emerald-400/30 ring-2 ring-emerald-500", "You found it"], ["bg-rose-400/20 outline-dashed outline-2 outline-rose-500", "You missed it"], ["bg-amber-300/30 ring-2 ring-amber-500", "Looked bad, but benign"], ["bg-slate-300/30 ring-1 ring-slate-400", "Not an indicator"]];
  return (
    <div className="mt-3 flex flex-wrap gap-4 text-[11.5px] text-slate-400">
      {items.map(([cls, t]) => <span key={t} className="inline-flex items-center gap-1.5"><span className={cn("h-3 w-5 rounded-sm", cls)} />{t}</span>)}
    </div>
  );
}

function Debrief({ r, c }: { r: PhishGradeResult; c: PhishCase }) {
  return (
    <div className="space-y-5 text-[12.5px] leading-relaxed">
      <section className="space-y-1.5">
        <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">What this was</h3>
        <p className="text-slate-200">{r.summary}</p>
        <p className="text-[11.5px] text-slate-500">Modelled on: {r.reference}</p>
      </section>
      {r.indicators.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Indicators</h3>
          <ul className="space-y-2">
            {r.indicators.map((ind, i) => (
              <li key={i} className={cn("rounded-lg border px-3 py-2", ind.found ? "border-emerald-500/30 bg-emerald-500/5" : ind.weight === "required" ? "border-rose-500/30 bg-rose-500/5" : "border-border bg-bg/60")}>
                <div className="flex items-center gap-1.5 font-semibold text-slate-100">
                  {ind.found ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> : ind.weight === "required" ? <XCircle className="h-3.5 w-3.5 text-rose-400" aria-hidden /> : <CircleAlert className="h-3.5 w-3.5 text-slate-400" aria-hidden />}
                  {INDICATOR_TYPES[ind.type].label}
                  {ind.weight === "bonus" && <span className="rounded bg-white/10 px-1 text-[10px] font-medium text-slate-300">bonus</span>}
                  {ind.found && !ind.typeCorrect && <span className="rounded bg-amber-500/15 px-1 text-[10px] font-medium text-amber-300">other label</span>}
                </div>
                <p className="mt-1 text-slate-300">{ind.explain}</p>
                {ind.proof && <p className="mt-1 text-[11.5px] text-cyber-300">Proof: {ind.proof}</p>}
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.auth && (
        <section className="space-y-2">
          <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Authentication worksheet</h3>
          <ul className="space-y-1">
            {r.auth.map(row => (
              <li key={row.key} className="flex items-start gap-2">
                {row.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-label="Right" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Wrong" />}
                <span className="min-w-0 text-slate-300">{row.label}: <span className="font-mono text-slate-100">{row.expected}</span>
                  {!row.ok && <span className="text-[11px] text-slate-500"> (you: {row.given})</span>}</span>
              </li>
            ))}
          </ul>
          {r.authExplain && <p className="text-slate-300">{r.authExplain}</p>}
        </section>
      )}
      {r.flags.some(f => f.outcome === "decoy" || f.outcome === "benign") && (
        <section className="space-y-2">
          <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Flags that were not indicators</h3>
          <ul className="space-y-1.5">
            {r.flags.filter(f => f.outcome === "decoy" || f.outcome === "benign").map(f => (
              <li key={f.spot} className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-slate-300">
                {f.note ?? "This part of the message is normal for this sender."}
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="space-y-2">
        <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Response actions</h3>
        <ul className="space-y-1">
          {r.actions.filter(x => x.expected !== "neutral" || x.chosen).map(x => (
            <li key={x.action} className="flex items-start gap-2">
              {x.expected === "required" ? (x.chosen ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-label="Needed, chosen" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Needed, missed" />)
                : x.expected === "wrong" ? (x.chosen ? <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Wrong, chosen" /> : <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-label="Wrong, avoided" />)
                : <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-label="Optional" />}
              <span className="text-slate-300">
                {RESPONSE_ACTIONS[x.action]}
                <span className="ml-1 text-[11px] text-slate-500">{x.expected === "required" ? (x.chosen ? "needed" : "needed, missed") : x.expected === "wrong" ? (x.chosen ? "should not be done here" : "rightly left out") : "optional"}</span>
              </span>
            </li>
          ))}
        </ul>
      </section>
      {c.skills.length > 0 && (
        <section className="space-y-1.5">
          <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Skills practised</h3>
          <div className="flex flex-wrap gap-1.5">{c.skills.map(s => <span key={s} className="rounded border border-border px-2 py-0.5 text-[11px] text-slate-300">{s}</span>)}</div>
        </section>
      )}
    </div>
  );
}

/** Email only: prove SPF, DKIM and DMARC from the identifiers (graded field by field). */
function AuthWorksheet({ value, onChange }: { value: AuthAnswer; onChange: (v: AuthAnswer) => void }) {
  const set = (k: keyof AuthAnswer, v: unknown) => onChange({ ...value, [k]: v === "" ? undefined : v });
  const filled = AUTH_FIELDS.filter(f => value[f.key] !== undefined && value[f.key] !== "").length;
  return (
    <section className="space-y-2">
      <div className="flex items-baseline justify-between">
        <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Authentication worksheet</h3>
        <span className="text-[11px] tabular-nums text-slate-500">{filled}/{AUTH_FIELDS.length}</span>
      </div>
      <p className="text-[11.5px] leading-relaxed text-slate-400">Read the identifiers in Headers, then prove each control with DNS query.</p>
      <div className="space-y-2 rounded-lg border border-border bg-bg/60 p-3">
        {AUTH_FIELDS.map(f => {
          const id = `auth-${f.key}`;
          const v = value[f.key];
          return (
            <div key={f.key} className="space-y-1">
              <label htmlFor={id} className="block text-[11.5px] text-slate-300">{f.label}</label>
              {f.kind === "text" ? (
                <input id={id} value={(v as string | undefined) ?? ""} onChange={e => set(f.key, e.target.value)} spellCheck={false} autoComplete="off"
                  className="w-full rounded-md border border-border bg-bg px-2 py-1 font-mono text-[12px] text-slate-100 outline-none focus:border-cyber-500" />
              ) : f.kind === "policy" ? (
                <select id={id} value={(v as string | undefined) ?? ""} onChange={e => set(f.key, e.target.value)}
                  className="w-full rounded-md border border-border bg-bg px-2 py-1 text-[12px] text-slate-100">
                  <option value="">Choose...</option><option value="none">p=none</option><option value="quarantine">p=quarantine</option><option value="reject">p=reject</option><option value="no record">No DMARC record</option>
                </select>
              ) : (
                <div id={id} role="radiogroup" aria-label={f.label} className="flex gap-1.5">
                  {[true, false].map(b => (
                    <button key={String(b)} type="button" role="radio" aria-checked={v === b} onClick={() => set(f.key, v === b ? undefined : b)}
                      className={cn("rounded-md border px-3 py-0.5 text-[12px] font-medium", v === b ? "border-cyber-500 bg-cyber-500/15 text-cyber-200" : "border-border text-slate-300 hover:bg-white/5")}>
                      {b ? "Yes" : "No"}
                    </button>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { createPortal } from "react-dom";
import { ArrowLeft, Flag, Mail, MessageSquareText, Globe, CheckCircle2, XCircle, CircleAlert, RotateCcw, ArrowRight, Wrench, ListChecks, Loader2, X, ChevronDown, ShieldCheck, Search, Pencil, Sparkles } from "lucide-react";
import { cn } from "@/lib/utils";
import { caseOrgName } from "@/lib/phishing/company";
import { actionOffered, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, isRowReason, RESPONSE_ACTIONS, TARGET_KIND_LABEL, type Channel, type ClearReason, type IndicatorType, type PhishCase, type ResponseAction, type Verdict } from "@/lib/phishing/types";
import { authFieldHelp, AUTH_FIELDS, MAX_CLEAR_REASONS_PER_SPOT, MAX_LABELS_PER_SPOT, SCOPE_KINDS, spotMarks, type ActionChoice, type AuthAnswer, type PhishGradeResult, type ScopeAnswer, type ScopeKind } from "@/lib/phishing/grade";
import { scopeCandidates, targetCandidates } from "@/lib/phishing/collect";
import { recordPhishAttempt } from "@/lib/phishing/progress";
import { AUTH_MEANING, groupedActions, guidanceAt, plainHelp, VERDICT_DEFS, type Guidance } from "@/lib/phishing/guidance";
import { SpotContext } from "./spots";
import { EmailView, SmsView, WebView } from "./ArtifactViews";
import { foundOf, ToolsPanel, type FillField, type ToolsFound } from "./ToolsPanel";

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
// R3: one definition per verdict, shown next to the buttons at every level (they define the answer).
const VERDICTS: { v: Verdict; label: string; help: string }[] = (["malicious", "spam", "legitimate"] as const).map(v => ({ v, label: VERDICT_DEFS[v].label, help: VERDICT_DEFS[v].def }));

interface FlagEntry { spot: string; type: IndicatorType }
interface Picker { spot: string; label: string; anchor: HTMLElement }

export function PhishInvestigation({ c, nextId }: { c: PhishCase; nextId?: string }) {
  const [flags, setFlags] = useState<FlagEntry[]>([]);
  const [clears, setClears] = useState<Record<string, ClearReason[]>>({});
  const [spotLabels, setSpotLabels] = useState<Record<string, string>>({});
  const [picker, setPicker] = useState<Picker | null>(null);
  const [panel, setPanel] = useState<"tools" | "findings">("tools");
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [actions, setActions] = useState<ResponseAction[]>([]);
  const [targets, setTargets] = useState<Partial<Record<ResponseAction, string[]>>>({});
  const [scope, setScope] = useState<ScopeAnswer>({});
  const [auth, setAuth] = useState<AuthAnswer>({});
  const [wsOpen, setWsOpen] = useState(false);
  const [flash, setFlash] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PhishGradeResult | null>(null);
  // R2 G3: what the learner has opened, so lists only offer what has been found.
  const [seen, setSeen] = useState<ReadonlySet<string>>(() => new Set());
  const [ran, setRan] = useState<ReadonlySet<string>>(() => new Set());
  const [decoded, setDecoded] = useState<Record<number, boolean>>({});
  const see = useCallback((t: string) => setSeen(x => (x.has(t) ? x : new Set([...x, t]))), []);
  const run = useCallback((k: string) => setRan(x => (x.has(k) ? x : new Set([...x, k]))), []);
  const toolsFound = useMemo<ToolsFound>(() => ({ seen, ran, decoded, see, run, setDecoded }), [seen, ran, decoded, see, run]);
  // Tool rows (proxy, sign-ins, endpoint, mail search, records) get the row reasons first.
  const rowSpots = useMemo(() => new Set([
    ...(c.tools.proxyLogs ?? []), ...(c.tools.signInLog?.rows ?? []), ...(c.tools.endpointEvents?.rows ?? []),
    ...(c.tools.mailboxSearch?.rows ?? []), ...(c.tools.businessRecords ?? []),
  ].map(r => r.spot).filter((x): x is string => !!x)), [c]);

  const pick = useCallback((spot: string, label: string, anchor: HTMLElement) => {
    if (result) return;
    setSpotLabels(x => (x[spot] ? x : { ...x, [spot]: label }));
    setPicker({ spot, label, anchor });
  }, [result]);

  const bySpot = useMemo(() => {
    const m: Record<string, IndicatorType[]> = {};
    for (const f of flags) (m[f.spot] ??= []).push(f.type);
    return m;
  }, [flags]);
  const addLabel = (spot: string, type: IndicatorType) => {
    setFlags(x => (x.some(f => f.spot === spot && f.type === type) || x.filter(f => f.spot === spot).length >= MAX_LABELS_PER_SPOT ? x : [...x, { spot, type }]));
    setClears(x => { if (!(spot in x)) return x; const y = { ...x }; delete y[spot]; return y; });
  };
  const removeLabel = (spot: string, type: IndicatorType) => setFlags(x => x.filter(f => !(f.spot === spot && f.type === type)));
  /** R2 G7: up to two reasons per spot; null removes the mark. */
  const toggleClear = (spot: string, reason: ClearReason | null) => {
    setClears(x => {
      const y = { ...x };
      const cur = y[spot] ?? [];
      const next = reason === null ? [] : cur.includes(reason) ? cur.filter(r => r !== reason) : cur.length < MAX_CLEAR_REASONS_PER_SPOT ? [...cur, reason] : cur;
      if (next.length) y[spot] = next; else delete y[spot];
      return y;
    });
    if (reason) setFlags(x => x.filter(f => f.spot !== spot));
  };
  const fill = useCallback((field: FillField, value: string) => {
    setAuth(x => ({ ...x, [field]: value }));
    setWsOpen(true);
    setFlash(field);
  }, []);
  useEffect(() => { if (!flash) return; const t = setTimeout(() => setFlash(null), 1800); return () => clearTimeout(t); }, [flash]);

  const marks = useMemo(() => (result ? spotMarks(result) : undefined), [result]);
  // W2-4 / W2-5: at advanced and expert the learner scopes the incident and aims each action.
  const deep = c.level === "advanced" || c.level === "expert";
  const guide = guidanceAt(c.level);
  const grouped = groupedActions(c.level, c.channel);
  const scopeOpts = useMemo(() => scopeCandidates(c), [c]);
  const targetOpts = useMemo(() => targetCandidates(c, foundOf(toolsFound)), [c, toolsFound]);
  const hasScope = deep && SCOPE_KINDS.some(k => scopeOpts[k.key].length > 0);
  const offered = useMemo(() => (Object.keys(RESPONSE_ACTIONS) as ResponseAction[]).filter(k => actionOffered(k, c.channel)), [c.channel]);

  // R2 G2: a ticked action that can be aimed needs a target before the case can close.
  const needsTarget = deep ? actions.filter(k => actionTargets(k).some(kind => targetOpts[kind].length > 0) && !(targets[k]?.length)) : [];
  const toggleAction = (k: ResponseAction, on: boolean) => {
    setActions(x => (on ? [...x, k] : x.filter(y => y !== k)));
    if (!on || !deep || targets[k]?.length) return;
    // Start from the learner's own scope picks: the accounts and hosts they already named.
    const kinds = actionTargets(k);
    const pre = [...(kinds.includes("account") ? scope.accounts ?? [] : []), ...(kinds.includes("host") ? scope.hosts ?? [] : [])]
      .filter(v => kinds.some(kind => targetOpts[kind].includes(v)));
    if (pre.length) setTargets(t => ({ ...t, [k]: pre }));
  };

  const submit = async () => {
    if (!verdict || needsTarget.length) return;
    setBusy(true); setError(null);
    try {
      const res = await fetch(`/api/phishing/${encodeURIComponent(c.id)}/grade`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verdict, ...(c.artifact.kind === "email" ? { auth } : {}), flags,
          actions: actions.map((a): ActionChoice | ResponseAction => (deep && actionTargets(a).length ? { action: a, targets: targets[a] ?? [] } : a)),
          ...(hasScope && verdict === "malicious" ? { scope } : {}),
          clears: Object.entries(clears).flatMap(([spot, rs]) => rs.map(reason => ({ spot, reason }))) }),
      });
      if (!res.ok) throw new Error(res.status === 401 ? "Sign in to submit your investigation." : "The grader did not answer. Try again.");
      const r = (await res.json()) as PhishGradeResult;
      setResult(r); recordPhishAttempt(c.id, r.score); setPanel("findings"); setPicker(null);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (e) { setError(e instanceof Error ? e.message : "Something went wrong."); }
    finally { setBusy(false); }
  };

  const reset = () => { setFlags([]); setClears({}); setVerdict(null); setActions([]); setTargets({}); setScope({}); setAuth({}); setResult(null); setPanel("tools"); };
  const flaggedSpots = Object.keys(bySpot);
  const clearedSpots = Object.keys(clears);
  const nMarks = flaggedSpots.length + clearedSpots.length;
  const Ch = CHANNEL_META[c.channel];
  const a = c.artifact;
  const thing = c.channel === "sms" ? "text message" : Ch.label.toLowerCase();

  return (
    <div className="mx-auto max-w-[1480px] space-y-5 px-4 py-5 pb-20 sm:px-6">
      {/* Ticket */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <Link href="/phishing" className="inline-flex items-center gap-1 text-[12px] text-slate-400 hover:text-white"><ArrowLeft className="h-3.5 w-3.5" aria-hidden />All investigations</Link>
          <h1 className="text-[22px] font-semibold tracking-tight text-white">{c.title}</h1>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-0.5 font-medium text-slate-300"><Ch.Icon className="h-3 w-3" aria-hidden />{Ch.label}</span>
            <span className={cn("rounded border px-2 py-0.5 font-bold uppercase", LEVEL_CLS[c.level])}>{c.level}</span>
            <span className="text-slate-400">{caseOrgName(c)}</span>
          </div>
        </div>
      </div>
      <div className="rounded-xl border border-border bg-bg-panel px-4 py-3 text-[13.5px] leading-relaxed text-slate-200">
        <span className="mr-2 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-cyber-300">Ticket</span>{c.brief}
        {!result && <span className="mt-1 block text-[12px] text-slate-400">Click any part of the {thing}, a header line or a row in the tools (proxy, sign-ins, mail search, records) to label what it shows (up to three labels), or to mark it as checked and benign with the reason. Flag the evidence where it is: on the row that proves it. Then close the case.</span>}
      </div>

      {result && <ResultBanner r={result} onRetry={reset} nextId={nextId} />}

      <SpotContext.Provider value={{ flags: bySpot, clears, marks, pick, hover: () => {}, locked: !!result }}>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_440px]">
        {/* Artifact */}
        <div className="min-w-0">
          {a.kind === "email" && <EmailView a={a} company={caseOrgName(c)} />}
          {a.kind === "sms" && <SmsView a={a} />}
          {a.kind === "web" && <WebView a={a} />}
          {result && <Legend />}
        </div>

        {/* Side panel */}
        <aside className="min-w-0 space-y-3 xl:sticky xl:top-[84px] xl:max-h-[calc(100vh-100px)] xl:overflow-y-auto">
          <div className="rounded-xl border border-border bg-bg-panel p-4">
            <div role="tablist" aria-label="Investigation panel" className="mb-3 grid grid-cols-2 gap-1 rounded-lg bg-bg p-1">
              <button role="tab" type="button" aria-selected={panel === "tools"} onClick={() => setPanel("tools")}
                className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-[12.5px] font-semibold", panel === "tools" ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
                <Wrench className="h-3.5 w-3.5" aria-hidden />Tools
              </button>
              <button role="tab" type="button" aria-selected={panel === "findings"} onClick={() => setPanel("findings")}
                className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-[12.5px] font-semibold", panel === "findings" ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
                <ListChecks className="h-3.5 w-3.5" aria-hidden />{result ? "Debrief" : `Findings and verdict${nMarks ? ` (${nMarks})` : ""}`}
              </button>
            </div>
            {panel === "tools" ? <ToolsPanel c={c} onFill={a.kind === "email" && !result ? fill : undefined} found={toolsFound} /> : result ? <Debrief r={result} spotLabels={spotLabels} /> : (
              <div className="space-y-5">
                <section className="space-y-2">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Indicators you flagged</h3>
                  {flaggedSpots.length === 0 ? (
                    <p className="rounded-lg border border-dashed border-border px-3 py-4 text-center text-[12.5px] text-slate-400">Nothing flagged yet. Click a part of the {thing} to label it.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {flaggedSpots.map(spot => (
                        <li key={spot} className="rounded-lg border border-border bg-bg/60 px-2.5 py-2">
                          <div className="flex items-start gap-2">
                            <Flag className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden />
                            <div className="min-w-0 flex-1 truncate text-[12px] text-slate-300" title={spotLabels[spot]}>{spotLabels[spot] ?? spot}</div>
                            <button type="button" aria-label="Edit labels" onClick={e => pick(spot, spotLabels[spot] ?? spot, e.currentTarget)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><Pencil className="h-3.5 w-3.5" /></button>
                          </div>
                          <ul className="mt-1.5 flex flex-wrap gap-1 pl-5">
                            {bySpot[spot].map(t => (
                              <li key={t} className="inline-flex max-w-full items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 py-0.5 pl-2 pr-0.5 text-[11.5px] text-amber-100">
                                <span className="truncate" title={INDICATOR_TYPES[t].label}>{INDICATOR_TYPES[t].label}</span>
                                <button type="button" aria-label={`Remove label ${INDICATOR_TYPES[t].label}`} onClick={() => removeLabel(spot, t)} className="rounded p-0.5 text-amber-200/70 hover:bg-white/10 hover:text-white"><X className="h-3 w-3" /></button>
                              </li>
                            ))}
                          </ul>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
                {clearedSpots.length > 0 && (
                  <section className="space-y-2">
                    <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Checked: benign</h3>
                    <ul className="space-y-1.5">
                      {clearedSpots.map(spot => (
                        <li key={spot} className="flex items-start gap-2 rounded-lg border border-border bg-bg/60 px-2.5 py-2">
                          <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden />
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[12px] text-slate-300" title={spotLabels[spot]}>{spotLabels[spot] ?? spot}</div>
                            {clears[spot].map(r => <div key={r} className="text-[11.5px] text-sky-200">{CLEAR_REASONS[r].label}</div>)}
                          </div>
                          <button type="button" aria-label="Edit" onClick={e => pick(spot, spotLabels[spot] ?? spot, e.currentTarget)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><Pencil className="h-3.5 w-3.5" /></button>
                          <button type="button" aria-label="Remove mark" onClick={() => toggleClear(spot, null)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-rose-300"><X className="h-3.5 w-3.5" /></button>
                        </li>
                      ))}
                    </ul>
                  </section>
                )}
                {a.kind === "email" && <AuthWorksheet value={auth} onChange={setAuth} flash={flash} guide={guide} platform={c.org.mailPlatform} />}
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
                  <dl className="space-y-1 text-[11px] leading-snug text-slate-400">
                    {VERDICTS.map(v => (
                      <div key={v.v} className={cn(verdict === v.v && "text-slate-200")}><dt className="inline font-semibold">{v.label}: </dt><dd className="inline">{v.help}</dd></div>
                    ))}
                  </dl>
                </section>
                {hasScope && (verdict === "spam" || verdict === "legitimate"
                  ? <section className="space-y-1"><h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Scope</h3><p className="text-[11.5px] text-slate-400">Nothing to scope for a message that is not an attack.</p></section>
                  : <ScopeStep opts={scopeOpts} value={scope} onChange={setScope} guide={guide} />)}
                <section className="space-y-2">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Response actions</h3>
                  {deep && <p className="text-[11.5px] leading-relaxed text-slate-400">For an action with a target, choose what it is aimed at.</p>}
                  <div className="space-y-1">
                    {grouped ? grouped.map(g => (
                      <div key={g.group} className="space-y-0.5 pb-1">
                        <div className="px-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">{g.group}</div>
                        {g.actions.map(k => (
                          <label key={k} className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                            <input type="checkbox" className="mt-0.5 accent-cyan-500" checked={actions.includes(k)} onChange={e => toggleAction(k, e.target.checked)} />
                            <span className="min-w-0 flex-1">{RESPONSE_ACTIONS[k].label}</span>
                          </label>
                        ))}
                      </div>
                    )) : offered.map(k => {
                      const on = actions.includes(k);
                      const kinds = deep ? actionTargets(k) : [];
                      return (
                        <div key={k}>
                          <label className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                            <input type="checkbox" className="mt-0.5 accent-cyan-500" checked={on}
                              onChange={e => toggleAction(k, e.target.checked)} />
                            <span className="min-w-0 flex-1">{RESPONSE_ACTIONS[k].label}</span>
                            {needsTarget.includes(k) && <span className="shrink-0 text-[11px] font-medium text-amber-300">Choose a target</span>}
                          </label>
                          {on && kinds.length > 0 && (
                            <TargetPicker kinds={kinds} opts={targetOpts} value={targets[k] ?? []}
                              onChange={v => setTargets(t => ({ ...t, [k]: v }))} />
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
                {error && <p role="alert" className="text-[12.5px] text-rose-300">{error}</p>}
                {needsTarget.length > 0 && <p className="text-[11.5px] text-amber-300">Choose a target for: {needsTarget.map(k => RESPONSE_ACTIONS[k].label).join(", ")}.</p>}
                <button type="button" disabled={!verdict || busy || needsTarget.length > 0} onClick={submit}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-500 py-2.5 text-[13.5px] font-semibold text-on-accent hover:bg-cyber-400 disabled:cursor-not-allowed disabled:opacity-50">
                  {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}Close the case
                </button>
                {!verdict && <p className="text-center text-[11.5px] text-slate-500">Choose a verdict to close the case.</p>}
              </div>
            )}
          </div>
          {/* W1-5: the worksheet sits beside the tools, so header values can go straight into it. */}
          {a.kind === "email" && panel === "tools" && !result && (
            <div className="rounded-xl border border-border bg-bg-panel">
              <button type="button" aria-expanded={wsOpen} aria-controls="ws-drawer" onClick={() => setWsOpen(o => !o)}
                className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left">
                <span className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-300">Authentication worksheet</span>
                <span className="flex items-center gap-2 text-[11px] tabular-nums text-slate-500">
                  {AUTH_FIELDS.filter(f => auth[f.key] !== undefined && auth[f.key] !== "").length}/{AUTH_FIELDS.length}
                  <ChevronDown className={cn("h-4 w-4 transition-transform", wsOpen && "rotate-180")} aria-hidden />
                </span>
              </button>
              {wsOpen && <div id="ws-drawer" className="border-t border-border px-4 pb-4 pt-3"><AuthWorksheet value={auth} onChange={setAuth} flash={flash} bare guide={guide} platform={c.org.mailPlatform} /></div>}
            </div>
          )}
        </aside>
      </div>
      </SpotContext.Provider>

      {picker && !result && (
        <SpotPicker picker={picker} channel={c.channel} labels={bySpot[picker.spot] ?? []} clear={clears[picker.spot] ?? []} row={rowSpots.has(picker.spot)}
          onAdd={t => addLabel(picker.spot, t)} onRemove={t => removeLabel(picker.spot, t)} onClear={r => toggleClear(picker.spot, r)} onClose={() => setPicker(null)} />
      )}
    </div>
  );
}

/**
 * The popover next to a clicked spot: label it as an indicator (up to three labels, searched
 * and filtered by channel) or mark it "Checked: benign" with a reason. It opens below or above
 * the spot, or beside it, so it never covers what was clicked.
 */
function SpotPicker({ picker, channel, labels, clear, row, onAdd, onRemove, onClear, onClose }: {
  picker: Picker; channel: Channel; labels: IndicatorType[]; clear: ClearReason[]; row: boolean;
  onAdd: (t: IndicatorType) => void; onRemove: (t: IndicatorType) => void; onClear: (r: ClearReason | null) => void; onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<"indicator" | "benign">(clear.length && !labels.length ? "benign" : "indicator");
  // R2 G7: reasons that fit a log row come first on a row, the others first on the artifact.
  const reasons = useMemo(() => {
    const all = Object.keys(CLEAR_REASONS) as ClearReason[];
    return [...all.filter(r => isRowReason(r) === row), ...all.filter(r => isRowReason(r) !== row)];
  }, [row]);
  const fullReasons = clear.length >= MAX_CLEAR_REASONS_PER_SPOT;
  const [pos, setPos] = useState<{ left: number; top: number; width: number; maxHeight?: number } | null>(null);
  // Placed from the live position of the clicked part, again on every scroll and resize, so the
  // popover follows it and never covers it. It closes only when the part leaves the screen.
  const place = useCallback(() => {
    const el = ref.current;
    if (!el) return;
    if (!picker.anchor.isConnected) { onClose(); return; }
    const r = picker.anchor.getBoundingClientRect(), vw = window.innerWidth, vh = window.innerHeight, gap = 8;
    if (r.bottom < 0 || r.top > vh) { onClose(); return; }
    const width = Math.min(400, vw - 24);
    const h = el.scrollHeight;
    let left = Math.min(Math.max(12, r.left), vw - width - 12), top: number, maxHeight: number | undefined;
    const below = vh - 12 - (r.bottom + gap), above = r.top - gap - 12;
    if (h <= below) top = r.bottom + gap;
    else if (h <= above) top = r.top - gap - h;
    else if (r.right + gap + width <= vw - 12) { left = r.right + gap; top = Math.max(12, Math.min(vh - h - 12, r.top)); }
    else if (r.left - gap - width >= 12) { left = r.left - gap - width; top = Math.max(12, Math.min(vh - h - 12, r.top)); }
    // No side has room (phones): take the larger side and scroll inside the popover.
    else if (below >= above) { top = r.bottom + gap; maxHeight = Math.max(160, below); }
    else { maxHeight = Math.max(160, above); top = r.top - gap - maxHeight; }
    setPos(p => (p && p.left === left && p.top === top && p.width === width && p.maxHeight === maxHeight ? p : { left, top, width, maxHeight }));
  }, [picker, onClose]);
  useLayoutEffect(() => { place(); }, [place, mode, labels.length]);
  useEffect(() => {
    // The list grows and shrinks while searching: place again whenever the popover changes size.
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => place());
    ro.observe(el);
    return () => ro.disconnect();
  }, [place]);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    const away = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) onClose(); };
    const scroll = (e: Event) => { if (ref.current && !ref.current.contains(e.target as Node)) place(); };
    window.addEventListener("keydown", esc); window.addEventListener("mousedown", away);
    window.addEventListener("scroll", scroll, true); window.addEventListener("resize", place);
    return () => {
      window.removeEventListener("keydown", esc); window.removeEventListener("mousedown", away);
      window.removeEventListener("scroll", scroll, true); window.removeEventListener("resize", place);
    };
  }, [onClose, place]);
  const full = labels.length >= MAX_LABELS_PER_SPOT;
  // Portalled to <body>: a transformed ancestor (page enter animation) would turn `fixed` into
  // "relative to that ancestor" and shift the popover onto the part it labels.
  return createPortal(
    <div ref={ref} role="dialog" aria-label="Label this part" style={pos ? { left: pos.left, top: pos.top, width: pos.width, maxHeight: pos.maxHeight } : { left: -9999, top: 0, width: 400 }}
      className="fixed z-50 overflow-y-auto overscroll-contain rounded-xl border border-border-strong bg-bg-elevated p-3 shadow-2xl">
      <div className="mb-2 flex items-start justify-between gap-2">
        <div className="line-clamp-2 text-[12px] text-slate-300">{picker.label}</div>
        <button type="button" aria-label="Close" onClick={onClose} className="-mr-1 -mt-1 rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><X className="h-3.5 w-3.5" /></button>
      </div>
      <div role="tablist" aria-label="Mark as" className="mb-2.5 grid grid-cols-2 gap-1 rounded-lg bg-bg p-1">
        {([["indicator", "Indicator", Flag], ["benign", "Checked: benign", ShieldCheck]] as const).map(([m, t, Icon]) => (
          <button key={m} role="tab" type="button" aria-selected={mode === m} onClick={() => setMode(m)}
            className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1 text-[12px] font-semibold", mode === m ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
            <Icon className={cn("h-3.5 w-3.5", m === "indicator" ? "text-amber-400" : "text-sky-400")} aria-hidden />{t}
          </button>
        ))}
      </div>
      {mode === "indicator" ? (
        <div className="space-y-2">
          {labels.length > 0 && (
            <ul className="flex flex-wrap gap-1" aria-label="Labels on this part">
              {labels.map(t => (
                <li key={t} className="inline-flex max-w-full items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 py-0.5 pl-2 pr-0.5 text-[11.5px] text-amber-100">
                  <span className="truncate">{INDICATOR_TYPES[t].label}</span>
                  <button type="button" aria-label={`Remove label ${INDICATOR_TYPES[t].label}`} onClick={() => onRemove(t)} className="rounded p-0.5 text-amber-200/70 hover:bg-white/10 hover:text-white"><X className="h-3 w-3" /></button>
                </li>
              ))}
            </ul>
          )}
          {clear.length > 0 && <p className="text-[11.5px] text-sky-200">Adding a label removes the &quot;Checked: benign&quot; mark.</p>}
          {full ? <p className="text-[11.5px] text-slate-400">Three labels is the most for one part. Remove one to add another.</p>
            : <LabelSearch channel={channel} taken={labels} onPick={onAdd} />}
        </div>
      ) : (
        <div className="space-y-1.5">
          <p className="text-[11.5px] leading-relaxed text-slate-400">You checked this part and it is benign. Why? Choose one reason, or two.</p>
          <div role="group" aria-label="Reasons" className="max-h-[260px] space-y-1 overflow-y-auto pr-1">
            {reasons.map(r => {
              const on = clear.includes(r);
              return (
                <button key={r} type="button" aria-pressed={on} disabled={!on && fullReasons} onClick={() => onClear(r)}
                  className={cn("block w-full rounded-md border px-2.5 py-1.5 text-left disabled:cursor-not-allowed disabled:opacity-45", on ? "border-sky-500 bg-sky-500/10" : "border-border hover:bg-white/5")}>
                  <span className="block text-[12.5px] font-medium text-slate-100">{CLEAR_REASONS[r].label}</span>
                  <span className="block text-[11px] leading-snug text-slate-400">{CLEAR_REASONS[r].help}</span>
                </button>
              );
            })}
          </div>
          {fullReasons && <p className="text-[11.5px] text-slate-400">Two reasons is the most for one part. Click a chosen reason to remove it.</p>}
          {labels.length > 0 && <p className="text-[11.5px] text-amber-200">Choosing a reason removes the labels on this part.</p>}
          {clear.length > 0 && <button type="button" onClick={() => onClear(null)} className="text-[12px] text-slate-400 underline hover:text-white">Remove the mark</button>}
        </div>
      )}
      <div className="mt-3 flex justify-end">
        <button type="button" onClick={onClose} className="rounded-md bg-cyber-500 px-3 py-1.5 text-[12.5px] font-semibold text-on-accent hover:bg-cyber-400">Done</button>
      </div>
    </div>,
    document.body,
  );
}

/** Searchable, grouped label list, filtered by the case's channel; one neutral help line per label. */
function LabelSearch({ channel, taken, onPick }: { channel: Channel; taken: IndicatorType[]; onPick: (t: IndicatorType) => void }) {
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => { inputRef.current?.focus({ preventScroll: true }); }, []);
  const groups = useMemo(() => {
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return FAMILIES.map(fam => ({
      fam,
      items: (Object.keys(INDICATOR_TYPES) as IndicatorType[]).filter(k => {
        const t = INDICATOR_TYPES[k];
        if (t.family !== fam || !(t.channels as readonly Channel[]).includes(channel) || taken.includes(k)) return false;
        const hay = `${t.label} ${t.help} ${t.family}`.toLowerCase();
        return words.every(w => hay.includes(w));
      }),
    })).filter(g => g.items.length);
  }, [q, channel, taken]);
  const flat = groups.flatMap(g => g.items);
  useEffect(() => {
    // Keep the active option visible by scrolling the list only (never the page).
    const list = listRef.current, el = list?.querySelector<HTMLElement>(`[data-i="${active}"]`);
    if (!list || !el) return;
    if (el.offsetTop < list.scrollTop + 24) list.scrollTop = Math.max(0, el.offsetTop - 24);
    else if (el.offsetTop + el.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = el.offsetTop + el.offsetHeight - list.clientHeight;
  }, [active]);
  let i = -1;
  return (
    <div>
      <label htmlFor="label-search" className="sr-only">Search labels</label>
      <div className="relative">
        <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" aria-hidden />
        <input id="label-search" ref={inputRef} value={q} onChange={e => { setQ(e.target.value); setActive(0); }} placeholder="Search labels (domain, link, code...)" autoComplete="off"
          role="combobox" aria-expanded aria-controls="label-list" aria-activedescendant={flat[active] ? `lbl-${flat[active]}` : undefined}
          onKeyDown={e => {
            if (e.key === "ArrowDown") { e.preventDefault(); setActive(n => Math.min(flat.length - 1, n + 1)); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setActive(n => Math.max(0, n - 1)); }
            else if (e.key === "Enter" && flat[active]) { e.preventDefault(); onPick(flat[active]); setQ(""); }
          }}
          className="w-full rounded-md border border-border bg-bg py-1.5 pl-7 pr-2 text-[12.5px] text-slate-100 outline-none focus:border-cyber-500" />
      </div>
      <div id="label-list" ref={listRef} role="listbox" aria-label="Labels" className="relative mt-1.5 max-h-[260px] overflow-y-auto pr-1">
        {flat.length === 0 && <p className="px-1 py-2 text-[12px] text-slate-400">No label matches. Try another word.</p>}
        {groups.map(g => (
          <div key={g.fam} role="group" aria-label={g.fam} className="pb-1">
            <div className="sticky top-0 bg-bg-elevated px-1 py-1 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500">{g.fam}</div>
            {g.items.map(k => { i++; const n = i; return (
              <div key={k} id={`lbl-${k}`} data-i={n} role="option" aria-selected={n === active} onMouseEnter={() => setActive(n)}
                onMouseDown={e => e.preventDefault()} onClick={() => { onPick(k); setQ(""); }}
                className={cn("cursor-pointer rounded-md px-2 py-1.5", n === active ? "bg-cyber-500/15" : "hover:bg-white/5")}>
                <div className="text-[12.5px] text-slate-100">{INDICATOR_TYPES[k].label}</div>
                <div className="text-[11px] leading-snug text-slate-400">{INDICATOR_TYPES[k].help}</div>
              </div>
            ); })}
          </div>
        ))}
      </div>
    </div>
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
            {r.max.auth !== undefined && <> · Authentication {r.parts.auth}/{r.max.auth}</>}
            {r.max.scope !== undefined && <> · {r.indicators.some(i => i.followUp) ? "Scope and follow-ups" : "Scope"} {r.parts.scope}/{r.max.scope}</>} · Actions {r.parts.actions}/{r.max.actions}
          </div>
          {r.xp && (
            <div className="flex items-center gap-1.5 text-slate-300">
              <Sparkles className="h-3.5 w-3.5 text-cyber-300" aria-hidden />
              {r.xp.firstAttempt ? <>+{r.xp.earned} XP from your first attempt.</> : <>XP counts your first attempt only, so this one adds none.</>}
            </div>
          )}
          {r.guessed && (
            <div className="text-amber-300">
              {r.truth === "malicious"
                ? "Right verdict, but your flags do not prove it, so it counts as a guess (half the verdict points)."
                : "Right verdict, but nothing you marked as \"Checked: benign\" proves it, so it counts as a guess (half the verdict points)."}
            </div>
          )}
          <IndicatorMath r={r} />
          {r.parts.indicators < 0 && <div className="text-rose-300">Flags on parts that are not indicators cost more than your indicators earned.</div>}
        </div>
      </div>
      <div className="flex gap-2">
        <button type="button" onClick={onRetry} className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-[12.5px] text-slate-200 hover:bg-white/5"><RotateCcw className="h-3.5 w-3.5" aria-hidden />Investigate again</button>
        {nextId && <Link href={`/phishing/${nextId}`} className="inline-flex items-center gap-1.5 rounded-md bg-cyber-500 px-3 py-1.5 text-[12.5px] font-semibold text-on-accent hover:bg-cyber-400">Next case<ArrowRight className="h-3.5 w-3.5" aria-hidden /></Link>}
      </div>
    </div>
  );
}

/**
 * R3 playtest: the arithmetic of the indicator part in one line, so a penalty a bonus covers is still
 * shown (for example "Indicators 30/30: found 30, bonus +2, wrong marks -3").
 */
function IndicatorMath({ r }: { r: PhishGradeResult }) {
  const m = r.indicatorMath;
  if (!m) return null;
  const bits: string[] = [`found ${m.credit}`];
  if (m.bonus) bits.push(`bonus +${m.bonus}`);
  if (m.scale < 1) bits.push(`scaled x${m.scale} (only ${Math.round(m.precision * 100)}% of your flags were on indicators)`);
  if (m.clearBonus) bits.push(`checked benign +${m.clearBonus}`);
  if (m.penalty) bits.push(`wrong marks -${m.penalty}`);
  if (m.capped) bits.push(`capped at ${r.max.indicators}`);
  if (m.floor) bits.push(`floor ${Math.round(-r.max.indicators / 3)}`);
  if (bits.length === 1) return null;
  return <div className="tabular-nums text-slate-400">Indicators {r.parts.indicators}/{r.max.indicators}: {bits.join(", ")}.</div>;
}

const MARK_STATUS = (f: PhishGradeResult["flags"][number]) =>
  f.extra ? (f.outcome === "hit_wrong_type" ? "label does not fit; the finding is already counted" : "same finding, counted once")
  : f.outcome === "hit_wrong_type" ? "right part, other label: half credit"
  : f.outcome === "bonus" ? "bonus" : "counted";

function Legend() {
  const items: [string, string][] = [
    ["bg-emerald-400/30 ring-2 ring-emerald-500", "You found it"], ["bg-rose-400/20 outline-dashed outline-2 outline-rose-500", "You missed it"],
    ["bg-sky-400/20 ring-2 ring-sky-500", "Checked: benign"], ["bg-amber-300/30 ring-2 ring-amber-500", "Looked bad, but benign"], ["bg-slate-300/30 ring-1 ring-slate-400", "Not an indicator"],
  ];
  return (
    <div className="mt-3 flex flex-wrap gap-4 text-[11.5px] text-slate-400">
      {items.map(([cls, t]) => <span key={t} className="inline-flex items-center gap-1.5"><span className={cn("h-3 w-5 rounded-sm", cls)} />{t}</span>)}
    </div>
  );
}

const H3 = ({ children }: { children: React.ReactNode }) => <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">{children}</h3>;

const FLAG_OUTCOME: Partial<Record<PhishGradeResult["flags"][number]["outcome"], { tag: string; cls: string }>> = {
  hit_wrong_type: { tag: "Right part, other label", cls: "border-amber-500/25 bg-amber-500/5" },
  decoy: { tag: "Looked bad, but benign (cost points)", cls: "border-amber-500/25 bg-amber-500/5" },
  benign: { tag: "Not an indicator (cost points)", cls: "border-rose-500/25 bg-rose-500/5" },
  duplicate: { tag: "Ignored", cls: "border-border bg-bg/60" },
};
const CLEAR_OUTCOME: Record<PhishGradeResult["clearMarks"][number]["outcome"], { tag: string; cls: string }> = {
  right: { tag: "Checked: benign, and the reason proves it", cls: "border-sky-500/25 bg-sky-500/5" },
  right_spot: { tag: "Right part, other reason", cls: "border-amber-500/25 bg-amber-500/5" },
  indicator: { tag: "This part is an indicator (cost points)", cls: "border-rose-500/25 bg-rose-500/5" },
  neutral: { tag: "Harmless, but proves nothing either way", cls: "border-border bg-bg/60" },
};

function Debrief({ r, spotLabels }: { r: PhishGradeResult; spotLabels: Record<string, string> }) {
  // R2 G1 and R3 playtest: every mark appears once. Marks on an indicator sit under that indicator
  // (all of them, also a second mark on a finding already counted); the rest under "Your other marks".
  const onInd = (i: number) => r.flags.filter(f => f.indicator === i && f.outcome !== "duplicate");
  const otherFlags = r.flags.filter(f => f.indicator === undefined || f.outcome === "duplicate");
  return (
    <div className="space-y-5 text-[12.5px] leading-relaxed">
      <section className="space-y-1.5">
        <H3>What this was</H3>
        <p className="text-slate-200">{r.summary}</p>
        <p className="text-[11.5px] text-slate-500">Modelled on: {r.reference}</p>
      </section>
      {r.indicators.some(ind => !ind.followUp) && (
        <section className="space-y-2">
          <H3>Indicators</H3>
          <ul className="space-y-2">
            {r.indicators.map((ind, i) => ind.followUp ? null : (
              <li key={i} className={cn("rounded-lg border px-3 py-2", ind.found ? "border-emerald-500/30 bg-emerald-500/5" : ind.weight === "required" ? "border-rose-500/30 bg-rose-500/5" : "border-border bg-bg/60")}>
                <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-100">
                  {ind.found ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> : ind.weight === "required" ? <XCircle className="h-3.5 w-3.5 text-rose-400" aria-hidden /> : <CircleAlert className="h-3.5 w-3.5 text-slate-400" aria-hidden />}
                  {INDICATOR_TYPES[ind.type].label}
                  {ind.weight === "bonus" && <span className="rounded bg-white/10 px-1 text-[10px] font-medium text-slate-300">bonus</span>}
                  {ind.found && !ind.typeCorrect && <span className="rounded bg-amber-500/15 px-1 text-[10px] font-medium text-amber-300">other label, half</span>}
                </div>
                {onInd(i).length > 0 && (
                  <ul className="mt-1 space-y-0.5 text-[11px]">
                    {onInd(i).map((f, n) => (
                      <li key={`${f.spot}-${f.type}-${n}`} className="flex min-w-0 flex-wrap gap-x-1.5 text-slate-400">
                        <span className="text-slate-500">Your mark:</span>
                        <span className="min-w-0 truncate text-slate-300">{spotLabels[f.spot] ?? f.spot}</span>
                        <span className="text-slate-200">{INDICATOR_TYPES[f.type].label}</span>
                        <span className={f.extra || f.outcome === "hit_wrong_type" ? "text-amber-300" : "text-emerald-300"}>{MARK_STATUS(f)}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-1 text-slate-300">{ind.explain}</p>
                {ind.proof && <p className="mt-1 text-[11.5px] text-cyber-300">Proof: {ind.proof}</p>}
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.clears.length > 0 && (
        <section className="space-y-2">
          <H3>{r.truth === "malicious" ? "Benign parts worth checking" : "What proves it is not an attack"}</H3>
          <ul className="space-y-2">
            {r.clears.map((cl, i) => (
              <li key={i} className={cn("rounded-lg border px-3 py-2", cl.found ? "border-sky-500/30 bg-sky-500/5" : "border-border bg-bg/60")}>
                <div className="flex items-center gap-1.5 font-semibold text-slate-100">
                  {cl.found ? <CheckCircle2 className="h-3.5 w-3.5 text-sky-400" aria-hidden /> : <CircleAlert className="h-3.5 w-3.5 text-slate-400" aria-hidden />}
                  {CLEAR_REASONS[cl.reason].label}
                </div>
                {cl.foundOn && <p className="mt-0.5 truncate text-[11px] text-slate-500">You checked: {spotLabels[cl.foundOn] ?? cl.foundOn}</p>}
                <p className="mt-1 text-slate-300">{cl.explain}</p>
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.auth && (
        <section className="space-y-2">
          <H3>Authentication worksheet</H3>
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
      {r.gatewayStamp && (
        <section className="space-y-2">
          <H3>Our gateway&apos;s verification stamp</H3>
          <p className="text-[11.5px] text-slate-400">What our own gateway recorded when the message arrived. Compare it with your worksheet.</p>
          <pre className="max-h-[220px] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-bg/60 p-2.5 font-mono text-[10.5px] leading-relaxed text-slate-200">{r.gatewayStamp}</pre>
        </section>
      )}
      {r.indicators.some(ind => ind.followUp) && (
        <section className="space-y-2">
          <H3>What the attacker did next (follow-up findings)</H3>
          <p className="text-[11.5px] text-slate-400">These count in the scope part. Each one is a tool row flagged with an Aftermath label.</p>
          <ul className="space-y-2">
            {r.indicators.map((ind, i) => !ind.followUp ? null : (
              <li key={i} className={cn("rounded-lg border px-3 py-2", ind.found ? "border-emerald-500/30 bg-emerald-500/5" : "border-rose-500/30 bg-rose-500/5")}>
                <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-100">
                  {ind.found ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> : <XCircle className="h-3.5 w-3.5 text-rose-400" aria-hidden />}
                  {INDICATOR_TYPES[ind.type].label}
                  {ind.found && !ind.typeCorrect && <span className="rounded bg-amber-500/15 px-1 text-[10px] font-medium text-amber-300">other label, half</span>}
                </div>
                {onInd(i).length > 0 && (
                  <ul className="mt-1 space-y-0.5 text-[11px]">
                    {onInd(i).map((f, n) => (
                      <li key={`${f.spot}-${f.type}-${n}`} className="flex min-w-0 flex-wrap gap-x-1.5 text-slate-400">
                        <span className="text-slate-500">Your mark:</span>
                        <span className="min-w-0 truncate text-slate-300">{spotLabels[f.spot] ?? f.spot}</span>
                        <span className="text-slate-200">{INDICATOR_TYPES[f.type].label}</span>
                        <span className={f.extra || f.outcome === "hit_wrong_type" ? "text-amber-300" : "text-emerald-300"}>{MARK_STATUS(f)}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-1 text-slate-300">{ind.explain}</p>
                {ind.proof && <p className="mt-1 text-[11.5px] text-cyber-300">Proof: {ind.proof}</p>}
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.scope && (
        <section className="space-y-2">
          <H3>Scope</H3>
          {r.scope.length === 0 ? <p className="text-slate-300">Nothing else was affected, and you selected nothing.</p> : (
            <ul className="space-y-1">
              {r.scope.map(row => (
                <li key={`${row.kind}-${row.value}`} className="flex items-start gap-2">
                  {row.expected ? (row.chosen ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-label="Affected, selected" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Affected, missed" />)
                    : row.optional ? <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-label="True, not needed" />
                    : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-label="Not affected, selected" />}
                  <span className="min-w-0 break-words text-slate-300"><span className="font-mono text-slate-100">{row.value}</span>
                    <span className="ml-1 text-[11px] text-slate-500">{SCOPE_KINDS.find(k => k.key === row.kind)?.label.toLowerCase()}, {row.expected ? (row.chosen ? "found" : "missed") : row.optional ? "true, but not needed here (no points either way)" : "not affected"}</span></span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
      {(otherFlags.length > 0 || r.clearMarks.length > 0) && (
        <section className="space-y-2">
          <H3>Your other marks</H3>
          <ul className="space-y-1.5">
            {otherFlags.map((f, n) => {
              const o = FLAG_OUTCOME[f.outcome]!;
              return (
                <li key={`f-${f.spot}-${f.type}-${n}`} className={cn("rounded-lg border px-3 py-2 text-slate-300", o.cls)}>
                  <span className="block truncate text-[11px] text-slate-500">{spotLabels[f.spot] ?? f.spot}</span>
                  <span className="font-medium text-slate-100">{INDICATOR_TYPES[f.type].label}</span>
                  <span className="ml-1.5 text-[11px] text-slate-400">{o.tag}</span>
                  {(f.note ?? (f.outcome === "duplicate" ? "The same label twice, or more than three labels on one part." : undefined)) && (
                    <span className="mt-0.5 block">{f.note ?? "The same label twice, or more than three labels on one part."}</span>
                  )}
                </li>
              );
            })}
            {r.clearMarks.map(m => {
              const o = CLEAR_OUTCOME[m.outcome];
              return (
                <li key={`c-${m.spot}`} className={cn("rounded-lg border px-3 py-2 text-slate-300", o.cls)}>
                  <span className="block truncate text-[11px] text-slate-500">{spotLabels[m.spot] ?? m.spot}</span>
                  <span className="font-medium text-slate-100">Checked: benign ({m.reasons.map(x => CLEAR_REASONS[x].label).join("; ")})</span>
                  <span className="ml-1.5 text-[11px] text-slate-400">{o.tag}{r.truth === "malicious" && m.outcome === "right" ? " (bonus)" : ""}</span>
                  {m.note && <span className="mt-0.5 block">{m.note}</span>}
                </li>
              );
            })}
          </ul>
        </section>
      )}
      <section className="space-y-2">
        <H3>Response actions</H3>
        <ul className="space-y-1">
          {r.actions.filter(x => x.expected !== "neutral" || x.chosen).map(x => (
            <li key={x.action} className="flex items-start gap-2">
              {x.expected === "required" ? (x.chosen ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-label="Needed, chosen" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Needed, missed" />)
                : x.expected === "optional" ? <CircleAlert className={cn("mt-0.5 h-3.5 w-3.5 shrink-0", x.chosen ? "text-sky-400" : "text-slate-500")} aria-label={x.chosen ? "Optional, chosen" : "Optional"} />
                : x.expected === "wrong" ? (x.chosen ? <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Wrong, chosen" /> : <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-label="Wrong, avoided" />)
                : <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-label="Optional" />}
              <span className="min-w-0 text-slate-300">
                {RESPONSE_ACTIONS[x.action].label}
                <span className="ml-1 text-[11px] text-slate-500">{x.expected === "required" ? (x.chosen ? (x.via ? `needed, done with: ${RESPONSE_ACTIONS[x.via].label}` : "needed") : "needed, missed") : x.expected === "wrong" ? (x.chosen ? "should not be done here" : "rightly left out") : x.expected === "optional" ? "reasonable here, no points either way" : "optional"}</span>
                {x.targets && x.targets.length > 0 && (
                  <span className="mt-0.5 block space-y-0.5">
                    {x.targets.map(t => (
                      <span key={t.value} className="block break-all font-mono text-[11px]">
                        <span className={t.expected === "required" ? (t.chosen ? "text-emerald-300" : "text-rose-300") : t.expected === "wrong" ? (t.chosen ? "text-rose-300" : "text-slate-500") : "text-slate-400"}>{t.value}</span>
                        <span className="ml-1 font-sans text-slate-500">{t.expected === "required" ? (t.chosen ? "target named" : "target missed") : t.expected === "wrong" ? (t.chosen ? "wrong target" : "rightly not targeted") : "not needed"}</span>
                      </span>
                    ))}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      </section>
      {r.skills.length > 0 && (
        <section className="space-y-1.5">
          <H3>Skills practised</H3>
          <div className="flex flex-wrap gap-1.5">{r.skills.map(sk => <span key={sk} className="rounded border border-border px-2 py-0.5 text-[11px] text-slate-300">{sk}</span>)}</div>
        </section>
      )}
    </div>
  );
}

/** Email only: prove SPF, DKIM and DMARC from the identifiers (graded field by field). */
function AuthWorksheet({ value, onChange, flash, bare, guide, platform }: { value: AuthAnswer; onChange: (v: AuthAnswer) => void; flash?: string | null; bare?: boolean; guide: Guidance; platform: string }) {
  const set = (k: keyof AuthAnswer, v: unknown) => onChange({ ...value, [k]: v === "" ? undefined : v });
  const filled = AUTH_FIELDS.filter(f => value[f.key] !== undefined && value[f.key] !== "").length;
  return (
    <section className="space-y-2">
      {!bare && (
        <div className="flex items-baseline justify-between">
          <H3>Authentication worksheet</H3>
          <span className="text-[11px] tabular-nums text-slate-500">{filled}/{AUTH_FIELDS.length}</span>
        </div>
      )}
      {guide !== "none" && <p className="text-[11.5px] leading-relaxed text-slate-400">{guide === "full" || guide === "medium"
        ? "Read the identifiers in Headers (click a dotted value to copy it here), prove each control with DNS query and Verify signatures, then check our gateway's stamp against what you found."
        : "Identifiers from Headers; prove them with DNS query and Verify signatures."}</p>}
      {plainHelp(guide) && (
        <ul className="space-y-0.5 rounded-md border border-border/70 bg-white/[0.02] px-2.5 py-1.5 text-[11px] leading-snug text-slate-400" aria-label="What the DMARC result means for your verdict">
          {AUTH_MEANING.map(m => <li key={m}>{m}</li>)}
        </ul>
      )}
      <div className={cn("space-y-2.5", !bare && "rounded-lg border border-border bg-bg/60 p-3")}>
        {AUTH_FIELDS.map(f => {
          const id = `auth-${f.key}${bare ? "-d" : ""}`;
          const v = value[f.key];
          const help = authFieldHelp(f, guide, platform);
          return (
            <div key={f.key} className={cn("space-y-1 rounded-md transition-colors", flash === f.key && "bg-cyber-500/10 ring-1 ring-cyber-500/50")}>
              <label htmlFor={id} className="block text-[11.5px] font-medium text-slate-200">{f.label}</label>
              {help && <p id={`${id}-help`} className="text-[10.5px] leading-snug text-slate-500">{help}</p>}
              {f.kind === "text" ? (
                <input id={id} aria-describedby={help ? `${id}-help` : undefined} value={(v as string | undefined) ?? ""} onChange={e => set(f.key, e.target.value)} spellCheck={false} autoComplete="off"
                  className="w-full rounded-md border border-border bg-bg px-2 py-1 font-mono text-[12px] text-slate-100 outline-none focus:border-cyber-500" />
              ) : f.kind === "policy" || f.kind === "dmarc" ? (
                <select id={id} aria-describedby={help ? `${id}-help` : undefined} value={(v as string | undefined) ?? ""} onChange={e => set(f.key, e.target.value)}
                  className="w-full rounded-md border border-border bg-bg px-2 py-1 text-[12px] text-slate-100">
                  <option value="">Choose...</option>
                  {f.kind === "policy"
                    ? <><option value="none">p=none</option><option value="quarantine">p=quarantine</option><option value="reject">p=reject</option><option value="no record">No DMARC record</option></>
                    : <><option value="pass">pass</option><option value="fail">fail</option><option value="none">none (no record, DMARC not applied)</option></>}
                </select>
              ) : (
                <div id={id} role="radiogroup" aria-label={f.label} aria-describedby={help ? `${id}-help` : undefined} className="flex gap-1.5">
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

/** A multi-select of chips. Every candidate of the case is offered, so the list gives nothing away. */
function Chips({ items, value, onChange, label }: { items: string[]; value: string[]; onChange: (v: string[]) => void; label: string }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {items.map(v => {
        const on = value.includes(v);
        return (
          <button key={v} type="button" aria-pressed={on} onClick={() => onChange(on ? value.filter(x => x !== v) : [...value, v])}
            className={cn("max-w-full truncate rounded-md border px-2 py-0.5 text-left font-mono text-[11px]",
              on ? "border-cyber-500 bg-cyber-500/15 text-cyber-100" : "border-border text-slate-300 hover:bg-white/5")}
            title={v}>
            {v}
          </button>
        );
      })}
    </div>
  );
}

/** W2-5: after the verdict, who and what the incident touched (advanced and expert). */
function ScopeStep({ opts, value, onChange, guide }: { opts: Record<ScopeKind, string[]>; value: ScopeAnswer; onChange: (v: ScopeAnswer) => void; guide: Guidance }) {
  return (
    <section className="space-y-2">
      <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Scope</h3>
      <p className="text-[11.5px] leading-relaxed text-slate-400">Select only what the tool rows show. Leave a group empty when nothing in it is affected.</p>
      <p className="text-[11.5px] leading-relaxed text-slate-400">What the attacker did after the click also counts here: flag those tool rows (a reused session, a new mailbox rule, a payee change, a payload that ran, a second victim) with an Aftermath label.</p>
      <div className="space-y-2.5 rounded-lg border border-border bg-bg/60 p-3">
        {SCOPE_KINDS.filter(k => opts[k.key].length > 0).map(k => (
          <div key={k.key} className="space-y-1">
            <div className="text-[11.5px] font-medium text-slate-200">{k.label}</div>
            {guide !== "none" && <p className="text-[10.5px] leading-snug text-slate-500">{k.help}</p>}
            <Chips items={opts[k.key]} value={value[k.key] ?? []} onChange={v => onChange({ ...value, [k.key]: v })} label={k.label} />
          </div>
        ))}
      </div>
    </section>
  );
}

/** W2-4: what an action is aimed at, from the case's own data, grouped by kind. */
function TargetPicker({ kinds, opts, value, onChange }: { kinds: readonly (keyof typeof TARGET_KIND_LABEL)[]; opts: Record<keyof typeof TARGET_KIND_LABEL, string[]>; value: string[]; onChange: (v: string[]) => void }) {
  const groups = kinds.filter(k => opts[k].length > 0);
  if (!groups.length) return <p className="ml-7 pb-1 text-[11px] text-slate-500">No target of this kind in the case data.</p>;
  return (
    <div className="mb-1.5 ml-7 space-y-1.5 border-l border-border pl-2.5">
      {groups.map(k => (
        <div key={k} className="space-y-1">
          <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">{TARGET_KIND_LABEL[k]}</div>
          <Chips items={opts[k]} value={value} onChange={onChange} label={TARGET_KIND_LABEL[k]} />
        </div>
      ))}
    </div>
  );
}

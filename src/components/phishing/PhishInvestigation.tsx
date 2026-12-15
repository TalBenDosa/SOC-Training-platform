"use client";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { createPortal } from "react-dom";
import { ArrowLeft, Flag, Mail, MessageSquareText, Globe, CheckCircle2, XCircle, CircleAlert, RotateCcw, ArrowRight, Wrench, ListChecks, X, ShieldCheck, Search, Sparkles, MousePointerClick } from "lucide-react";
import { cn } from "@/lib/utils";
import { caseOrgName } from "@/lib/phishing/company";
import { actionOffered, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, isRowReason, RESPONSE_ACTIONS, type Channel, type ClearReason, type IndicatorType, type PhishCase, type ResponseAction, type Verdict } from "@/lib/phishing/types";
import { MAX_CLEAR_REASONS_PER_SPOT, MAX_LABELS_PER_SPOT, SCOPE_KINDS, spotMarks, type ActionChoice, type AuthAnswer, type PhishGradeResult, type ScopeAnswer } from "@/lib/phishing/grade";
import { scopeOptionsAt, targetCandidates } from "@/lib/phishing/collect";
import { recordPhishAttempt } from "@/lib/phishing/progress";
import { actionFitsVerdict, autoSweep, caseGlossary, groupedActions, guidanceAt, tourPolicy, VERDICT_DEFS } from "@/lib/phishing/guidance";
import { DEMO_FILM, type PhishFilm, bumpHintCount, MARK_HINT_HOVERS, readHintCount, readShowParts, readTour, TOUR_SKIPPED_TOAST, tourSeen, writeShowParts, writeTour } from "@/lib/phishing/tour";
import { placeNear } from "@/lib/phishing/placeNear";
import { SpotContext } from "./spots";
import { EmailView, SmsView, WebView } from "./ArtifactViews";
import { foundOf, Glossary, ToolsPanel, type FillField, type ToolsFound } from "./ToolsPanel";
import { PhishFlowBar, type MarkItem, type StepState } from "./PhishFlowBar";
import { PhishDecisionSheet } from "./PhishDecisionSheet";
import { PhishTour } from "./PhishTour";
import { PhishDemoModal } from "./PhishDemoModal";
import { prefersReducedMotion, useMediaQuery } from "./a11y";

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

interface FlagEntry { spot: string; type: IndicatorType }
interface Picker { spot: string; label: string; anchor: HTMLElement }

export function PhishInvestigation({ c, nextId, tutorial = false }: { c: PhishCase; nextId?: string; tutorial?: boolean }) {
  const [flags, setFlags] = useState<FlagEntry[]>([]);
  const [clears, setClears] = useState<Record<string, ClearReason[]>>({});
  const [spotLabels, setSpotLabels] = useState<Record<string, string>>({});
  const [picker, setPicker] = useState<Picker | null>(null);
  // ONBOARDING-SPEC A1: the side panel holds the tools; after the case is closed it also holds the debrief.
  const [panel, setPanel] = useState<"tools" | "debrief">("tools");
  const [sheetOpen, setSheetOpen] = useState(false);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [actions, setActions] = useState<ResponseAction[]>([]);
  const [targets, setTargets] = useState<Partial<Record<ResponseAction, string[]>>>({});
  const [scope, setScope] = useState<ScopeAnswer>({});
  // R7 playtest (tier3): at expert, which chosen action comes first.
  const [first, setFirst] = useState<ResponseAction | null>(null);
  const [auth, setAuth] = useState<AuthAnswer>({});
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
  // Onboarding (ONBOARDING-SPEC B and C): the learner's own actions only.
  const [toolTouched, setToolTouched] = useState(false);
  const [everMarked, setEverMarked] = useState(false);
  const [tourOpen, setTourOpen] = useState(false);
  const [offerChip, setOfferChip] = useState(false);
  const [pulse, setPulse] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [film, setFilm] = useState<PhishFilm | null>(null);
  const [showParts, setShowParts] = useState(false);
  const [reveal, setReveal] = useState<"off" | "sweep" | "flash">("off");
  const [markHint, setMarkHint] = useState(false);
  const revealRef = useRef<HTMLDivElement>(null);
  const artifactRef = useRef<HTMLDivElement>(null);
  const asideRef = useRef<HTMLElement>(null);
  const lastHover = useRef<Element | null>(null);
  const xl = useMediaQuery("(min-width: 1280px)");
  // Tool rows (proxy, sign-ins, endpoint, mail search, records) get the row reasons first.
  const rowSpots = useMemo(() => new Set([
    ...(c.tools.proxyLogs ?? []), ...(c.tools.signInLog?.rows ?? []), ...(c.tools.endpointEvents?.rows ?? []),
    ...(c.tools.mailboxSearch?.rows ?? []), ...(c.tools.businessRecords ?? []), ...(c.tools.auditLogs?.flatMap(l => l.rows) ?? []),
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
  // A header value clicked in Headers goes straight into the worksheet, which lives in Decide.
  const fill = useCallback((field: FillField, value: string) => {
    setAuth(x => ({ ...x, [field]: value }));
    setFlash(field);
    setToast("Copied to the authentication worksheet in Decide.");
  }, []);
  useEffect(() => { if (!flash) return; const t = setTimeout(() => setFlash(null), 1800); return () => clearTimeout(t); }, [flash]);
  useEffect(() => { if (!toast) return; const t = setTimeout(() => setToast(null), 4000); return () => clearTimeout(t); }, [toast]);
  useEffect(() => { if (!pulse) return; const t = setTimeout(() => setPulse(false), 1400); return () => clearTimeout(t); }, [pulse]);

  const marks = useMemo(() => (result ? spotMarks(result) : undefined), [result]);
  // W2-4 / W2-5: at advanced and expert the learner scopes the incident and aims each action.
  const deep = c.level === "advanced" || c.level === "expert";
  const guide = guidanceAt(c.level);
  const grouped = groupedActions(c.level, c.channel);
  const scopeOpts = useMemo(() => scopeOptionsAt(c), [c]);
  const targetOpts = useMemo(() => targetCandidates(c, foundOf(toolsFound)), [c, toolsFound]);
  // R7 playtest: intermediate gets a light scope step (accounts only) when the rows name accounts.
  const hasScope = (deep || c.level === "intermediate") && SCOPE_KINDS.some(k => scopeOpts[k.key].length > 0);
  const offered = useMemo(() => (Object.keys(RESPONSE_ACTIONS) as ResponseAction[]).filter(k => actionOffered(k, c.channel)), [c.channel]);

  // R2 G2: a ticked action that can be aimed needs a target before the case can close.
  const needsTarget = deep ? actions.filter(k => actionTargets(k).some(kind => targetOpts[kind].length > 0) && !(targets[k]?.length)) : [];
  const askFirst = c.level === "expert";
  const toggleAction = (k: ResponseAction, on: boolean) => {
    setActions(x => (on ? [...x, k] : x.filter(y => y !== k)));
    if (!on && first === k) setFirst(null);
    if (!on || !deep || targets[k]?.length) return;
    // Start from the learner's own scope picks: the accounts and hosts they already named.
    const kinds = actionTargets(k);
    const pre = [...(kinds.includes("account") ? scope.accounts ?? [] : []), ...(kinds.includes("host") ? scope.hosts ?? [] : [])]
      .filter(v => kinds.some(kind => targetOpts[kind].includes(v)));
    if (pre.length) setTargets(t => ({ ...t, [k]: pre }));
  };

  // Only the actions that fit the chosen verdict are listed, so a change of verdict drops the ones that no longer fit.
  const chooseVerdict = (v: Verdict) => {
    setVerdict(v);
    setActions(x => x.filter(a => actionFitsVerdict(a, v)));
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
          ...(askFirst && verdict === "malicious" && first && actions.includes(first) ? { first } : {}),
          clears: Object.entries(clears).flatMap(([spot, rs]) => rs.map(reason => ({ spot, reason }))) }),
      });
      if (!res.ok) throw new Error(
        res.status === 401 ? "Sign in to submit your investigation."
        : res.status === 403 ? "Phishing Investigation is not part of your plan."
        : res.status === 503 ? "Your attempt could not be saved, so it was not graded. Your work is still here: try again."
        : "The grader did not answer. Try again.");
      const r = (await res.json()) as PhishGradeResult;
      setResult(r); setSheetOpen(false); setPanel("debrief"); setPicker(null);
      // The practice case is never recorded (tutorial.ts).
      if (!tutorial) recordPhishAttempt(c.id, r.score);
      window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
    } catch (e) { setError(e instanceof Error ? e.message : "Something went wrong."); }
    finally { setBusy(false); }
  };

  const reset = () => { setFlags([]); setClears({}); setVerdict(null); setActions([]); setTargets({}); setScope({}); setAuth({}); setResult(null); setPanel("tools"); setEverMarked(false); };
  const flaggedSpots = Object.keys(bySpot);
  const clearedSpots = Object.keys(clears);
  const nMarks = flaggedSpots.length + clearedSpots.length;
  useEffect(() => { if (nMarks > 0) setEverMarked(true); }, [nMarks]);
  const Ch = CHANNEL_META[c.channel];
  const a = c.artifact;
  const thing = c.channel === "sms" ? "text message" : c.channel === "web" ? "page" : "message";

  // ── B2 / B3: the first-visit sweep and the "Show clickable parts" toggle ──
  const runSweep = useCallback(() => {
    setReveal(prefersReducedMotion() ? "flash" : "sweep");
  }, []);
  useLayoutEffect(() => {
    if (reveal === "off") return;
    const root = revealRef.current;
    if (reveal === "sweep" && root) {
      // Stagger in DOM order (top to bottom), never by importance; every spot gets the same style.
      root.querySelectorAll<HTMLElement>("[data-spot]").forEach((el, i) => el.style.setProperty("--i", String(Math.min(i, 30))));
    }
    const t = setTimeout(() => setReveal("off"), reveal === "sweep" ? 30 * 35 + 2500 : 3000);
    return () => clearTimeout(t);
  }, [reveal]);
  const toggleParts = () => setShowParts(on => { writeShowParts(!on); return !on; });

  // ── C1: when the tour starts, by level, once per device ──
  const startTour = useCallback(() => { setSheetOpen(false); setPicker(null); setOfferChip(false); setTourOpen(true); }, []);
  useEffect(() => {
    setShowParts(readShowParts());
    setMarkHint(readHintCount() < MARK_HINT_HOVERS);
    const st = readTour();
    const policy = tutorial ? "auto" : tourPolicy(c.level);
    const asked = new URLSearchParams(window.location.search).get("tour") === "1";
    let t: ReturnType<typeof setTimeout> | undefined;
    if (asked || (policy === "auto" && !tourSeen(st))) t = setTimeout(startTour, 600);
    else if (policy === "offer" && !tourSeen(st)) setOfferChip(true);
    else if (!st.swept && autoSweep(c.level)) t = setTimeout(() => { runSweep(); writeTour({ swept: true }); }, 400);
    return () => clearTimeout(t);
  }, [c.level, tutorial, startTour, runSweep]);
  const closeTour = (status: "done" | "skipped") => {
    setTourOpen(false);
    writeTour({ status, at: Date.now() });
    if (status === "skipped") { setToast(TOUR_SKIPPED_TOAST); setPulse(true); }
    const st = readTour();
    if (!st.swept && (autoSweep(c.level) || tutorial)) { setTimeout(runSweep, 250); writeTour({ swept: true }); }
  };

  // ── A2: step states from the learner's own actions only ──
  const states: StepState[] = useMemo(() => {
    if (result) return ["done", "done", "done", "done"];
    const done = [everMarked || toolTouched || !!verdict, nMarks > 0, toolTouched, false];
    // The furthest step the learner has reached (spec A2); it can move back when the sheet closes.
    const cur = sheetOpen || verdict ? 4 : toolTouched ? 3 : done[0] ? 2 : 1;
    return done.map((d, i) => (i + 1 === cur ? "current" : d ? "done" : "upcoming"));
  }, [result, everMarked, toolTouched, verdict, nMarks, sheetOpen]);

  const scrollTo = (el: HTMLElement | null) => {
    if (!el) return;
    window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - (xl ? 132 : 72), behavior: prefersReducedMotion() ? "auto" : "smooth" });
  };
  const onStep = (n: 1 | 2 | 3 | 4) => {
    if (n === 4) { onDecide(); return; }
    setSheetOpen(false);
    if (n === 1) { scrollTo(artifactRef.current); artifactRef.current?.focus({ preventScroll: true }); }
    else if (n === 2) { scrollTo(artifactRef.current); if (!result) runSweep(); }
    else {
      setPanel("tools");
      const tab = asideRef.current?.querySelector<HTMLElement>('[data-tour="tools"] [role="tab"][aria-selected="true"]');
      if (xl) tab?.focus(); else { scrollTo(asideRef.current); tab?.focus({ preventScroll: true }); }
    }
  };
  const onDecide = () => {
    if (result) { setPanel("debrief"); if (!xl) scrollTo(asideRef.current); return; }
    setSheetOpen(o => !o);
  };
  const markItems: MarkItem[] = [
    ...flaggedSpots.map(spot => ({ spot, label: spotLabels[spot] ?? spot, tags: bySpot[spot].map(t => INDICATOR_TYPES[t].label) })),
    ...clearedSpots.map(spot => ({ spot, label: spotLabels[spot] ?? spot, tags: ["Checked: benign", ...clears[spot].map(r => CLEAR_REASONS[r].label)] })),
  ];

  return (
    <div className="mx-auto max-w-[1480px] space-y-4 px-4 py-5 pb-28 sm:px-6 xl:pb-20">
      {/* Ticket */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <Link href="/phishing" className="inline-flex items-center gap-1 text-[12px] text-slate-400 hover:text-white"><ArrowLeft className="h-3.5 w-3.5" aria-hidden />All investigations</Link>
          <h1 className="text-[22px] font-semibold tracking-tight text-white">{c.title}</h1>
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-0.5 font-medium text-slate-300"><Ch.Icon className="h-3 w-3" aria-hidden />{Ch.label}</span>
            <span className={cn("rounded border px-2 py-0.5 font-bold uppercase", LEVEL_CLS[c.level])}>{c.level}</span>
            <span className="text-slate-400">{caseOrgName(c)}</span>
            {tutorial && <span className="rounded border border-border px-2 py-0.5 font-medium text-slate-300">Practice case: not saved, no XP</span>}
          </div>
        </div>
      </div>
      <div data-tour="ticket" className="rounded-xl border border-border bg-bg-panel px-4 py-3 text-[13.5px] leading-relaxed text-slate-200">
        <span className="mr-2 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-cyber-300">Ticket</span>{c.brief}
      </div>

      <PhishFlowBar states={states} nMarks={nMarks} marks={markItems} thing={thing} verdict={verdict ? VERDICT_DEFS[verdict].label : null} nActions={actions.length}
        sheetOpen={sheetOpen} busy={busy} score={result ? result.score : null} onStep={onStep} onDecide={onDecide}
        onTour={startTour} onDemo={() => setFilm(DEMO_FILM)} practice={!tutorial} pulse={pulse} />

      {result && <ResultBanner r={result} onRetry={reset} nextId={nextId} tutorial={tutorial} />}

      <SpotContext.Provider value={{ flags: bySpot, clears, marks, pick, hover: () => {}, locked: !!result }}>
      <div ref={revealRef} className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_440px]"
        data-reveal={result ? undefined : showParts || reveal === "flash" ? "on" : reveal === "sweep" ? "sweep" : undefined}
        data-mark-hint={markHint && !result ? "on" : undefined}
        onMouseOver={e => {
          if (!markHint || result) return;
          const sp = (e.target as Element).closest("[data-spot]");
          if (!sp || sp === lastHover.current) return;
          lastHover.current = sp;
          if (bumpHintCount() > MARK_HINT_HOVERS) setMarkHint(false);
        }}>
        {/* Artifact */}
        <div className="min-w-0 space-y-3">
          {!result && nMarks === 0 && !everMarked && (
            <div className="flex flex-wrap items-center gap-3 rounded-xl border border-border bg-bg-panel px-4 py-3">
              <span aria-hidden className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-cyber-500/15 text-cyber-300"><MousePointerClick className="h-4 w-4" /></span>
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium text-white">Nothing marked yet</div>
                <div className="text-[12.5px] text-slate-400">Click any part of the {thing} to mark it.</div>
              </div>
            </div>
          )}
          <div className="flex items-center justify-between gap-2 px-1 text-[11.5px] text-slate-400">
            <span className="inline-flex items-center gap-1.5"><Ch.Icon className="h-3.5 w-3.5" aria-hidden />{thing === "message" ? "The message" : thing === "page" ? "The page" : "The text message"}</span>
            {!result && (
              <button type="button" onClick={toggleParts}
                className={cn("inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-medium", showParts ? "border-sky-500/60 bg-sky-500/10 text-sky-200" : "border-border text-slate-300 hover:bg-white/5")}>
                <MousePointerClick className="h-3.5 w-3.5" aria-hidden />{showParts ? "Hide clickable parts" : "Show clickable parts"}
              </button>
            )}
          </div>
          <div ref={artifactRef} tabIndex={-1} data-tour="artifact" aria-label={`The ${thing}`} className="outline-none">
            {a.kind === "email" && <EmailView a={a} company={caseOrgName(c)} />}
            {a.kind === "sms" && <SmsView a={a} />}
            {a.kind === "sms" && !result && (() => {
              // R4 playtest wave B: the SMS words, shown under the thread when they appear in it. R8 playtest: at every
              // level, as in the tools (the neutral definition at advanced and expert), so the play pack and the page agree.
              const terms = caseGlossary(c, "message");
              return terms.length ? <div className="mt-3"><Glossary terms={terms} /></div> : null;
            })()}
            {a.kind === "web" && <WebView a={a} />}
          </div>
          {result && <Legend />}
        </div>

        {/* Side panel: the tools; after closing, the debrief too. */}
        <aside ref={asideRef} className="min-w-0 space-y-3 xl:sticky xl:top-[128px] xl:max-h-[calc(100vh-144px)] xl:overflow-y-auto"
          onClickCapture={() => { if (!toolTouched) setToolTouched(true); }}>
          <div className="rounded-xl border border-border bg-bg-panel p-4">
            {result && (
              <div role="tablist" aria-label="Investigation panel" className="mb-3 grid grid-cols-2 gap-1 rounded-lg bg-bg p-1">
                {([["debrief", "Debrief", ListChecks], ["tools", "Tools", Wrench]] as const).map(([id, label, Icon]) => (
                  <button key={id} role="tab" type="button" aria-selected={panel === id} onClick={() => setPanel(id)}
                    className={cn("inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-[12.5px] font-semibold", panel === id ? "bg-bg-panel text-white shadow" : "text-slate-400 hover:text-white")}>
                    <Icon className="h-3.5 w-3.5" aria-hidden />{label}
                  </button>
                ))}
              </div>
            )}
            {result && panel === "debrief"
              ? <Debrief r={result} spotLabels={spotLabels} />
              : <ToolsPanel c={c} onFill={a.kind === "email" && !result ? fill : undefined} found={toolsFound} />}
          </div>
        </aside>
      </div>
      </SpotContext.Provider>

      <PhishDecisionSheet open={sheetOpen && !result} modal={!xl} onClose={() => setSheetOpen(false)} thing={thing}
        bySpot={bySpot} clears={clears} spotLabels={spotLabels} onEdit={pick} onRemoveLabel={removeLabel} onRemoveClear={s => toggleClear(s, null)}
        showAuth={a.kind === "email"} auth={auth} onAuth={setAuth} flash={flash} guide={guide} platform={c.org.mailPlatform}
        verdict={verdict} onVerdict={chooseVerdict} hasScope={hasScope} scopeOpts={scopeOpts} scope={scope} onScope={setScope}
        deep={deep} grouped={grouped} offered={offered} actions={actions} onToggleAction={toggleAction}
        askFirst={askFirst} first={first} onFirst={setFirst}
        targets={targets} targetOpts={targetOpts} onTargets={(k, v) => setTargets(t => ({ ...t, [k]: v }))} needsTarget={needsTarget}
        busy={busy} error={error} onSubmit={submit} tutorial={tutorial} />

      {picker && !result && (
        <SpotPicker picker={picker} channel={c.channel} labels={bySpot[picker.spot] ?? []} clear={clears[picker.spot] ?? []} row={rowSpots.has(picker.spot)}
          onAdd={t => addLabel(picker.spot, t)} onRemove={t => removeLabel(picker.spot, t)} onClear={r => toggleClear(picker.spot, r)} onClose={() => setPicker(null)} />
      )}

      <PhishTour open={tourOpen && !result} paused={!!picker} onFinish={() => closeTour("done")} onSkip={() => closeTour("skipped")} />
      <PhishDemoModal open={!!film} film={film ?? undefined} onClose={() => setFilm(null)} />

      {offerChip && !tourOpen && !result && (
        <div role="region" aria-label="Tour offer" className="fixed bottom-20 left-4 z-30 flex items-center gap-3 rounded-xl lg:left-[264px] border border-border-strong bg-bg-elevated px-3.5 py-2.5 shadow-2xl xl:bottom-4">
          <span className="text-[12.5px] text-slate-200">New here?</span>
          <button type="button" onClick={startTour} className="rounded-md bg-cyber-500 px-2.5 py-1 text-[12px] font-semibold text-on-accent hover:bg-cyber-400">Take the tour</button>
          <button type="button" onClick={() => { setOfferChip(false); writeTour({ status: "skipped", at: Date.now() }); setToast(TOUR_SKIPPED_TOAST); setPulse(true); }} className="text-[12px] text-slate-400 hover:text-white">No thanks</button>
        </div>
      )}
      {toast && (
        <div role="status" className="fixed bottom-20 left-1/2 z-[65] -translate-x-1/2 rounded-lg border border-border-strong bg-bg-elevated px-3.5 py-2 text-[12.5px] text-slate-100 shadow-2xl xl:bottom-6">{toast}</div>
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
    const r = picker.anchor.getBoundingClientRect(), vh = window.innerHeight;
    if (r.bottom < 0 || r.top > vh) { onClose(); return; }
    // Shared with the tour (placeNear.ts): below, above, then beside; on phones the larger side, scrolling inside.
    const { left, top, width, maxHeight } = placeNear(r, { width: 400, height: el.scrollHeight }, { width: window.innerWidth, height: vh });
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
        const hay = `${t.label} ${t.help} ${t.example} ${t.family}`.toLowerCase();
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
                <div className="text-[10.5px] leading-snug text-slate-500"><span className="font-semibold">Example: </span>{INDICATOR_TYPES[k].example}</div>
              </div>
            ); })}
          </div>
        ))}
      </div>
    </div>
  );
}

function ResultBanner({ r, onRetry, nextId, tutorial }: { r: PhishGradeResult; onRetry: () => void; nextId?: string; tutorial?: boolean }) {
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
                ? "Right verdict, but your marks do not prove it, so it counts as a guess (half the verdict points)."
                : "Right verdict, but nothing you marked as \"Checked: benign\" proves it, so it counts as a guess (half the verdict points)."}
            </div>
          )}
          <IndicatorMath r={r} />
          {r.parts.indicators < 0 && <div className="text-rose-300">Indicator marks on parts that are not indicators cost more than your indicators earned.</div>}
        </div>
      </div>
      <div className="flex gap-2">
        <button type="button" onClick={onRetry} className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-[12.5px] text-slate-200 hover:bg-white/5"><RotateCcw className="h-3.5 w-3.5" aria-hidden />Investigate again</button>
        {nextId && <Link href={`/phishing/${nextId}`} className="inline-flex items-center gap-1.5 rounded-md bg-cyber-500 px-3 py-1.5 text-[12.5px] font-semibold text-on-accent hover:bg-cyber-400">{tutorial ? "Start the first case" : "Next case"}<ArrowRight className="h-3.5 w-3.5" aria-hidden /></Link>}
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
  if (m.scale < 1) bits.push(`scaled x${m.scale} (only ${Math.round(m.precision * 100)}% of your indicator marks were on indicators)`);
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
          <p className="text-[11.5px] text-slate-400">These count in the scope part. Each one is a tool row marked with an Aftermath label.</p>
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
      {r.firstStep && (
        <section className="space-y-1.5">
          <H3>First step</H3>
          <p className="flex items-start gap-2 text-slate-300">
            {r.firstStep.right ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-label="Right first step" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-label="Not the first step" />}
            <span className="min-w-0">{r.firstStep.chosen ? <>You chose: {RESPONSE_ACTIONS[r.firstStep.chosen].label}.</> : <>No first step chosen.</>}{" "}
              <span className="text-slate-400">First here: {r.firstStep.accepted.map(a => RESPONSE_ACTIONS[a].label).join(" or ")}.</span></span>
          </p>
          <p className="text-[12px] leading-relaxed text-slate-400">{r.firstStep.explain}</p>
        </section>
      )}
      {r.skills.length > 0 && (
        <section className="space-y-1.5">
          <H3>Skills practised</H3>
          <div className="flex flex-wrap gap-1.5">{r.skills.map(sk => <span key={sk} className="rounded border border-border px-2 py-0.5 text-[11px] text-slate-300">{sk}</span>)}</div>
        </section>
      )}
    </div>
  );
}

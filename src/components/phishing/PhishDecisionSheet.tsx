"use client";
/**
 * "Decide and respond" (ONBOARDING-SPEC A1): the one place where the learner makes the final call.
 * Opened by the flow bar's Decide button. On xl it is a non-modal slide-over over the tools column,
 * with no backdrop, so the message stays visible and clickable (a part can still be marked while it
 * is open). Below xl it is a modal bottom sheet. In order: the verdict (first, so the final call is
 * never below the fold), your marks, the authentication worksheet (email), the scope (advanced and
 * expert), the response actions, and Close the case.
 */
import { useEffect, useRef, useState } from "react";
import { Flag, Loader2, Pencil, ShieldCheck, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { ACTION_WHEN, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, TARGET_KIND_LABEL, type ClearReason, type IndicatorType, type ResponseAction, type Verdict } from "@/lib/phishing/types";
import { authFieldHelp, AUTH_FIELDS, GRADING_RULES, SCOPE_KINDS, type AuthAnswer, type ScopeAnswer, type ScopeKind } from "@/lib/phishing/grade";
import { actionFitsVerdict, AUTH_MEANING, NO_LINK_HINT, plainHelp, VERDICT_DEFS, type Guidance } from "@/lib/phishing/guidance";
import { useFocusTrap } from "./a11y";

/** The "does" line, plus the "Pick this when" line where one exists (wave O), for a tooltip. */
const actionHelp = (k: ResponseAction) => ACTION_WHEN[k] ? `${RESPONSE_ACTIONS[k].does} ${ACTION_WHEN[k]}` : RESPONSE_ACTIONS[k].does;

export const SHEET_ID = "phish-decide-sheet";
/** The label picker: a dialog of its own that may open on top of the sheet. */
export const PICKER_SEL = '[role="dialog"][aria-label="Label this part"]';
const VERDICTS: { v: Verdict; label: string; help: string }[] = (["malicious", "spam", "legitimate"] as const).map(v => ({ v, label: VERDICT_DEFS[v].label, help: VERDICT_DEFS[v].def }));
const H3 = ({ children }: { children: React.ReactNode }) => <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">{children}</h3>;

export interface DecisionSheetProps {
  open: boolean;
  modal: boolean;
  onClose: () => void;
  thing: string;
  // marks
  bySpot: Record<string, IndicatorType[]>;
  clears: Record<string, ClearReason[]>;
  spotLabels: Record<string, string>;
  onEdit: (spot: string, label: string, anchor: HTMLElement) => void;
  onRemoveLabel: (spot: string, t: IndicatorType) => void;
  onRemoveClear: (spot: string) => void;
  // worksheet
  showAuth: boolean;
  auth: AuthAnswer;
  onAuth: (v: AuthAnswer) => void;
  flash: string | null;
  guide: Guidance;
  platform: string;
  // verdict, scope, actions
  verdict: Verdict | null;
  onVerdict: (v: Verdict) => void;
  hasScope: boolean;
  scopeOpts: Record<ScopeKind, string[]>;
  scope: ScopeAnswer;
  onScope: (v: ScopeAnswer) => void;
  deep: boolean;
  grouped: { group: string; actions: ResponseAction[] }[] | null;
  offered: ResponseAction[];
  actions: ResponseAction[];
  onToggleAction: (k: ResponseAction, on: boolean) => void;
  targets: Partial<Record<ResponseAction, string[]>>;
  targetOpts: Record<keyof typeof TARGET_KIND_LABEL, string[]>;
  onTargets: (k: ResponseAction, v: string[]) => void;
  needsTarget: ResponseAction[];
  /** R7: at expert, the learner says which chosen action comes first. */
  askFirst: boolean;
  first: ResponseAction | null;
  onFirst: (k: ResponseAction | null) => void;
  // submit
  busy: boolean;
  error: string | null;
  onSubmit: () => void;
  tutorial: boolean;
}

export function PhishDecisionSheet(p: DecisionSheetProps) {
  const ref = useRef<HTMLDivElement>(null);
  const headRef = useRef<HTMLHeadingElement>(null);
  useFocusTrap(ref, p.open && p.modal, PICKER_SEL);
  // Focus moves to the heading on open.
  useEffect(() => { if (p.open) headRef.current?.focus({ preventScroll: true }); }, [p.open]);
  const { onClose, open } = p;
  useEffect(() => {
    if (!open) return;
    const esc = (e: KeyboardEvent) => {
      // The label picker (a dialog of its own) closes first.
      if (e.key !== "Escape" || document.querySelector(PICKER_SEL) || document.querySelector("[data-phish-tour]")) return;
      onClose();
    };
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [open, onClose]);
  // On xl the sheet starts under the flow bar, wherever the bar is (pinned or not yet).
  const [top, setTop] = useState(128);
  useEffect(() => {
    if (!open || p.modal) return;
    const f = () => { const b = document.querySelector("[data-flowbar]")?.getBoundingClientRect(); setTop(Math.max(128, Math.round((b?.bottom ?? 116) + 12))); };
    f();
    window.addEventListener("scroll", f, { passive: true }); window.addEventListener("resize", f);
    return () => { window.removeEventListener("scroll", f); window.removeEventListener("resize", f); };
  }, [open, p.modal]);
  if (!p.open) return null;
  const flagged = Object.keys(p.bySpot), cleared = Object.keys(p.clears);
  // Only the actions that fit the verdict the learner chose (guidance.ts), none before a verdict.
  const fits = (k: ResponseAction) => !!p.verdict && actionFitsVerdict(k, p.verdict);
  const groups = p.grouped?.map(g => ({ group: g.group, actions: g.actions.filter(fits) })).filter(g => g.actions.length) ?? null;
  const flat = p.offered.filter(fits);

  return (
    <>
      {p.modal && <div aria-hidden className="fixed inset-0 z-[45] bg-black/55 phish-fade-in" onClick={p.onClose} />}
      <div ref={ref} id={SHEET_ID} role="dialog" aria-modal={p.modal} aria-labelledby="phish-decide-title" style={p.modal ? undefined : { top }}
        className={cn("fixed z-[45] flex flex-col border border-border-strong bg-bg-panel shadow-2xl",
          p.modal
            ? "inset-x-0 bottom-0 max-h-[92vh] rounded-t-2xl pb-[env(safe-area-inset-bottom)] phish-sheet-up"
            : "bottom-4 right-4 w-[480px] rounded-xl phish-sheet-in")}>
        {p.modal && <div aria-hidden className="mx-auto mt-2 h-1 w-10 rounded-full bg-slate-600" />}
        <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
          <h2 id="phish-decide-title" ref={headRef} tabIndex={-1} className="text-[15px] font-semibold text-white outline-none">Decide and respond</h2>
          <button type="button" onClick={p.onClose} aria-label="Hide this panel" className="rounded-md p-1.5 text-slate-400 hover:bg-white/5 hover:text-white"><X className="h-4 w-4" /></button>
        </div>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-4 py-4">
          <section className="space-y-2">
            <H3>Verdict</H3>
            <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="Verdict">
              {VERDICTS.map(v => (
                <button key={v.v} type="button" role="radio" aria-checked={p.verdict === v.v} onClick={() => p.onVerdict(v.v)} title={v.help}
                  className={cn("rounded-lg border px-2 py-2.5 text-[12.5px] font-semibold transition-colors",
                    p.verdict === v.v ? (v.v === "malicious" ? "border-rose-500 bg-rose-500/15 text-rose-200" : v.v === "spam" ? "border-amber-500 bg-amber-500/15 text-amber-200" : "border-emerald-500 bg-emerald-500/15 text-emerald-200")
                      : "border-border bg-bg/60 text-slate-300 hover:border-border-strong")}>
                  {v.label}
                </button>
              ))}
            </div>
            <dl className="space-y-1 text-[11px] leading-snug text-slate-400">
              {/* Once a verdict is chosen, only its definition stays. */}
              {VERDICTS.filter(v => !p.verdict || p.verdict === v.v).map(v => (
                <div key={v.v} className={cn(p.verdict === v.v && "text-slate-200")}><dt className="inline font-semibold">{v.label}: </dt><dd className="inline">{v.help}</dd></div>
              ))}
            </dl>
            {plainHelp(p.guide) && p.showAuth && <p className="text-[11px] leading-snug text-slate-400">{NO_LINK_HINT}</p>}
          </section>

          <section className="space-y-2" aria-labelledby="phish-marks-h">
            <h3 id="phish-marks-h" className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Your marks</h3>
            <ScoringRules deep={p.deep} />
            {flagged.length + cleared.length === 0 ? (
              <p className="rounded-lg border border-dashed border-border px-3 py-3 text-center text-[12.5px] text-slate-400">Nothing marked yet. Click any part of the {p.thing} to mark it.</p>
            ) : (
              <ul className="space-y-1.5">
                {flagged.map(spot => (
                  <li key={spot} className="rounded-lg border border-border bg-bg/60 px-2.5 py-2">
                    <div className="flex items-start gap-2">
                      <Flag className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden />
                      <div className="min-w-0 flex-1 truncate text-[12px] text-slate-300" title={p.spotLabels[spot]}>{p.spotLabels[spot] ?? spot}</div>
                      <button type="button" aria-label="Edit labels" onClick={e => p.onEdit(spot, p.spotLabels[spot] ?? spot, e.currentTarget)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><Pencil className="h-3.5 w-3.5" /></button>
                    </div>
                    <ul className="mt-1.5 flex flex-wrap gap-1 pl-5">
                      {p.bySpot[spot].map(t => (
                        <li key={t} className="inline-flex max-w-full items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 py-0.5 pl-2 pr-0.5 text-[11.5px] text-amber-100">
                          <span className="truncate" title={INDICATOR_TYPES[t].label}>{INDICATOR_TYPES[t].label}</span>
                          <button type="button" aria-label={`Remove label ${INDICATOR_TYPES[t].label}`} onClick={() => p.onRemoveLabel(spot, t)} className="rounded p-0.5 text-amber-200/70 hover:bg-white/10 hover:text-white"><X className="h-3 w-3" /></button>
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
                {cleared.map(spot => (
                  <li key={spot} className="flex items-start gap-2 rounded-lg border border-border bg-bg/60 px-2.5 py-2">
                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[12px] text-slate-300" title={p.spotLabels[spot]}>{p.spotLabels[spot] ?? spot}</div>
                      {p.clears[spot].map(r => <div key={r} className="text-[11.5px] text-sky-200">Checked: benign. {CLEAR_REASONS[r].label}</div>)}
                    </div>
                    <button type="button" aria-label="Edit" onClick={e => p.onEdit(spot, p.spotLabels[spot] ?? spot, e.currentTarget)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><Pencil className="h-3.5 w-3.5" /></button>
                    <button type="button" aria-label="Remove mark" onClick={() => p.onRemoveClear(spot)} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-rose-300"><X className="h-3.5 w-3.5" /></button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {p.showAuth && <AuthWorksheet value={p.auth} onChange={p.onAuth} flash={p.flash} guide={p.guide} platform={p.platform} />}

          {p.hasScope && (p.verdict === "spam" || p.verdict === "legitimate"
            ? <section className="space-y-1"><H3>Scope</H3><p className="text-[11.5px] text-slate-400">Nothing to scope for a message that is not an attack.</p></section>
            : <ScopeStep opts={p.scopeOpts} value={p.scope} onChange={p.onScope} guide={p.guide} light={!p.deep} />)}

          <section className="space-y-2">
            <H3>Response actions</H3>
            {!p.verdict ? <p className="rounded-lg border border-dashed border-border px-3 py-3 text-center text-[12.5px] text-slate-400">Choose a verdict first. The actions that fit it appear here.</p> : <>
            {p.deep ? <p className="text-[11.5px] leading-relaxed text-slate-400">For an action with a target, choose what it is aimed at.</p>
              : <p className="text-[11.5px] leading-relaxed text-slate-400">No targets at this level: each action is aimed at what this case&apos;s evidence points to.</p>}
            <div className="space-y-1">
              {groups ? groups.map(g => (
                <div key={g.group} className="space-y-0.5 pb-1">
                  <div className="px-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">{g.group}</div>
                  {g.actions.map(k => (
                    <label key={k} className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                      <input type="checkbox" className="mt-0.5 accent-cyan-500" checked={p.actions.includes(k)} onChange={e => p.onToggleAction(k, e.target.checked)} />
                      {/* What an action does shows once it is ticked (and on hover), so the list stays short. */}
                      <span className="min-w-0 flex-1" title={actionHelp(k)}>{RESPONSE_ACTIONS[k].label}
                        {p.guide !== "none" && p.actions.includes(k) && <span className="block text-[11px] leading-snug text-slate-500">{RESPONSE_ACTIONS[k].does}</span>}
                        {p.guide !== "none" && p.actions.includes(k) && ACTION_WHEN[k] && <span className="block text-[11px] leading-snug text-cyan-200/70">{ACTION_WHEN[k]}</span>}
                      </span>
                    </label>
                  ))}
                </div>
              )) : flat.map(k => {
                const on = p.actions.includes(k);
                const kinds = p.deep ? actionTargets(k) : [];
                return (
                  <div key={k}>
                    <label className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                      <input type="checkbox" className="mt-0.5 accent-cyan-500" checked={on} onChange={e => p.onToggleAction(k, e.target.checked)} />
                      <span className="min-w-0 flex-1" title={actionHelp(k)}>{RESPONSE_ACTIONS[k].label}
                        {p.guide === "short" && on && <span className="block text-[11px] leading-snug text-slate-500">{RESPONSE_ACTIONS[k].does}</span>}
                        {p.guide === "short" && on && ACTION_WHEN[k] && <span className="block text-[11px] leading-snug text-cyan-200/70">{ACTION_WHEN[k]}</span>}
                      </span>
                      {p.needsTarget.includes(k) && <span className="shrink-0 text-[11px] font-medium text-amber-300">Choose a target</span>}
                    </label>
                    {on && kinds.length > 0 && <TargetPicker kinds={kinds} opts={p.targetOpts} value={p.targets[k] ?? []} onChange={v => p.onTargets(k, v)} />}
                  </div>
                );
              })}
            </div>
            </>}
          </section>

          {p.askFirst && p.verdict === "malicious" && p.actions.length > 1 && (
            <section className="space-y-2" aria-labelledby="phish-first-h">
              <h3 id="phish-first-h" className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">First step</h3>
              <p className="text-[11.5px] leading-relaxed text-slate-400">Which of your actions do you take first?</p>
              <div role="radiogroup" aria-labelledby="phish-first-h" className="space-y-0.5">
                {p.actions.map(k => (
                  <label key={k} className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1 text-[12.5px] text-slate-200 hover:bg-white/5">
                    <input type="radio" name="phish-first" className="mt-0.5 accent-cyan-500" checked={p.first === k} onChange={() => p.onFirst(k)} />
                    <span className="min-w-0 flex-1">{RESPONSE_ACTIONS[k].label}</span>
                  </label>
                ))}
              </div>
            </section>
          )}
        </div>
        <div className="space-y-1.5 border-t border-border bg-bg-panel px-4 py-3">
          {p.error && <p role="alert" className="text-[12.5px] text-rose-300">{p.error}</p>}
          {p.needsTarget.length > 0 && <p className="text-[11.5px] text-amber-300">Choose a target for: {p.needsTarget.map(k => RESPONSE_ACTIONS[k].label).join(", ")}.</p>}
          <button type="button" disabled={!p.verdict || p.busy || p.needsTarget.length > 0} onClick={p.onSubmit}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-500 py-2.5 text-[13.5px] font-semibold text-on-accent hover:bg-cyber-400 disabled:cursor-not-allowed disabled:opacity-50">
            {p.busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}Close the case
          </button>
          {!p.verdict ? <p className="text-center text-[11.5px] text-slate-500">Choose a verdict to close the case.</p>
            : <p className="text-center text-[11.5px] text-slate-500">{p.tutorial ? "Practice case: not saved, no XP." : "Your first attempt sets your score and XP."}</p>}
        </div>
      </div>
    </>
  );
}

/** R4 playtest wave B: the grading rules in plain words, folded by default. */
function ScoringRules({ deep }: { deep: boolean }) {
  const [open, setOpen] = useState(false);
  const rules = GRADING_RULES.filter((_, i) => (deep ? i !== 3 : i !== 4));
  return (
    <div className="rounded-lg border border-border/70 bg-white/[0.02]">
      <button type="button" aria-expanded={open} onClick={() => setOpen(o => !o)}
        className="flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11.5px] font-medium text-slate-300 hover:text-white">
        How marks and actions are scored<span aria-hidden className="text-slate-500">{open ? "Hide" : "Show"}</span>
      </button>
      {open && <ul className="list-disc space-y-1 border-t border-border/70 py-2 pl-6 pr-2.5 text-[11px] leading-snug text-slate-400">{rules.map(r => <li key={r}>{r}</li>)}</ul>}
    </div>
  );
}

/** Email only: prove SPF, DKIM and DMARC from the identifiers (graded field by field). */
export function AuthWorksheet({ value, onChange, flash, guide, platform }: { value: AuthAnswer; onChange: (v: AuthAnswer) => void; flash?: string | null; guide: Guidance; platform: string }) {
  const set = (k: keyof AuthAnswer, v: unknown) => onChange({ ...value, [k]: v === "" ? undefined : v });
  const filled = AUTH_FIELDS.filter(f => value[f.key] !== undefined && value[f.key] !== "").length;
  // The help of one field at a time: the one being worked on, else the first one still empty.
  const [active, setActive] = useState<string | null>(null);
  const [meaningOpen, setMeaningOpen] = useState(false);
  const shown = active ?? AUTH_FIELDS.find(f => value[f.key] === undefined || value[f.key] === "")?.key ?? null;
  return (
    <section className="space-y-2">
      <div className="flex items-baseline justify-between">
        <H3>Authentication worksheet</H3>
        <span className="text-[11px] tabular-nums text-slate-500">{filled}/{AUTH_FIELDS.length}</span>
      </div>
      {guide !== "none" && <p className="text-[11.5px] leading-relaxed text-slate-400">{guide === "full" || guide === "medium"
        ? "Hide this panel to use the tools: a dotted value you click in Headers is copied here. Prove each control with DNS query and Verify signatures, then compare our gateway's stamp with what you found."
        : "Identifiers from Headers; prove them with DNS query and Verify signatures. Hide this panel to reach the tools."}</p>}
      {plainHelp(guide) && (
        <div className="rounded-md border border-border/70 bg-white/[0.02]">
          <button type="button" aria-expanded={meaningOpen} onClick={() => setMeaningOpen(o => !o)}
            className="flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11.5px] font-medium text-slate-300 hover:text-white">
            What the results mean for your verdict<span aria-hidden className="text-slate-500">{meaningOpen ? "Hide" : "Show"}</span>
          </button>
          {meaningOpen && <ul className="space-y-0.5 border-t border-border/70 px-2.5 py-1.5 text-[11px] leading-snug text-slate-400">
            {AUTH_MEANING.map(m => <li key={m}>{m}</li>)}
          </ul>}
        </div>
      )}
      <div className="space-y-2.5 rounded-lg border border-border bg-bg/60 p-3">
        {AUTH_FIELDS.map(f => {
          const id = `auth-${f.key}`;
          const v = value[f.key];
          const help = authFieldHelp(f, guide, platform);
          return (
            <div key={f.key} onFocusCapture={() => setActive(f.key)} onPointerDown={() => setActive(f.key)}
              className={cn("space-y-1 rounded-md transition-colors", flash === f.key && "bg-cyber-500/10 ring-1 ring-cyber-500/50")}>
              <label htmlFor={id} className="block text-[11.5px] font-medium text-slate-200">{f.label}</label>
              {help && <p id={`${id}-help`} className={cn("text-[10.5px] leading-snug text-slate-500", shown !== f.key && "hidden")}>{help}</p>}
              {/* R6 playtest: at beginner, what each answer means for the verdict. */}
              {guide === "full" && shown === f.key && <p className="text-[10.5px] leading-snug text-cyber-200/80">{f.means}</p>}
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
export function ScopeStep({ opts, value, onChange, guide, light = false }: { opts: Record<ScopeKind, string[]>; value: ScopeAnswer; onChange: (v: ScopeAnswer) => void; guide: Guidance; light?: boolean }) {
  return (
    <section className="space-y-2">
      <H3>Scope</H3>
      <p className="text-[11.5px] leading-relaxed text-slate-400">Select only what the tool rows show. Leave a group empty when nothing in it is affected.</p>
      {light ? <p className="text-[11.5px] leading-relaxed text-slate-400">Which of the organisation&apos;s accounts gave something away or were used by someone else? Leave it empty when none was.</p>
      : <p className="text-[11.5px] leading-relaxed text-slate-400">What the attacker did after the click also counts here: mark those tool rows (a reused session, a new mailbox rule, a payee change, a payload that ran, a second victim) with an Aftermath label. Hide this panel to reach the tools.</p>}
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
export function TargetPicker({ kinds, opts, value, onChange }: { kinds: readonly (keyof typeof TARGET_KIND_LABEL)[]; opts: Record<keyof typeof TARGET_KIND_LABEL, string[]>; value: string[]; onChange: (v: string[]) => void }) {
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

"use client";
/**
 * The guided tour (ONBOARDING-SPEC C): six coach marks over the real page, built in-house. A spotlight
 * over the anchor, a card beside it (a bottom sheet on phones), Skip / Back / Next, Esc to skip, arrow
 * keys, a focus trap, the rest of the page inert, reduced motion respected. It describes the interface
 * only and never names an indicator. Step 2 is live: the message stays clickable, and if a part is
 * opened the tour waits until its label picker closes, then continues at step 3.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Flag, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";
import { placeNear } from "@/lib/phishing/placeNear";
import { TOUR_REPLAY_NOTE, TOUR_STEPS, type TourAnchor } from "@/lib/phishing/tour";
import { inertOutside, prefersReducedMotion, useFocusTrap, useMediaQuery } from "./a11y";

const PAD = 6;

/** The visible element for an anchor (the bar exists twice: xl and the mobile strip). */
function findAnchor(a: TourAnchor): HTMLElement | null {
  const all = [...document.querySelectorAll<HTMLElement>(`[data-tour="${a}"]`)].filter(el => el.getClientRects().length > 0);
  if (all.length) return all[0];
  if (a === "stepbar") return document.querySelector<HTMLElement>("[data-flowbar-mobile]");
  return null;
}

export function PhishTour({ open, paused, onFinish, onSkip, onStepChange }: {
  open: boolean;
  /** True while the label picker is open (during the live step 2): the tour hides and waits. */
  paused: boolean;
  onFinish: () => void;
  onSkip: () => void;
  onStepChange?: (i: number) => void;
}) {
  const [i, setI] = useState(0);
  const [rect, setRect] = useState<DOMRect | null>(null);
  const [pos, setPos] = useState<{ left: number; top: number; width: number } | null>(null);
  const card = useRef<HTMLDivElement>(null);
  const head = useRef<HTMLHeadingElement>(null);
  const phone = !useMediaQuery("(min-width: 768px)");
  const wasPaused = useRef(false);
  const step = TOUR_STEPS[i];
  const last = i === TOUR_STEPS.length - 1;
  useFocusTrap(card, open && !paused);

  useEffect(() => { if (open) setI(0); }, [open]);
  useEffect(() => { if (open) onStepChange?.(i); }, [open, i, onStepChange]);
  // The live step: a part opened during step 2 continues the tour at step 3 once its picker closes.
  useEffect(() => {
    if (paused) { wasPaused.current = true; return; }
    if (wasPaused.current && i === 1) setI(2);
    wasPaused.current = false;
  }, [paused, i]);

  const measure = useCallback(() => {
    if (!open || paused) return;
    const el = findAnchor(step.anchor);
    const r = el?.getBoundingClientRect() ?? null;
    setRect(r);
    const box = card.current;
    if (!box) return;
    const vw = window.innerWidth, vh = window.innerHeight;
    if (phone || !r) { setPos({ left: 16, top: vh - box.offsetHeight - 16 - (phone ? 64 : 0), width: vw - 32 }); return; }
    // A tall anchor (the whole message): put the card beside it, inside the viewport.
    const clipped = { top: Math.max(r.top, 72), bottom: Math.min(r.bottom, vh - 8), left: r.left, right: r.right };
    const pl = placeNear(clipped, { width: 340, height: box.offsetHeight }, { width: vw, height: vh }, PAD + 8);
    pl.top = Math.max(pl.top, 72);
    setPos({ left: pl.left, top: pl.top, width: pl.width });
  }, [open, paused, step, phone]);

  // Each step: bring the anchor into view, then measure.
  useEffect(() => {
    if (!open || paused) return;
    const el = findAnchor(step.anchor);
    const reduce = prefersReducedMotion();
    if (el) {
      const r = el.getBoundingClientRect();
      const fits = r.height < window.innerHeight * (phone ? 0.4 : 0.8);
      if (r.top < 70 || r.bottom > window.innerHeight - (phone ? 200 : 20)) el.scrollIntoView({ block: fits ? (phone ? "start" : "center") : "start", behavior: reduce ? "auto" : "smooth" });
    }
    const t1 = setTimeout(measure, reduce ? 0 : 380);
    head.current?.focus({ preventScroll: true });
    return () => clearTimeout(t1);
  }, [open, paused, i, step, measure, phone]);
  useLayoutEffect(() => { measure(); }, [measure]);
  useEffect(() => {
    if (!open) return;
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);
    return () => { window.removeEventListener("resize", measure); window.removeEventListener("scroll", measure, true); };
  }, [open, measure]);

  // Everything but the card is inert; on the live step the message stays active too.
  useEffect(() => {
    if (!open || paused) return;
    const keep: (Element | null)[] = [card.current];
    if (i === 1) keep.push(findAnchor("artifact"));
    return inertOutside(keep);
  }, [open, paused, i]);

  // Focus returns to where it was when the tour closes.
  useEffect(() => {
    if (!open) return;
    const before = document.activeElement as HTMLElement | null;
    return () => {
      const back = before && before.isConnected && before !== document.body ? before : document.querySelector<HTMLElement>("[data-how-it-works]");
      back?.focus?.({ preventScroll: true });
    };
  }, [open]);

  const next = useCallback(() => (last ? onFinish() : setI(n => n + 1)), [last, onFinish]);
  const back = useCallback(() => setI(n => Math.max(0, n - 1)), []);
  useEffect(() => {
    if (!open || paused) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); onSkip(); }
      else if (e.key === "ArrowRight") { e.preventDefault(); next(); }
      else if (e.key === "ArrowLeft") { e.preventDefault(); back(); }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [open, paused, next, back, onSkip]);

  if (!open || typeof document === "undefined") return null;
  const hidden = paused;
  const live = i === 1;
  return createPortal(
    <div data-phish-tour className={cn(hidden && "hidden")}>
      {rect && (
        <div aria-hidden className="phish-spotlight pointer-events-none fixed z-[60] rounded-xl ring-1 ring-cyan-400/50"
          style={{ left: rect.left - PAD, top: rect.top - PAD, width: rect.width + PAD * 2, height: rect.height + PAD * 2, boxShadow: "0 0 0 9999px rgba(7,10,16,0.62)" }} />
      )}
      {!rect && <div aria-hidden className="pointer-events-none fixed inset-0 z-[60] bg-[rgba(7,10,16,0.62)]" />}
      {/* Clicks outside the spotlight do nothing, except on the live step where the message is open. */}
      {!live && <div aria-hidden className="fixed inset-0 z-[60]" />}
      <div ref={card} role="dialog" aria-modal="true" aria-labelledby="phish-tour-title" aria-describedby="phish-tour-body"
        style={pos ? { left: pos.left, top: pos.top, width: phone ? pos.width : 340 } : { left: -9999, top: 0, width: 340 }}
        className="fixed z-[61] rounded-xl border border-border-strong bg-bg-elevated p-4 shadow-2xl">
        <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-cyber-300">{i + 1} of {TOUR_STEPS.length}</div>
        <h2 id="phish-tour-title" ref={head} tabIndex={-1} className="mt-1 text-[15px] font-semibold text-white outline-none">{step.title}</h2>
        <p id="phish-tour-body" className="mt-1 max-w-[46ch] text-[13px] leading-relaxed text-slate-300">{step.body}</p>
        {step.illustration === "label" && (
          <div aria-hidden className="mt-3 rounded-lg border border-border bg-bg p-2">
            <div className="grid grid-cols-2 gap-1 rounded-md bg-bg-panel/60 p-1 text-[11px] font-semibold">
              <span className="inline-flex items-center justify-center gap-1 rounded bg-bg-panel py-1 text-white"><Flag className="h-3 w-3 text-amber-400" />Indicator</span>
              <span className="inline-flex items-center justify-center gap-1 py-1 text-slate-400"><ShieldCheck className="h-3 w-3 text-sky-400" />Checked: benign</span>
            </div>
            <div className="mt-1.5 rounded border border-border px-2 py-1 text-[11px] text-slate-500">Search labels...</div>
            <div className="mt-1 space-y-1">
              <div className="h-2 w-3/4 rounded bg-white/10" /><div className="h-2 w-1/2 rounded bg-white/10" />
            </div>
          </div>
        )}
        {(i === 0 || last) && <p className="mt-2 text-[11px] text-slate-500">{TOUR_REPLAY_NOTE}</p>}
        <div className="mt-3 flex items-center gap-2">
          <button type="button" onClick={onSkip} className="min-h-[36px] rounded-md px-1 text-[12.5px] text-slate-400 hover:text-white">Skip tour</button>
          <span className="ml-auto" />
          {i > 0 && <button type="button" onClick={back} className="min-h-[36px] rounded-md border border-border px-3 text-[12.5px] text-slate-200 hover:bg-white/5">Back</button>}
          <button type="button" onClick={next} className="min-h-[36px] rounded-md bg-cyber-500 px-3.5 text-[12.5px] font-semibold text-on-accent hover:bg-cyber-400">{last ? "Got it" : "Next"}</button>
        </div>
        <span className="sr-only" aria-live="polite">Step {i + 1} of {TOUR_STEPS.length}: {step.title}</span>
      </div>
    </div>,
    document.body,
  );
}

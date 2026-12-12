"use client";
/**
 * The demo film in a modal player (ONBOARDING-SPEC D3): user started, never autoplayed or looped,
 * captions on by default, Esc closes and focus returns to the opener.
 */
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { DEMO_FILM } from "@/lib/phishing/tour";
import { useFocusTrap } from "./a11y";

export function PhishDemoModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const opener = useRef<Element | null>(null);
  const [failed, setFailed] = useState(false);
  useFocusTrap(ref, open);
  useEffect(() => {
    if (!open) return;
    opener.current = document.activeElement;
    ref.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus();
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("keydown", esc); (opener.current as HTMLElement | null)?.focus?.(); };
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/70 p-3 phish-fade-in" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={ref} role="dialog" aria-modal="true" aria-labelledby="phish-demo-title" className="w-full max-w-[960px] overflow-hidden rounded-xl border border-border-strong bg-bg-elevated shadow-2xl">
        <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2.5">
          <h2 id="phish-demo-title" className="text-[14px] font-semibold text-white">How an investigation works</h2>
          <button type="button" data-autofocus onClick={onClose} aria-label="Close the demo" className="rounded-md p-1.5 text-slate-400 hover:bg-white/5 hover:text-white"><X className="h-4 w-4" /></button>
        </div>
        {failed ? (
          <p className="px-4 py-10 text-center text-[13px] text-slate-400">The demo could not be loaded. Open any case, choose How it works, then Take the tour.</p>
        ) : (
          <video className="block aspect-video w-full bg-black" controls playsInline preload="metadata" poster={DEMO_FILM.poster} onError={() => setFailed(true)}>
            <source src={DEMO_FILM.src} type="video/mp4" onError={() => setFailed(true)} />
            <track kind="captions" srcLang="en" label="English" src={DEMO_FILM.captions} default />
          </video>
        )}
      </div>
    </div>,
    document.body,
  );
}

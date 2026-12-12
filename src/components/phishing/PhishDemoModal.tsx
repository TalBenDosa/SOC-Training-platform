"use client";
/**
 * A narrated film (the demo by default) in a modal player, for replays (ONBOARDING-SPEC D3): user
 * started, never autoplayed or looped, captions available, Esc closes and focus returns to the opener.
 */
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { DEMO_FILM, type PhishFilm } from "@/lib/phishing/tour";
import { useFocusTrap } from "./a11y";

export function PhishDemoModal({ open, onClose, film = DEMO_FILM }: { open: boolean; onClose: () => void; film?: PhishFilm }) {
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
          <h2 id="phish-demo-title" className="text-[14px] font-semibold text-white">{film.title}</h2>
          <button type="button" data-autofocus onClick={onClose} aria-label="Close the film" className="rounded-md p-1.5 text-slate-400 hover:bg-white/5 hover:text-white"><X className="h-4 w-4" /></button>
        </div>
        {failed ? (
          <p className="px-4 py-10 text-center text-[13px] text-slate-400">The film could not be loaded. Open any case, choose How it works, then Take the tour.</p>
        ) : (
          <video className="block aspect-video w-full bg-black" controls playsInline preload="metadata" poster={film.poster} onError={() => setFailed(true)}>
            <source src={film.src} type="video/mp4" onError={() => setFailed(true)} />
            <track kind="captions" srcLang="en" label="English" src={film.captions} />
          </video>
        )}
      </div>
    </div>,
    document.body,
  );
}

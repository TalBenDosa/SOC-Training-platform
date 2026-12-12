"use client";
/**
 * The mandatory intro for /phishing (Tal 2026-12-12): before any case, the learner watches the
 * welcome film and then the demo of a full investigation, each to the end. Seeking forward past
 * what was watched is pulled back; pausing, rewinding and captions are free. A film that cannot
 * load never traps anyone: its Continue unlocks. Done is kept per device (tour.ts, readIntro).
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { ArrowLeft, Check, GraduationCap, Lock, PlayCircle } from "lucide-react";
import { cn } from "@/lib/utils";
import { INTRO_FILMS, INTRO_SEEK_SLACK, introDone, readIntro, writeIntro, type IntroState } from "@/lib/phishing/tour";
import { PHISH_TUTORIAL_ID } from "@/lib/phishing/tutorial";
import { useFocusTrap } from "./a11y";

type Phase = "checking" | "open" | "closed";

export function PhishIntroGate() {
  const router = useRouter();
  const path = usePathname();
  const [phase, setPhase] = useState<Phase>("checking");
  const [state, setState] = useState<IntroState>({});
  const [step, setStep] = useState(0);
  const [ended, setEnded] = useState(false);
  const [failed, setFailed] = useState(false);
  const [progress, setProgress] = useState(0);
  const video = useRef<HTMLVideoElement>(null);
  const watched = useRef(0);
  const box = useRef<HTMLDivElement>(null);
  const done = step >= INTRO_FILMS.length;
  const film = INTRO_FILMS[Math.min(step, INTRO_FILMS.length - 1)];
  useFocusTrap(box, phase === "open");

  // Read the flag in an effect (no hydration mismatch). Until then the page sits under a blank cover.
  useEffect(() => {
    const s = readIntro();
    setState(s);
    if (introDone(s)) { setPhase("closed"); return; }
    setStep(INTRO_FILMS.findIndex(f => typeof s[f.id] !== "number"));
    setPhase("open");
  }, []);

  // A new film: nothing watched yet.
  useEffect(() => { watched.current = 0; setEnded(false); setFailed(false); setProgress(0); }, [step]);

  // Keep the page under the cover from scrolling.
  useEffect(() => {
    if (phase === "closed") return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { document.body.style.overflow = prev; };
  }, [phase]);

  useEffect(() => { if (phase === "open") box.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus(); }, [phase, step]);

  const onTime = useCallback(() => {
    const v = video.current;
    if (!v) return;
    if (v.currentTime > watched.current && v.currentTime - watched.current < INTRO_SEEK_SLACK) watched.current = v.currentTime;
    if (v.duration) setProgress(Math.min(1, watched.current / v.duration));
  }, []);
  const onSeek = useCallback(() => {
    const v = video.current;
    if (v && !ended && v.currentTime > watched.current + INTRO_SEEK_SLACK) v.currentTime = watched.current;
  }, [ended]);
  const onEnded = useCallback(() => {
    setEnded(true); setProgress(1);
    const s = { ...state, [film.id]: Date.now() };
    setState(s); writeIntro({ [film.id]: s[film.id] });
  }, [film.id, state]);

  const next = () => setStep(n => n + 1);
  // Navigate first, then lift the cover: closing first unmounts the link before it navigates.
  const toPractice = () => { router.push(`/phishing/${PHISH_TUTORIAL_ID}?tour=1`); setPhase("closed"); };
  const toCases = () => { setPhase("closed"); if (path !== "/phishing") router.push("/phishing"); };
  const leave = () => { if (window.history.length > 1) router.back(); else router.push("/"); };

  if (phase === "closed") return null;
  if (phase === "checking") return <div className="fixed inset-0 z-[80] bg-bg" aria-hidden />;

  const canGo = ended || failed;
  return (
    <div className="fixed inset-0 z-[80] overflow-y-auto bg-bg/95 backdrop-blur-sm phish-fade-in">
      <div ref={box} role="dialog" aria-modal="true" aria-labelledby="phish-intro-title" className="mx-auto flex min-h-full w-full max-w-[1000px] flex-col justify-center gap-4 px-4 py-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-cyber-300">Before your first case</p>
            <h2 id="phish-intro-title" className="mt-1 text-[22px] font-semibold text-white">{done ? "You are ready" : film.title}</h2>
          </div>
          <ol className="flex items-center gap-2" aria-label="Intro progress">
            {INTRO_FILMS.map((f, i) => {
              const seen = typeof state[f.id] === "number";
              const here = !done && i === step;
              return (
                <li key={f.id} aria-current={here ? "step" : undefined}
                  className={cn("inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px]",
                    seen ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200" : here ? "border-cyber-400/60 bg-cyber-400/10 text-white" : "border-border text-slate-400")}>
                  {seen ? <Check className="h-3.5 w-3.5" aria-hidden /> : <span className="font-semibold">{i + 1}</span>}
                  {f.id === "welcome" ? "Welcome" : "Demo"}
                  <span className="sr-only">{seen ? " (watched)" : here ? " (now)" : " (next)"}</span>
                </li>
              );
            })}
          </ol>
        </div>

        {done ? (
          <div className="rounded-2xl border border-border-strong bg-bg-elevated p-6 sm:p-8">
            <p className="max-w-[60ch] text-[15px] leading-relaxed text-slate-300">
              Start with the practice case. The tour walks you through every step, and the case does not count toward your progress.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <button type="button" onClick={toPractice} data-autofocus
                className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-[14px] font-semibold text-slate-950 hover:bg-cyan-400">
                <GraduationCap className="h-4 w-4" aria-hidden />Start the practice case
              </button>
              <button type="button" onClick={toCases} className="inline-flex items-center gap-2 rounded-lg border border-border px-4 py-2.5 text-[14px] font-medium text-slate-200 hover:bg-white/5">
                Go to the cases
              </button>
            </div>
            <p className="mt-5 text-[12.5px] text-slate-500">You can watch both films again any time from How it works.</p>
          </div>
        ) : (
          <>
            <div className="overflow-hidden rounded-2xl border border-border-strong bg-black shadow-2xl">
              {failed ? (
                <p className="aspect-video flex items-center justify-center px-6 text-center text-[13px] text-slate-400">This film could not be loaded. You can continue without it and watch it later from How it works.</p>
              ) : (
                <video key={film.id} ref={video} className="block aspect-video w-full bg-black" controls playsInline preload="auto" poster={film.poster}
                  controlsList="nodownload noplaybackrate" disablePictureInPicture
                  onTimeUpdate={onTime} onSeeking={onSeek} onEnded={onEnded} onError={() => setFailed(true)}>
                  <source src={film.src} type="video/mp4" onError={() => setFailed(true)} />
                  <track kind="captions" srcLang="en" label="English" src={film.captions} />
                </video>
              )}
              <div className="h-1 bg-white/5" aria-hidden><div className="h-full bg-cyan-400 transition-[width] duration-300" style={{ width: `${Math.round(progress * 100)}%` }} /></div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <button type="button" onClick={leave} className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-2 text-[13px] text-slate-400 hover:bg-white/5 hover:text-white">
                <ArrowLeft className="h-4 w-4" aria-hidden />Leave for now
              </button>
              <div className="flex items-center gap-3">
                {!canGo && <span className="inline-flex items-center gap-1.5 text-[12.5px] text-slate-400"><Lock className="h-3.5 w-3.5" aria-hidden />Watch to the end to continue</span>}
                <button type="button" data-autofocus onClick={next} disabled={!canGo}
                  className={cn("inline-flex items-center gap-2 rounded-lg px-4 py-2.5 text-[14px] font-semibold",
                    canGo ? "bg-cyan-500 text-slate-950 hover:bg-cyan-400" : "cursor-not-allowed bg-white/5 text-slate-500")}>
                  {step === 0 ? <><PlayCircle className="h-4 w-4" aria-hidden />Continue to the demo</> : "Continue"}
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

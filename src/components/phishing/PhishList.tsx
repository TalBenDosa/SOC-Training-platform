"use client";
/**
 * The /phishing case list (W1-8). Gets card data only (no artifact, no tools), so the list page
 * never ships a case's content. Progress comes from the device: "Start here" for a new learner,
 * "Continue" on the next unplayed case, a tick on a level whose cases are all played, and the
 * FIRST attempt's score on each card. No counts (Tal's rule).
 */
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, CheckCircle2, PlayCircle, MonitorPlay } from "lucide-react";
import { IsoScene } from "@/components/illustrations/IsoScene";
import { useCoverAccent } from "@/lib/brand/BrandContext";
import { cn } from "@/lib/utils";
import { LEVELS } from "@/lib/phishing/order";
import { firstScore, readPhishProgress, type PhishProgress } from "@/lib/phishing/progress";
import type { PhishCaseSummary } from "@/lib/phishing/clientCase";
import type { Channel } from "@/lib/phishing/types";
import { CHANNEL_META } from "./PhishInvestigation";
import { PhishFlowStrip } from "./PhishFlowStrip";
import { PhishDemoModal } from "./PhishDemoModal";
import { DEMO_FILM, WELCOME_FILM, type PhishFilm } from "@/lib/phishing/tour";

const LEVEL_TEXT: Record<string, { title: string; blurb: string; cls: string }> = {
  beginner: { title: "Beginner", blurb: "Clear warning signs on the message itself. Learn to spot them and prove them with the tools.", cls: "text-cyber-300" },
  intermediate: { title: "Intermediate", blurb: "Fewer visible signs. At least one finding needs a tool: headers, WHOIS, a redirect or a QR code.", cls: "text-severity-medium" },
  advanced: { title: "Advanced", blurb: "Polished messages. Prove authentication yourself with DNS and Verify signatures, and read what the gateway's stamp does and does not prove. Then scope who else is affected, find what the attacker did after the click, and aim each action. These weigh more than the verdict here.", cls: "text-severity-high" },
  expert: { title: "Expert", blurb: "Almost clean on the surface, and some cases start from a system alert instead of a user. The proof is in raw tool rows. Most of the score is in the scope, the follow-up findings and the aimed actions; do not call a real message malicious.", cls: "text-severity-critical" },
};

export function PhishList({ cases }: { cases: PhishCaseSummary[] }) {
  const accent = useCoverAccent() ?? "#22d3ee";
  const [progress, setProgress] = useState<Record<string, PhishProgress> | null>(null);
  const [channel, setChannel] = useState<Channel | "all">("all");
  const [film, setFilm] = useState<PhishFilm | null>(null);
  useEffect(() => { setProgress(readPhishProgress()); }, []);
  const shown = useMemo(() => cases.filter(c => channel === "all" || c.channel === channel), [cases, channel]);
  // `cases` arrive in page order (level, then registration order).
  const played = (id: string) => !!progress?.[id];
  const isNew = progress !== null && !cases.some(c => played(c.id));
  const next = progress === null ? undefined : isNew ? cases.find(c => c.level === "beginner") ?? cases[0] : cases.find(c => !played(c.id));

  return (
    <div className="mx-auto max-w-[1280px] space-y-8 px-4 py-6 sm:px-6">
      <section className="grid items-center gap-6 overflow-hidden rounded-2xl border border-border bg-bg-panel px-6 py-6 md:grid-cols-[1fr_260px]">
        <div className="space-y-4">
          <h1 className="text-[26px] font-semibold tracking-tight text-white">Phishing Investigation</h1>
          <p className="max-w-[62ch] text-[14px] leading-relaxed text-slate-300">
            A user reported a message, a text or a web page, or an alert pointed at one. Investigate it the way a SOC analyst does.
          </p>
          {/* ONBOARDING-SPEC E: the same four steps as the flow bar on a case page. Expanded until
              the learner has played a case (and while progress loads), then one line. */}
          <PhishFlowStrip collapsed={progress !== null && !isNew} />
          <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
            {next && (
              <Link href={`/phishing/${next.id}`}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyber-500 px-4 py-2 text-[13.5px] font-semibold text-on-accent hover:bg-cyber-400">
                <PlayCircle className="h-4 w-4" aria-hidden />
                {isNew ? "Start here" : "Continue"}
                <span className="font-normal opacity-80">· {next.title}</span>
              </Link>
            )}
            {progress !== null && (
              <>
                <button type="button" onClick={() => setFilm(DEMO_FILM)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-border px-4 py-2 text-[13.5px] font-medium text-slate-200 hover:bg-white/5">
                  <MonitorPlay className="h-4 w-4" aria-hidden />Watch the demo
                </button>
                <button type="button" onClick={() => setFilm(WELCOME_FILM)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg px-3 py-2 text-[13px] text-slate-400 hover:bg-white/5 hover:text-white">
                  Welcome film
                </button>
              </>
            )}
          </div>
        </div>
        <div className="hidden md:block"><IsoScene kind="mail" accent={accent} className="h-[200px] w-full" /></div>
      </section>
      <PhishDemoModal open={!!film} film={film ?? undefined} onClose={() => setFilm(null)} />

      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by channel">
        {(["all", "email", "sms", "web"] as const).map(ch => (
          <button key={ch} type="button" aria-pressed={channel === ch} onClick={() => setChannel(ch)}
            className={cn("inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12.5px] font-medium transition-colors",
              channel === ch ? "border-cyber-500/60 bg-cyber-500/15 text-cyber-200" : "border-border text-slate-300 hover:bg-white/5")}>
            {ch !== "all" && (() => { const I = CHANNEL_META[ch].Icon; return <I className="h-3.5 w-3.5" aria-hidden />; })()}
            {ch === "all" ? "All" : CHANNEL_META[ch].label}
          </button>
        ))}
      </div>

      {LEVELS.map(level => {
        const list = shown.filter(c => c.level === level);
        if (!list.length) return null;
        const L = LEVEL_TEXT[level];
        // Complete = every case of the level played, whatever the channel filter shows.
        const complete = progress !== null && cases.filter(c => c.level === level).every(c => played(c.id));
        return (
          <section key={level} className="space-y-3" aria-labelledby={`lvl-${level}`}>
            <div>
              <h2 id={`lvl-${level}`} className={cn("flex items-center gap-2 text-[15px] font-semibold", L.cls)}>
                {L.title}
                {complete && <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-300"><CheckCircle2 className="h-3.5 w-3.5" aria-hidden />Level complete</span>}
              </h2>
              <p className="text-[12.5px] text-slate-400">{L.blurb}</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {list.map(c => {
                const Ch = CHANNEL_META[c.channel];
                const p = progress?.[c.id];
                const isNext = next?.id === c.id;
                return (
                  <Link key={c.id} href={`/phishing/${c.id}`}
                    className={cn("group flex flex-col justify-between gap-4 rounded-xl border bg-bg-panel p-4 transition-colors hover:border-cyber-500/50 hover:bg-bg-hover",
                      isNext ? "border-cyber-500/60" : "border-border")}>
                    <div className="space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex min-w-0 items-center gap-1.5 truncate text-[11.5px] font-medium text-slate-400"><Ch.Icon className="h-3.5 w-3.5 shrink-0" aria-hidden />{Ch.label} · {c.org}</span>
                        {p ? (
                          <span title="Your first attempt. Later attempts come after the debrief, so the first one counts."
                            className="inline-flex shrink-0 items-center gap-1 text-[11.5px] font-semibold tabular-nums text-emerald-300">
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden /><span className="font-normal text-slate-400">First score</span> {firstScore(p)}
                          </span>
                        ) : isNext ? (
                          <span className="shrink-0 rounded-full bg-cyber-500/15 px-2 py-0.5 text-[11px] font-semibold text-cyber-200">{isNew ? "Start here" : "Next"}</span>
                        ) : null}
                      </div>
                      <h3 className="text-[15px] font-semibold leading-snug text-white">{c.title}</h3>
                      <p className="line-clamp-2 text-[12.5px] leading-relaxed text-slate-400">{c.brief}</p>
                    </div>
                    <span className="inline-flex items-center gap-1 text-[12.5px] font-semibold text-cyber-300">{p ? "Investigate again" : "Investigate"}<ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden /></span>
                  </Link>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
}

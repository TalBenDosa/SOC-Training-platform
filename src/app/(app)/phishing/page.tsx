"use client";
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, CheckCircle2, Flag, Microscope, Gavel } from "lucide-react";
import { Topbar } from "@/components/nav/Topbar";
import { IsoScene } from "@/components/illustrations/IsoScene";
import { useCoverAccent } from "@/lib/brand/BrandContext";
import { cn } from "@/lib/utils";
import { companyName } from "@/lib/phishing/company";
import { PHISH_CASES } from "@/lib/phishing/cases";
import { LEVELS } from "@/lib/phishing/order";
import { readPhishProgress, type PhishProgress } from "@/lib/phishing/progress";
import { CHANNEL_META } from "@/components/phishing/PhishInvestigation";
import type { Channel } from "@/lib/phishing/types";

const LEVEL_TEXT: Record<string, { title: string; blurb: string; cls: string }> = {
  beginner: { title: "Beginner", blurb: "Clear warning signs on the message itself. Learn to spot them and prove them with the tools.", cls: "text-cyber-300" },
  intermediate: { title: "Intermediate", blurb: "Fewer visible signs. At least one finding needs a tool: headers, WHOIS, a redirect or a QR code.", cls: "text-severity-medium" },
  advanced: { title: "Advanced", blurb: "Polished messages. The proof is technical: authentication, look-alike domains, smuggled files.", cls: "text-severity-high" },
  expert: { title: "Expert", blurb: "Almost clean on the surface. Correlate the evidence, and do not call a real message malicious.", cls: "text-severity-critical" },
};

export default function PhishingPage() {
  const accent = useCoverAccent() ?? "#22d3ee";
  const [progress, setProgress] = useState<Record<string, PhishProgress>>({});
  const [channel, setChannel] = useState<Channel | "all">("all");
  useEffect(() => { setProgress(readPhishProgress()); }, []);
  const cases = useMemo(() => PHISH_CASES.filter(c => channel === "all" || c.channel === channel), [channel]);

  return (
    <>
      <Topbar title="Phishing Investigation" />
      <div className="mx-auto max-w-[1280px] space-y-8 px-4 py-6 sm:px-6">
        <section className="grid items-center gap-6 overflow-hidden rounded-2xl border border-border bg-bg-panel px-6 py-6 md:grid-cols-[1fr_260px]">
          <div className="space-y-4">
            <h1 className="text-[26px] font-semibold tracking-tight text-white">Phishing Investigation</h1>
            <p className="max-w-[62ch] text-[14px] leading-relaxed text-slate-300">
              A user reported a message, a text or a web page. Investigate it the way a SOC analyst does: read the artifact closely, prove what you see with the tools, decide, and act.
            </p>
            <ol className="grid gap-3 sm:grid-cols-3">
              {[
                { Icon: Flag, t: "Flag", d: "Click every part you consider an indicator and say what it shows." },
                { Icon: Microscope, t: "Prove", d: "Headers, URLs, domain and IP lookups, attachments, QR codes." },
                { Icon: Gavel, t: "Decide", d: "Malicious, spam or legitimate, and the response actions." },
              ].map(s => (
                <li key={s.t} className="rounded-xl border border-border bg-bg/50 px-3 py-3">
                  <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><s.Icon className="h-4 w-4 text-cyber-300" aria-hidden />{s.t}</div>
                  <p className="mt-1 text-[12px] leading-relaxed text-slate-400">{s.d}</p>
                </li>
              ))}
            </ol>
          </div>
          <div className="hidden md:block"><IsoScene kind="mail" accent={accent} className="h-[200px] w-full" /></div>
        </section>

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
          const list = cases.filter(c => c.level === level);
          if (!list.length) return null;
          const L = LEVEL_TEXT[level];
          return (
            <section key={level} className="space-y-3">
              <div>
                <h2 className={cn("text-[15px] font-semibold", L.cls)}>{L.title}</h2>
                <p className="text-[12.5px] text-slate-400">{L.blurb}</p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {list.map(c => {
                  const Ch = CHANNEL_META[c.channel];
                  const p = progress[c.id];
                  return (
                    <Link key={c.id} href={`/phishing/${c.id}`}
                      className="group flex flex-col justify-between gap-4 rounded-xl border border-border bg-bg-panel p-4 transition-colors hover:border-cyber-500/50 hover:bg-bg-hover">
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-slate-400"><Ch.Icon className="h-3.5 w-3.5" aria-hidden />{Ch.label} · {companyName(c.company)}</span>
                          {p && <span className="inline-flex items-center gap-1 text-[11.5px] font-semibold tabular-nums text-emerald-300"><CheckCircle2 className="h-3.5 w-3.5" aria-hidden />{p.best}</span>}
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
    </>
  );
}

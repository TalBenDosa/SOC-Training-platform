"use client";
/**
 * The detailed shift report (owner request 2026-12-03): a full page for the team admin that says
 * which attacks ran and what each one is, the team's operational conclusions, every action each
 * player took and whether it was right, and what reached the team from outside. "Download PDF"
 * prints this page alone, in the platform's dark colours.
 */
import { useEffect, useMemo, useRef } from "react";
import { ArrowLeft, Download, ShieldAlert, ThumbsUp, Wrench, Users, Inbox } from "lucide-react";
import { Button } from "@/components/ui/Button";
import type { Ev, RosterMember } from "@/lib/team/types";
import { BONUS_HELD, buildDetailedReport, fmtClock, scenarioOverview, type ScenarioSetup, type Outcome, type AttackDetail, type PlayerDetail, type SlaSummary } from "@/lib/team/report/detailedReport";
import { ROLE_LABEL } from "./shared";
import { killChainCells, killChainPhase, type KillChainPhase } from "@/lib/team/report/killChain";

const OUTCOME: Record<Outcome, [string, string]> = {
  right: ["right", "border-neon-green/40 bg-neon-green/10 text-neon-green"],
  partial: ["partly", "border-neon-amber/40 bg-neon-amber/10 text-neon-amber"],
  wrong: ["wrong", "border-severity-high/50 bg-severity-high/15 text-severity-high"],
  info: ["done", "border-border bg-bg-panel text-slate-300"],
};
const ATTACK_OUTCOME: Record<AttackDetail["outcome"], [string, string]> = {
  contained: ["caught and contained", "border-neon-green/40 bg-neon-green/10 text-neon-green"],
  caught: ["caught, not contained", "border-neon-amber/40 bg-neon-amber/10 text-neon-amber"],
  missed: ["missed", "border-severity-high/50 bg-severity-high/15 text-severity-high"],
};

const PRINT_CSS = `
@media print {
  @page { size: A4; margin: 10mm; }
  html, body { background: rgb(var(--bg)) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body * { visibility: hidden; }
  #detailed-report, #detailed-report * { visibility: visible; }
  #detailed-report { position: absolute; inset: 0 auto auto 0; width: 100%; padding: 0 !important; }
  #detailed-report .no-print { display: none !important; }
  #detailed-report .avoid-break { break-inside: avoid-page; }
  #detailed-report h2 { break-after: avoid-page; }
  #detailed-report section:has(#dr-conclusions), #detailed-report section:has(#dr-players) { break-before: page; }
  #detailed-report details > *:not(summary) { display: block !important; }
}`;

function Badge({ tone, children }: { tone: string; children: React.ReactNode }) {
  return <span className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider ${tone}`}>{children}</span>;
}

function Section({ id, icon, title, sub, children }: { id: string; icon: React.ReactNode; title: string; sub?: string; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="rounded-lg border border-border bg-bg-elevated/60 p-4">
      <h2 id={id} className="flex items-center gap-2 text-base font-bold text-white">{icon}{title}</h2>
      {sub && <p className="mt-0.5 text-xs text-slate-400">{sub}</p>}
      <div className="mt-3">{children}</div>
    </section>
  );
}

const PHASE_SHORT: Record<KillChainPhase, string> = {
  "Reconnaissance": "Recon", "Weaponization": "Weaponize", "Delivery": "Delivery", "Exploitation": "Exploit",
  "Installation": "Install", "Command & Control": "C2", "Actions on Objectives": "Actions",
};

/**
 * The attack on the Cyber Kill Chain (Tal, 2026-12-08): seven phases, left to right. Grey = the attack
 * had no step there, amber = it did and the team missed it, green = the team found it; the phase where
 * the team first caught the attack carries a ring and "caught".
 */
function KillChainStrip({ findings }: { findings: AttackDetail["findings"] }) {
  const { cells, caughtAt } = killChainCells(findings);
  return (
    <div className="min-w-0 flex-1" role="img" aria-label={caughtAt ? `Caught at ${caughtAt} on the Cyber Kill Chain` : "Not caught at any kill chain phase"}>
      <div className="flex h-2.5 gap-[3px]">
        {cells.map(c => (
          <span key={c.phase} title={c.steps === 0 ? `${c.phase}: no step in this attack` : `${c.phase}: ${c.found} of ${c.steps} step${c.steps === 1 ? "" : "s"} found${c.firstFoundS != null ? `, first at ${fmtClock(c.firstFoundS)}` : ""}`}
            className={`h-full flex-1 rounded-sm ${c.steps === 0 ? "bg-slate-700/40" : c.found ? "bg-neon-green/80" : "bg-neon-amber/60"} ${c.phase === caughtAt ? "ring-2 ring-neon-green ring-offset-1 ring-offset-bg-panel" : ""}`} />
        ))}
      </div>
      <div className="mt-1 flex gap-[3px]">
        {cells.map(c => (
          <span key={c.phase} className={`flex-1 truncate text-center text-[9.5px] leading-tight ${c.phase === caughtAt ? "font-bold text-neon-green" : c.steps === 0 ? "text-slate-600" : "text-slate-400"}`}>
            {PHASE_SHORT[c.phase]}{c.phase === caughtAt && <span className="block text-[9px] uppercase tracking-wider">caught</span>}
          </span>
        ))}
      </div>
    </div>
  );
}

/** The full step list, closed by default so four attacks still read as four short cards (Tal, 2026-12-07). */
function StepList({ findings }: { findings: AttackDetail["findings"] }) {
  return (
    <details className="group mt-2 text-xs">
      <summary className="no-print cursor-pointer select-none text-[11px] font-semibold text-cyber-300 hover:text-cyber-200">
        <span className="group-open:hidden">Show the {findings.length} steps</span><span className="hidden group-open:inline">Hide the steps</span>
      </summary>
      <ol className="mt-1.5 space-y-1 border-l border-border/60 ps-3">
        {findings.map((f, i) => (
          <li key={i} className="flex gap-2">
            <span className={`w-20 shrink-0 whitespace-nowrap font-semibold ${f.found ? "text-neon-green" : "text-neon-amber"}`}>{f.found ? `Found ${fmtClock(f.foundS)}` : "Missed"}</span>
            <span className="min-w-0 flex-1 leading-snug">
              {killChainPhase(f.stage) && <span className="text-slate-500" title={`ATT&CK: ${f.stage}`}>{killChainPhase(f.stage)} · </span>}<bdi className="text-slate-200">{f.label}</bdi>
              {f.n > 1 && <span className="ms-1.5 rounded bg-bg-elevated px-1 font-mono text-[10px] text-slate-400">{f.n} logs{f.actedN ? `, ${f.actedN} acted on` : ""}</span>}
            </span>
          </li>
        ))}
      </ol>
    </details>
  );
}

function SlaTag({ state }: { state: "met" | "breached" }) {
  return state === "met"
    ? <span className="ms-1 rounded border border-neon-green/40 px-1 text-[10px] font-bold uppercase text-neon-green">SLA met</span>
    : <span className="ms-1 rounded border border-severity-high/40 px-1 text-[10px] font-bold uppercase text-severity-high">SLA breached</span>;
}

function SlaRow({ s }: { s: SlaSummary }) {
  const cell = (label: string, value: string, target: string, ok: boolean | null) => (
    <div className="rounded border border-border/60 bg-bg-panel/60 px-3 py-2">
      <p className="text-[11px] text-slate-400">{label}</p>
      <p className={`pt-1 font-mono text-lg font-bold ${ok == null ? "text-white" : ok ? "text-neon-green" : "text-severity-high"}`}>{value}</p>
      <p className="text-[11px] text-slate-500">{target}</p>
    </div>
  );
  const none = s.total === 0;
  return (
    <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
      {cell("MTTD (mean time to detect)", s.mttdS != null ? fmtClock(s.mttdS) : "-", `SLA ${s.targets.detectMin} min`, s.mttdS == null ? (none ? null : false) : s.mttdS <= s.targets.detectMin * 60)}
      {cell("MTTR (mean time to respond)", s.mttrS != null ? fmtClock(s.mttrS) : "-", `SLA ${s.targets.respondMin} min`, s.mttrS == null ? (none ? null : false) : s.mttrS <= s.targets.respondMin * 60)}
      {cell("Detected within SLA", `${s.detectMet} of ${s.total}`, "attacks", none ? null : s.detectMet === s.total)}
      {cell("Responded within SLA", `${s.respondMet} of ${s.total}`, "attacks", none ? null : s.respondMet === s.total)}
    </div>
  );
}

function AttackCard({ a }: { a: AttackDetail }) {
  const [label, tone] = ATTACK_OUTCOME[a.outcome];
  const found = a.findings.filter(f => f.found).length;
  // The one line worth reading: the earliest sign the team let pass before it first caught the attack.
  const firstFound = a.findings.findIndex(f => f.found);
  const earliest = a.findings.find((f, i) => !f.found && (firstFound < 0 || i < firstFound));
  const hosts = a.hosts.length > 1 ? a.hosts : [];
  return (
    <article className="avoid-break rounded-lg border border-border/70 bg-bg-panel/60 p-3">
      <div className="flex flex-wrap items-start gap-2">
        <h3 className="min-w-0 flex-1 text-sm font-bold text-white"><bdi>{a.name}</bdi></h3>
        <Badge tone={tone}>{label}</Badge>
      </div>
      <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
        <span>on <bdi className="font-mono text-slate-200">{a.patientZero ?? "-"}</bdi>{hosts.length > 1 && <> +{hosts.length - 1} host{hosts.length === 2 ? "" : "s"}</>}</span>
        <span>{a.firstCatchS != null ? <>caught <span className="font-mono text-slate-200">{fmtClock(a.firstCatchS)}</span> by {a.caughtBy ?? "someone"}</> : <span className="text-severity-high">never caught</span>}</span>
        <span>detect <span className="font-mono text-slate-200">{a.detectS != null ? fmtClock(a.detectS) : "-"}</span><SlaTag state={a.detectSla} /></span>
        <span>respond <span className="font-mono text-slate-200">{a.respondS != null ? fmtClock(a.respondS) : "-"}</span><SlaTag state={a.respondSla} /></span>
        {a.isolated.length > 0 && <span>isolated <bdi className="font-mono text-neon-green">{a.isolated.join(", ")}</bdi></span>}
      </p>
      {a.findings.length > 0 && (() => {
        const { caughtAt } = killChainCells(a.findings);
        return (
          <div className="mt-2.5 flex items-start gap-3">
            <span className="shrink-0 pt-px text-[11px] font-bold uppercase tracking-wider text-slate-500">Kill chain</span>
            <KillChainStrip findings={a.findings} />
            <span className="shrink-0 text-right text-xs leading-tight">
              {caughtAt ? <span className="font-semibold text-neon-green">Caught at {caughtAt}</span> : <span className="font-semibold text-severity-high">Not caught</span>}
              <span className={`block font-mono text-[11px] ${found === a.findings.length ? "text-neon-green" : "text-slate-400"}`}>{found} of {a.findings.length} steps found</span>
            </span>
          </div>
        );
      })()}
      {earliest && (
        <p className="mt-2 text-xs leading-snug">
          <span className="font-semibold text-neon-amber">{firstFound < 0 ? "First sign, missed" : "Earlier sign, missed"} ({fmtClock(earliest.tS)}):</span>{" "}
          <bdi className="text-slate-200">{earliest.label}</bdi>
        </p>
      )}
      {a.findings.length > 1 && <StepList findings={a.findings} />}
    </article>
  );
}

function PlayerCard({ p }: { p: PlayerDetail }) {
  const c = p.counts;
  return (
    <article className="avoid-break rounded-lg border border-border/70 bg-bg-panel/60 p-3">
      <div className="flex flex-wrap items-baseline gap-2">
        <h3 className="text-sm font-bold text-white"><bdi>{p.name}</bdi></h3>
        <span className="text-xs text-cyber-300">{ROLE_LABEL[p.role] ?? p.role}</span>
        <span className="ml-auto font-mono text-[11px] text-slate-400">first action {fmtClock(p.firstActionS)}</span>
      </div>
      <p className="mt-1 text-xs leading-snug text-slate-300">{p.summary}</p>
      <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
        <span className="rounded bg-bg-elevated px-1.5 py-0.5 text-slate-300">{c.decisions} decisions</span>
        <span className="rounded bg-neon-green/10 px-1.5 py-0.5 text-neon-green">{c.right} right</span>
        <span className="rounded bg-severity-high/10 px-1.5 py-0.5 text-severity-high">{c.wrong} wrong</span>
        {c.undecided > 0 && <span className="rounded bg-neon-amber/10 px-1.5 py-0.5 text-neon-amber">{c.undecided} log{c.undecided === 1 ? "" : "s"} left without a verdict</span>}
        {c.cases > 0 && <span className="rounded bg-bg-elevated px-1.5 py-0.5 text-slate-300">{c.cases} cases</span>}
        {c.escalations > 0 && <span className="rounded bg-bg-elevated px-1.5 py-0.5 text-slate-300">{c.escalations} escalations</span>}
      </div>
      {p.actions.length === 0
        ? <p className="mt-2 text-xs italic text-slate-400">No actions recorded in this shift.</p>
        : (
          <table className="mt-2 w-full table-fixed border-collapse text-xs">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider text-slate-500">
                <th className="w-11 py-1 font-semibold">Time</th>
                <th className="w-[30%] py-1 font-semibold">Action</th>
                <th className="py-1 font-semibold">On</th>
                <th className="w-16 py-1 text-right font-semibold">Result</th>
              </tr>
            </thead>
            <tbody>
              {p.actions.map((a, i) => {
                const [label, tone] = OUTCOME[a.outcome];
                return (
                  <tr key={i} className="border-t border-border/40 align-top">
                    <td className="py-1 font-mono text-slate-500">{fmtClock(a.tS)}</td>
                    <td className="py-1 pr-2 text-slate-200">{a.what}</td>
                    <td className="py-1 pr-2 text-slate-300"><bdi className="break-words">{a.target}</bdi>{a.note && <span className="block text-slate-500">{a.note}</span>}</td>
                    <td className="py-1 text-right"><Badge tone={tone}>{label}</Badge></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
    </article>
  );
}

/** `viewer` set = a player's own copy: their own actions plus the team data, other players unnamed. */
export function DetailedReportView({ events, roster, viewer, setup = {}, onExit }: { events: Ev[]; roster: RosterMember[]; viewer?: string; setup?: ScenarioSetup; onExit: () => void }) {
  const sla = setup.sla ?? undefined;
  const r = useMemo(() => buildDetailedReport(events, roster, { viewer, sla }), [events, roster, viewer, sla]);
  const playerCount = roster.filter(m => m.role !== "instructor" && m.role !== "observer").length;
  const overview = scenarioOverview(r, setup, playerCount);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); window.scrollTo(0, 0); }, []);
  const startedAt = events.find(e => e.type === "session.started")?.occurred_at;
  const when = startedAt ? new Date(startedAt).toLocaleString("en-GB", { dateStyle: "long", timeStyle: "short" }) : null;
  const total = r.attacks.length;
  const contained = r.attacks.filter(a => a.outcome === "contained").length;
  const caughtOnly = r.attacks.filter(a => a.outcome === "caught").length;
  const missed = r.attacks.filter(a => a.outcome === "missed").length;
  // The three outcome tiles split the total, so they always add up to it.
  const tiles: { label: string; value: number; tone: string }[] = [
    { label: "Total attacks", value: total, tone: "text-white" },
    { label: "Caught and contained", value: contained, tone: contained > 0 ? "text-neon-green" : "text-white" },
    { label: "Caught, not contained", value: caughtOnly, tone: caughtOnly > 0 ? "text-neon-amber" : "text-white" },
    { label: "Missed", value: missed, tone: missed > 0 ? "text-severity-high" : "text-white" },
    { label: "Players", value: playerCount, tone: "text-white" },
  ];

  return (
    <div id="detailed-report" className="mx-auto max-w-5xl space-y-4 p-1">
      <style>{PRINT_CSS}</style>
      <div className="no-print flex flex-wrap items-center gap-2">
        <Button variant="outline" size="sm" onClick={onExit}><ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden />Scores and XP</Button>
        <Button variant="primary" size="sm" className="ml-auto" onClick={() => window.print()}><Download className="mr-1.5 h-4 w-4" aria-hidden />Download PDF</Button>
      </div>

      <header className="rounded-lg border border-cyber-500/30 bg-bg-elevated/60 p-4">
        <p className="text-[11px] font-bold uppercase tracking-[0.2em] text-cyber-300">Team Training · Detailed shift report</p>
        <h1 ref={heading} tabIndex={-1} className="mt-1 text-xl font-bold text-white focus:outline-none">What happened in the shift, and who did what</h1>
        <p className="mt-1 text-xs text-slate-400">{when ? `Started ${when} · ` : ""}Shift length {fmtClock(r.ranS)} (pauses not counted). Times below count from the start of the shift.</p>
        <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-5">
          {tiles.map(t => (
            <div key={t.label} className="flex flex-col rounded border border-border/60 bg-bg-panel/60 px-3 py-2">
              <p className="text-[11px] text-slate-400">{t.label}</p>
              <p className={`mt-auto pt-1 font-mono text-lg font-bold ${t.tone}`}>{t.value}</p>
            </div>
          ))}
        </div>
        <SlaRow s={r.sla} />
        <div className="mt-3 rounded border border-border/60 bg-bg-panel/40 px-3 py-2">
          <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">The scenario</p>
          <p className="mt-1 text-xs leading-snug text-slate-300">{overview.lead}</p>
          {overview.attacks.length > 0 && <ul className="mt-1 list-disc space-y-0.5 ps-4 text-xs leading-snug text-slate-300">{overview.attacks.map((x, i) => <li key={i}><bdi>{x}</bdi></li>)}</ul>}
        </div>
      </header>

      <Section id="dr-attacks" icon={<ShieldAlert className="h-4 w-4 text-severity-high" aria-hidden />} title="The attacks in this shift" sub="What each attack is, how it moved through the stages, and how far the team got with it.">
        {r.attacks.length === 0
          ? <p className="text-xs italic text-slate-400">No attack reached the feed in this shift.</p>
          : <div className="space-y-3">{r.attacks.map(a => <AttackCard key={a.incident} a={a} />)}</div>}
        {setup.bonusPlanned && !r.bonusReleased && <p className="mt-3 rounded border border-border/60 bg-bg-panel/40 px-3 py-2 text-xs text-slate-400">{BONUS_HELD}</p>}
      </Section>

      <Section id="dr-conclusions" icon={<Wrench className="h-4 w-4 text-cyber-300" aria-hidden />} title="Team conclusions" sub="Operational lessons for the team as a whole, drawn from what happened in the log.">
        <div className="grid gap-3 md:grid-cols-2">
          <div className="avoid-break rounded-lg border border-neon-green/30 bg-neon-green/[0.04] p-3">
            <h3 className="flex items-center gap-1.5 text-sm font-bold text-neon-green"><ThumbsUp className="h-4 w-4" aria-hidden />What went well</h3>
            {r.conclusions.good.length
              ? <ul className="mt-2 list-disc space-y-1 ps-4 text-xs leading-snug text-slate-200">{r.conclusions.good.map((g, i) => <li key={i}>{g}</li>)}</ul>
              : <p className="mt-2 text-xs italic text-slate-400">Nothing stood out on the good side this time.</p>}
          </div>
          <div className="avoid-break rounded-lg border border-neon-amber/30 bg-neon-amber/[0.04] p-3">
            <h3 className="flex items-center gap-1.5 text-sm font-bold text-neon-amber"><Wrench className="h-4 w-4" aria-hidden />What to improve</h3>
            {r.conclusions.improve.length
              ? <ul className="mt-2 list-disc space-y-1 ps-4 text-xs leading-snug text-slate-200">{r.conclusions.improve.map((g, i) => <li key={i}>{g}</li>)}</ul>
              : <p className="mt-2 text-xs italic text-slate-400">No gaps found in this shift.</p>}
          </div>
        </div>
      </Section>

      <Section id="dr-players" icon={<Users className="h-4 w-4 text-cyber-300" aria-hidden />} title={viewer ? "What you did" : "What each player did"} sub={`Every action in order, judged against the answer key. 'Partly' means a reasonable step that was not the best one.${viewer ? " Your teammates see their own actions only, as you do." : ""}`}>
        <div className="space-y-3">{r.players.map(p => <PlayerCard key={p.userId} p={p} />)}</div>
      </Section>

      {r.outside.length > 0 && (
        <Section id="dr-outside" icon={<Inbox className="h-4 w-4 text-cyber-300" aria-hidden />} title="Requests from outside the SOC" sub="Calls, tickets and decisions that reached the team during the shift, and who answered them.">
          <ul className="space-y-2">
            {r.outside.map((o, i) => {
              const [label, tone] = OUTCOME[o.outcome];
              return (
                <li key={i} className="avoid-break rounded border border-border/60 bg-bg-panel/60 px-3 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-slate-500">{fmtClock(o.tS)}</span>
                    <span className="font-semibold text-white">{o.kind}</span>
                    {o.from && <span className="text-slate-400">from <bdi>{o.from}</bdi></span>}
                    <span className="ml-auto"><Badge tone={o.answeredBy ? tone : OUTCOME.wrong[1]}>{o.answeredBy ? label : "unanswered"}</Badge></span>
                  </div>
                  <p className="mt-1 text-slate-300"><bdi>{o.text}</bdi></p>
                  <p className="mt-0.5 text-slate-400">{o.answeredBy ? `Answered by ${o.answeredBy} at ${fmtClock(o.answeredS)}.` : "Nobody answered."}{o.note ? ` ${o.note}` : ""}</p>
                </li>
              );
            })}
          </ul>
        </Section>
      )}
    </div>
  );
}

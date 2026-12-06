"use client";

/**
 * Threat-intel drawer — the "Check Hash / Check IP / Check Domain" surface.
 *
 * Shared by the dashboard feed, the scenario log viewer and the team consoles. It shows one lookup the way
 * an analyst reads it at work: a multi-engine scan (N / total vendors, which engines with which label, a
 * community score, first seen and last analysis), the abuse record of an address, the network, WHOIS and
 * certificate facts, and the relations (passive DNS, files) to the rest of the shift (2026-12-01).
 *
 * It renders an IntelReport (src/lib/edr/intelReport.ts), which carries no verdict: the colour of the
 * headline follows the counts, and the analyst decides. On the solo dashboard the report comes from the
 * server (IntelReportContext); elsewhere it is built here from the surface's truth table and the event.
 * Every detail is seeded by the IOC value, so the same IOC returns the same answer on every surface.
 */

import { useEffect, useContext, useRef, useState } from "react";
import { useFocusTrap } from "@/lib/a11y/useFocusTrap";
import { createPortal } from "react-dom";
import { IocTruthContext } from "./iocTruthContext";
import { IntelReportContext, IntelServedContext, intelReportKey } from "./intelReportContext";
import { motion } from "framer-motion";
import { Shield, X } from "lucide-react";
import { cn } from "@/lib/utils";
import type { TelemetryEvent } from "@/lib/sim/types";
import { normalizeIoc, type IocTruth, type Reputation, type VendorCategory } from "@/lib/edr/iocIntel";
import { intelReport, type IntelReport } from "@/lib/edr/intelReport";

// The field predicates the log viewers use to decide where a "Check …" button goes.
// They live with the intel logic now; re-exported so existing imports keep working.
export { isSha256Field, isIpCheckField, isDomainCheckField } from "@/lib/edr/iocIntel";
export type { IocTruth } from "@/lib/edr/iocIntel";

/**
 * A lookup request. `truth` is the case's IOC truth table (built server-side): when present it decides
 * the numbers, so an attacker IOC enriches the same on every surface even though the client-side event has
 * had its description / MITRE mapping stripped. Without it the event's own vendor fields decide.
 */
export type ThreatQuery =
  | { type: "hash";   value: string; event: TelemetryEvent; truth?: IocTruth | null }
  | { type: "ip";     value: string; event: TelemetryEvent; truth?: IocTruth | null }
  | { type: "domain"; value: string; event: TelemetryEvent; truth?: IocTruth | null };

const COUNTRY_FLAGS: Record<string, string> = {
  "Germany": "🇩🇪", "Russia": "🇷🇺", "United States": "🇺🇸",
  "China": "🇨🇳", "Netherlands": "🇳🇱", "France": "🇫🇷",
  "Ukraine": "🇺🇦", "Romania": "🇷🇴", "Brazil": "🇧🇷",
  "United Kingdom": "🇬🇧", "Singapore": "🇸🇬", "India": "🇮🇳",
  "North Korea": "🇰🇵", "Iran": "🇮🇷", "Moldova": "🇲🇩", "Hong Kong": "🇭🇰", "Nigeria": "🇳🇬",
};
const NOUN: Record<IntelReport["type"], string> = { ip: "IP address", domain: "domain", hash: "file" };

/** Colour from the counts alone: the report has no verdict. */
function tone(rep?: Reputation) {
  if (!rep) return { text: "text-slate-300", box: "border-border/60 bg-black/20" };
  if (rep.malicious >= 3) return { text: "text-severity-critical", box: "border-severity-critical/40 bg-severity-critical/10" };
  if (rep.malicious + rep.suspicious > 0) return { text: "text-neon-amber", box: "border-neon-amber/40 bg-neon-amber/10" };
  return { text: "text-slate-200", box: "border-border/60 bg-black/20" };
}
const CATEGORY_STYLE: Record<VendorCategory, string> = {
  malicious: "text-severity-critical", malware: "text-severity-critical", phishing: "text-severity-critical",
  suspicious: "text-neon-amber", clean: "text-neon-green", unrated: "text-slate-500",
};
const CATEGORY_WORD: Record<VendorCategory, string> = {
  malicious: "Malicious", malware: "Malware", phishing: "Phishing", suspicious: "Suspicious", clean: "Clean", unrated: "Unrated",
};

function Row({ k, children, mono = true, warn = false }: { k: string; children: React.ReactNode; mono?: boolean; warn?: boolean }) {
  return (
    <div className="flex gap-3 items-baseline">
      <span className="w-28 shrink-0 text-[10px] text-slate-400">{k}</span>
      <span className={cn("text-[10px] break-all", mono && "font-mono", warn ? "text-severity-critical" : "text-slate-200")}>{children}</span>
    </div>
  );
}
function Section({ title, children, right }: { title: string; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="rounded border border-border/60 bg-bg-panel px-4 py-3 space-y-2">
      <div className="flex items-baseline justify-between mb-1">
        <p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400">{title}</p>
        {right}
      </div>
      {children}
    </div>
  );
}
function Pills({ items, warn }: { items: string[]; warn?: boolean }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map(t => (
        <span key={t} className={cn("rounded border px-2 py-0.5 text-[9px] font-semibold",
          warn ? "border-severity-critical/40 bg-severity-critical/10 text-severity-critical" : "border-border/60 bg-black/20 font-mono text-slate-400")}>{t}</span>
      ))}
    </div>
  );
}

// ─── Multi-engine scan ─────────────────────────────────────────────────────────

function ScanBlock({ r, rep }: { r: IntelReport; rep: Reputation }) {
  const t = tone(rep);
  const pct = (n: number) => `${(n / rep.total) * 100}%`;
  const flagged = rep.malicious + rep.suspicious;
  // Files are never rated "harmless" by engines, only undetected: count every engine that scanned it
  // (Tal 2026-12-06: a clean wscript.exe scanned by 67 engines read "Few engines have rated it yet").
  const rated = r.type === "hash" ? rep.harmless + rep.undetected : rep.harmless;
  const fewRated = flagged === 0 && rated < (r.type === "hash" ? 40 : 58);
  const score = rep.communityScore > 0 ? `+${rep.communityScore}` : String(rep.communityScore);
  return (
    <div className={cn("rounded border px-4 py-3", t.box)} data-testid="intel-scan">
      <p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-1">Multi-engine scan</p>
      <div className="flex items-baseline gap-2">
        <span className={cn("font-mono text-2xl font-black", t.text)}>{rep.malicious}</span>
        <span className="font-mono text-sm text-slate-400">/ {rep.total}</span>
      </div>
      <p className="text-[10px] text-slate-300 mt-1">
        {rep.malicious > 0
          ? `${rep.malicious} security vendor${rep.malicious === 1 ? "" : "s"} flagged this ${NOUN[r.type]} as malicious`
          : `No security vendor flagged this ${NOUN[r.type]} as malicious`}
        {rep.suspicious > 0 ? ` · ${rep.suspicious} suspicious` : ""}
      </p>
      {fewRated && <p className="text-[10px] text-slate-400 mt-0.5">Few engines have rated it yet: no flags is not the same as known good.</p>}
      <div className="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-slate-700/60" aria-hidden="true">
        <div className="h-full bg-severity-critical" style={{ width: pct(rep.malicious) }} />
        <div className="h-full bg-neon-amber" style={{ width: pct(rep.suspicious) }} />
        <div className="h-full bg-neon-green/60" style={{ width: pct(rep.harmless) }} />
      </div>
      <div className="mt-3 grid grid-cols-3 gap-2 text-[10px]">
        <div><p className="text-slate-400">Community score</p><p className={cn("font-mono font-bold", rep.communityScore < 0 ? "text-severity-critical" : rep.communityScore > 0 ? "text-neon-green" : "text-slate-300")}>{score}</p></div>
        <div><p className="text-slate-400">First seen</p><p className="font-mono text-slate-200">{rep.firstSeen}</p></div>
        <div><p className="text-slate-400">Last analysis</p><p className="font-mono text-slate-200">{rep.lastAnalysis}</p></div>
      </div>
      {rep.tags.length > 0 && <div className="mt-2"><Pills items={rep.tags} /></div>}
    </div>
  );
}

function VendorTable({ r, rep }: { r: IntelReport; rep: Reputation }) {
  const more = rep.total - rep.vendors.length;
  return (
    <div>
      <p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-2">
        Security vendor analysis <span className="normal-case tracking-normal">({rep.malicious + rep.suspicious} of {rep.total} flagged)</span>
      </p>
      <div className="rounded border border-border/60 overflow-hidden text-[10px]">
        {rep.vendors.map((v, i) => (
          <div key={v.engine} className={cn("flex items-center justify-between gap-3 px-3 py-1.5", i > 0 && "border-t border-border/30")}>
            <span className={cn("font-medium w-[150px] shrink-0 truncate", v.category === "unrated" || v.category === "clean" ? "text-slate-400" : "text-slate-200")}>{v.engine}</span>
            <span className={cn("truncate text-right", v.result ? "font-mono" : "font-semibold", CATEGORY_STYLE[v.category])}>
              {v.result ?? (r.type === "hash" && v.category === "unrated" ? "Undetected" : CATEGORY_WORD[v.category])}
            </span>
          </div>
        ))}
        {more > 0 && (
          <div className="border-t border-border/30 px-3 py-1.5 text-slate-500">
            {more} more vendors: {r.type === "hash" ? "undetected or unable to process this file type" : "clean or unrated"}
          </div>
        )}
      </div>
      {rep.categories.length > 0 && (
        <div className="mt-2 space-y-0.5">
          {rep.categories.map(c => (
            <p key={c.engine} className="text-[10px] text-slate-400">Category ({c.engine}): <span className="text-slate-200">{c.label}</span></p>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Type-specific facts ───────────────────────────────────────────────────────

function IpFacts({ r }: { r: IntelReport }) {
  const ip = r.ip!;
  const a = ip.abuse;
  const flag = (ip.country && COUNTRY_FLAGS[ip.country]) || "🌐";
  return (
    <>
      <Section title="Abuse reports" right={<span className={cn("font-mono text-xs font-bold", a.score >= 50 ? "text-severity-critical" : a.score > 0 ? "text-neon-amber" : "text-slate-300")}>{a.score}% abuse confidence</span>}>
        <div className="w-full h-1.5 rounded-full bg-slate-700/60 overflow-hidden">
          <div className={cn("h-full rounded-full", a.score >= 50 ? "bg-severity-critical" : "bg-neon-amber")} style={{ width: `${a.score}%` }} />
        </div>
        <p className="text-[10px] text-slate-300">
          {a.totalReports > 0
            ? `Reported ${a.totalReports.toLocaleString()} time${a.totalReports === 1 ? "" : "s"}${a.distinctReporters ? ` by ${a.distinctReporters.toLocaleString()} distinct source${a.distinctReporters === 1 ? "" : "s"}` : ""}`
            : "No abuse reports on record"}
        </p>
        {a.lastReported && <Row k="Last reported">{a.lastReported}</Row>}
        {a.comments.length > 0 && (
          <div className="space-y-1 pt-1">
            {a.comments.map(c => (
              <p key={c.date + c.text} className="text-[10px] text-slate-300"><span className="font-mono text-slate-500">{c.date}</span> {c.text}</p>
            ))}
          </div>
        )}
        {a.categories.length > 0 && <Pills items={a.categories} warn={a.score >= 25} />}
      </Section>
      <Section title="Network">
        {ip.country && <Row k="Country" mono={false}>{flag} {ip.country}</Row>}
        {ip.asn && <Row k="ASN">{ip.asn}</Row>}
        {ip.isp && <Row k="ISP / Org">{ip.isp}</Row>}
        {ip.usageType && <Row k="Usage type" mono={false}>{ip.usageType}</Row>}
        {ip.network && <Row k="Network">{ip.network}</Row>}
        {ip.hostname && <Row k="Reverse DNS">{ip.hostname}</Row>}
      </Section>
    </>
  );
}

function DomainFacts({ r }: { r: IntelReport }) {
  const d = r.domain!;
  return (
    <>
      <Section title="WHOIS">
        {d.registrar && <Row k="Registrar">{d.registrar}</Row>}
        {d.creationDate && <Row k="Created" warn={d.ageDays <= 30}>{d.creationDate} ({d.ageDays} day{d.ageDays === 1 ? "" : "s"} old)</Row>}
        {d.whois && <>
          <Row k="Updated">{d.whois.updatedDate}</Row>
          <Row k="Expires">{d.whois.expiryDate}</Row>
          <Row k="Registrant">{d.whois.registrant}</Row>
          <Row k="Name servers">{d.whois.nameServers.join(", ")}</Row>
        </>}
      </Section>
      {d.tls && (
        <Section title="TLS certificate (last scan)">
          <Row k="Issuer">{d.tls.issuer}</Row>
          <Row k="Subject">{d.tls.subject}</Row>
          <Row k="Valid">{d.tls.validFrom} to {d.tls.validTo}</Row>
        </Section>
      )}
      {d.categories.length > 0 && <div><p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-2">Feed categories</p><Pills items={d.categories} warn /></div>}
      {d.tags.length > 0 && <div><p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-2">Tags</p><Pills items={d.tags} /></div>}
    </>
  );
}

function FileFacts({ r }: { r: IntelReport }) {
  const f = r.file!;
  return (
    <>
      <Section title="File">
        <Row k="File type">{f.fileType}</Row>
        {f.signer && <Row k="Signature" warn={f.signer.status !== "Valid"}>{f.signer.status === "Valid" ? `${f.signer.name} (valid)` : f.signer.status === "Not signed" ? "Not signed" : `${f.signer.name} (${f.signer.status.toLowerCase()})`}</Row>}
        {f.fileName && <Row k="File name">{f.fileName}</Row>}
        {f.names.length > 1 && <Row k="Also seen as">{f.names.filter(n => n !== f.fileName).join(", ")}</Row>}
        {f.originalFileName && <Row k="Original name (PE)">{f.originalFileName}</Row>}
        {f.malwareName && <Row k="Detection name" warn>{f.malwareName}</Row>}
        {f.malwareFamily && <Row k="Family">{f.malwareFamily}</Row>}
        <Row k="First seen">{f.firstSeen}</Row>
        <Row k="Last seen">{f.lastSeen}</Row>
        <Row k="Prevalence" mono={false}>{f.prevalence.label} ({f.prevalence.submissions.toLocaleString()} submissions)</Row>
      </Section>
      {f.tags.length > 0 && <div><p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-2">Tags</p><Pills items={f.tags} /></div>}
    </>
  );
}

function Relations({ r }: { r: IntelReport }) {
  const rel = r.relations;
  const short = (h: string) => `${h.slice(0, 12)}…${h.slice(-6)}`;
  return (
    <Section title="Relations">
      {r.type !== "hash" && (
        <div>
          <p className="text-[10px] text-slate-400 mb-1">{r.type === "ip" ? "Passive DNS: host names seen on this address" : "Passive DNS: addresses this domain resolved to"}</p>
          {rel.resolutions.length ? rel.resolutions.map(x => (
            <div key={x.value} className="flex justify-between gap-3 text-[10px]">
              <span className="font-mono text-slate-200 break-all">{x.value}</span>
              <span className="shrink-0 text-slate-500">{x.date}{x.via === "reverse DNS" ? " · PTR" : ""}</span>
            </div>
          )) : <p className="text-[10px] text-slate-500">No resolutions recorded in your logs.</p>}
        </div>
      )}
      {r.type === "hash" && (
        <div>
          <p className="text-[10px] text-slate-400 mb-1">Contacted by this file in your logs</p>
          {rel.contacted?.length ? rel.contacted.map(c => <p key={c} className="font-mono text-[10px] text-slate-200 break-all">{c}</p>)
            : <p className="text-[10px] text-slate-500">No network activity of this file in your logs.</p>}
        </div>
      )}
      {r.type !== "hash" && (
        <div className="pt-1">
          <p className="text-[10px] text-slate-400 mb-1">Files seen communicating with it</p>
          {rel.files.length ? rel.files.map(f => (
            <div key={f.sha256} className="flex justify-between gap-3 text-[10px]">
              <span className="font-mono text-slate-200 truncate" title={f.sha256}>{f.name ? `${f.name} ` : ""}<span className="text-slate-500">{short(f.sha256)}</span></span>
              <span className="shrink-0 text-slate-500">{f.relation}</span>
            </div>
          )) : <p className="text-[10px] text-slate-500">None on record.</p>}
        </div>
      )}
    </Section>
  );
}

// ─── The panel ─────────────────────────────────────────────────────────────────

export function IntelPanel({ r, onClose }: { r: IntelReport; onClose: () => void }) {
  const accent = r.type === "hash" ? "text-cyber-300" : r.type === "ip" ? "text-neon-blue" : "text-neon-green";
  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between border-b border-border/60 px-5 py-4 shrink-0">
        <div className="flex items-center gap-2">
          <Shield className={cn("h-4 w-4", accent)} />
          <span className="text-xs font-bold uppercase tracking-widest text-slate-300">Threat Intelligence</span>
          <span className="rounded border border-border/60 bg-black/30 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-slate-400">{r.type === "hash" ? "File Hash" : r.type === "ip" ? "IP Address" : "Domain"}</span>
        </div>
        <button onClick={onClose} aria-label="Close threat intelligence" className="text-slate-400 hover:text-white transition rounded p-0.5">
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-5 space-y-4">
        <div>
          <p className="text-[9px] font-semibold uppercase tracking-widest text-slate-400 mb-1">{r.type === "hash" ? "SHA-256" : r.type === "ip" ? "IP Address" : "Domain"}</p>
          <p className={cn("font-mono break-all font-bold", r.type === "hash" ? "text-[10px] text-neon-amber" : "text-sm", r.type !== "hash" && accent)}>{r.value}</p>
          {r.lookedUp && <p className="mt-1 font-mono text-[9px] text-slate-500 break-all">looked up from URL: {r.lookedUp}</p>}
        </div>

        {r.scope === "internal" && (
          <div className="rounded border border-border/60 bg-black/20 px-4 py-3">
            <p className="text-base font-black tracking-wider text-slate-300">INTERNAL</p>
            <p className="text-[10px] text-slate-400 mt-1">{r.type === "ip"
              ? "Private address: no public reputation. Investigate it through your own asset inventory."
              : "Internal zone: no public reputation. Investigate it through your own DNS and asset inventory."}</p>
          </div>
        )}
        {r.scope === "owned" && (
          <div className="rounded border border-border/60 bg-black/20 px-4 py-3">
            <p className="text-base font-black tracking-wider text-slate-300">YOUR ORGANIZATION</p>
            <p className="text-[10px] text-slate-400 mt-1">{r.type === "ip"
              ? "This is your organization's own public address: traffic from the office and its users leaves through it."
              : "This is your organization's own domain."}</p>
          </div>
        )}

        {r.reputation && <ScanBlock r={r} rep={r.reputation} />}
        {r.type === "ip" && r.ip && r.scope !== "internal" && <IpFacts r={r} />}
        {r.type === "ip" && r.ip && r.scope === "internal" && (
          <Section title="Network"><Row k="Range" mono={false}>{r.ip.isp}</Row><Row k="Usage" mono={false}>{r.ip.usageType}</Row></Section>
        )}
        {r.type === "domain" && r.domain && r.scope !== "internal" && <DomainFacts r={r} />}
        {r.type === "hash" && r.file && <FileFacts r={r} />}
        {r.reputation && <VendorTable r={r} rep={r.reputation} />}
        {r.scope !== "internal" && <Relations r={r} />}

        <div className="rounded border border-border/30 bg-black/20 px-3 py-2">
          <p className="text-[9px] text-slate-400 leading-relaxed">
            Simulated threat intelligence for training purposes. Results are derived from log metadata and do not represent live external lookups.
          </p>
        </div>
      </div>
    </div>
  );
}

// ─── Threat Intel Drawer (right-side panel) ────────────────────────────────────

export function ThreatIntelDrawer({ query, onClose, truth }: {
  query: ThreatQuery;
  onClose: () => void;
  /** Scenario IOC truth table (server-built). Also accepted on the query itself. */
  truth?: IocTruth | null;
}) {
  // Render through a portal to <body> so the fixed overlay escapes any
  // transformed / filtered / backdrop-blurred ancestor (e.g. the team consoles'
  // panels) — otherwise position:fixed is relative to that ancestor and the
  // drawer renders trapped inside a column, overlapping the UI (team-room bug).
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);

  // a11y: modal drawer — focus trapped inside, Escape closes, focus returns to
  // the "Check …" button that opened it.
  const dialogRef = useRef<HTMLDivElement>(null);
  useFocusTrap(mounted, dialogRef, { onEscape: onClose });

  // The solo dashboard: the server's report for this value. A team room provides the server-built truth
  // through context (its feed has no answer key); a scenario passes its own on the query.
  const served = useContext(IntelReportContext);
  // The solo dashboard answers only from the server: a failed lookup says so, it is never rebuilt here without
  // the case's truth (CODE-102: attack values then read clean).
  const serverOnly = useContext(IntelServedContext);
  const [retrying, setRetrying] = useState(false);
  const ctxTruth = useContext(IocTruthContext);
  const key = intelReportKey(query.type, normalizeIoc(query.type, query.value));
  const servedReport = served?.[key];
  const report = servedReport ?? (serverOnly ? null
    : intelReport(query.type, query.value, { event: query.event, truth: query.truth ?? truth ?? ctxTruth ?? null }));

  if (!mounted) return null;
  return createPortal(
    <>
      <motion.div
        initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
        className="fixed inset-0 bg-black/50 z-[60]"
        onClick={onClose}
      />
      <motion.div
        ref={dialogRef}
        role="dialog" aria-modal="true" tabIndex={-1}
        aria-label={`Threat intelligence — ${query.type === "hash" ? "file hash" : query.type === "ip" ? "IP address" : "domain"} ${query.value}`}
        initial={{ x: 460 }} animate={{ x: 0 }} exit={{ x: 460 }}
        transition={{ type: "spring", damping: 28, stiffness: 260 }}
        className="fixed right-0 top-0 h-screen w-full sm:w-[460px] bg-bg-elevated border-l border-border/80 z-[70] shadow-2xl"
      >
        {report ? <IntelPanel r={report} onClose={onClose} /> : (
          <div className="flex flex-col h-full">
            <div className="flex items-center justify-between border-b border-border/60 px-5 py-4 shrink-0">
              <span className="text-xs font-bold uppercase tracking-widest text-slate-300">Threat Intelligence</span>
              <button onClick={onClose} aria-label="Close threat intelligence" className="text-slate-400 hover:text-white transition rounded p-0.5"><X className="h-4 w-4" /></button>
            </div>
            <div className="p-5 space-y-3" role="alert">
              <p className="font-mono text-sm text-slate-200 break-all">{query.value}</p>
              <p className="text-[12px] text-slate-300">{servedReport === null ? "No record for this value in the threat-intel service." : "Lookup failed. The threat-intel service did not answer."}</p>
              {servedReport !== null && serverOnly && (
                <button type="button" disabled={retrying} onClick={() => { setRetrying(true); void serverOnly.retry({ type: query.type, value: query.value }).catch(() => {}).finally(() => setRetrying(false)); }}
                  className="rounded border border-border/60 bg-black/30 px-3 py-1 text-[11px] font-semibold text-slate-200 hover:bg-black/50 disabled:opacity-50">
                  {retrying ? "Retrying..." : "Retry"}
                </button>
              )}
            </div>
          </div>
        )}
      </motion.div>
    </>,
    document.body,
  );
}

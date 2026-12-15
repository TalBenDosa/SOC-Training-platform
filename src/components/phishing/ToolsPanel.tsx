"use client";
/**
 * The analyst's technical tools. Every tool lists everything in the case (never only the
 * suspicious items), so opening a tool is investigation, not a hint.
 */
import { Fragment, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Code2, FileSearch, Globe, Link2, Mail, Network, QrCode, Search, Server, Play, Loader2, Terminal, ScrollText, KeyRound, MonitorSmartphone, Inbox, Database, FileClock } from "lucide-react";
import { createPortal } from "react-dom";
import { cn } from "@/lib/utils";
import type { DomainIntel, IntelNote, PhishCase, SigVerify } from "@/lib/phishing/types";
import { ARC_LINE, BEGINNER_ARC_NOTE, BEGINNER_HEADERS_LINES, caseGlossary, stripArcHeaders, guidanceAt, plainHelp, PROXY_HELP, type GlossaryTab, type Guidance } from "@/lib/phishing/guidance";
import { collectCase, knownDomains, urlToolEntries, type Found } from "@/lib/phishing/collect";
import { Spot, SpotContext } from "./spots";
import { ageDays, parseUrl, registrableDomain, REPORT_DATE } from "@/lib/phishing/urlTools";
import { caseZone, fmtInZone, fmtLocal, headerTimes, parseMailDate, showTime, zoneAbbr, zoneLabel, type CaseZone } from "@/lib/phishing/timezone";

/** Worksheet fields the header viewer can fill (click a value, "Use as ..."). */
export type FillField = "sendingIp" | "envelopeDomain" | "fromDomain" | "dkimDomain";
const FILL_LABEL: Record<FillField, string> = {
  sendingIp: "sending IP", envelopeDomain: "envelope sender domain", fromDomain: "header From domain", dkimDomain: "DKIM signing domain (d=)",
};

/**
 * R4 playtest (one clock): every time a tool shows is in the organisation's local time, in one
 * labelled zone. A row logged in another zone shows the converted time first and the logged value
 * after it; a row in summer time names its zone.
 */
function localTime(time: string, tz: string | undefined, zone: CaseZone | null): string {
  if (!zone) return time;
  const s = showTime(time, tz, zone);
  const tag = s.summer ? ` ${s.summer}` : "";
  return s.logged ? `${s.shown}${tag} (logged ${s.logged})` : `${s.shown}${tag}`;
}
const localTitle = (zone: CaseZone | null, tz?: string) => (zone ? `local time, ${zoneLabel(zone)}` : `times in ${tz ?? "the logged zone"}`);

type Tab = "headers" | "urls" | "domains" | "dns" | "ips" | "files" | "qr" | "source" | "trace" | "proxy" | "signin" | "endpoint" | "mailbox" | "records" | "audit";


function KV({ k, v, mono = true }: { k: string; v?: React.ReactNode; mono?: boolean }) {
  if (v === undefined || v === null || v === "") return null;
  return (
    <div className="grid grid-cols-[112px_1fr] gap-2 py-1 text-[12px]">
      <span className="text-slate-400">{k}</span>
      <span className={cn("min-w-0 text-slate-100", mono ? "break-all font-mono text-[11.5px]" : "break-words")}>{v}</span>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-1.5">
      <h4 className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">{title}</h4>
      <div className="rounded-lg border border-border bg-bg/60 px-3 py-2">{children}</div>
    </section>
  );
}

function Running({ label, onRun, done, children }: { label: string; onRun: () => void; done: boolean; children: React.ReactNode }) {
  const [busy, setBusy] = useState(false);
  if (done) return <>{children}</>;
  return (
    <button type="button" disabled={busy}
      onClick={() => { setBusy(true); setTimeout(() => { setBusy(false); onRun(); }, 650); }}
      className="inline-flex items-center gap-1.5 rounded-md border border-cyber-500/40 bg-cyber-500/10 px-2.5 py-1.5 text-[12px] font-semibold text-cyber-200 hover:bg-cyber-500/20 disabled:opacity-60">
      {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Play className="h-3.5 w-3.5" aria-hidden />}{busy ? "Running..." : label}
    </button>
  );
}

/**
 * What the learner has opened (R2 G3), kept by the page so that the URL list, the domain list and
 * the action targets only offer what has been found, and so a sandbox run survives a tab switch.
 */
export interface ToolsFound {
  seen: ReadonlySet<string>;
  ran: ReadonlySet<string>;
  decoded: Record<number, boolean>;
  see: (tab: string) => void;
  run: (key: string) => void;
  setDecoded: React.Dispatch<React.SetStateAction<Record<number, boolean>>>;
}
/** The opened-tools state. The page owns one; ToolsPanel keeps its own when none is passed (R3: never crash). */
export function useToolsFound(): ToolsFound {
  const [seen, setSeen] = useState<ReadonlySet<string>>(() => new Set());
  const [ran, setRan] = useState<ReadonlySet<string>>(() => new Set());
  const [decoded, setDecoded] = useState<Record<number, boolean>>({});
  const see = useCallback((t: string) => setSeen(x => (x.has(t) ? x : new Set([...x, t]))), []);
  const run = useCallback((k: string) => setRan(x => (x.has(k) ? x : new Set([...x, k]))), []);
  return useMemo<ToolsFound>(() => ({ seen, ran, decoded, see, run, setDecoded }), [seen, ran, decoded, see, run]);
}
export function foundOf(t: Pick<ToolsFound, "seen" | "ran" | "decoded">): Found {
  return { tabs: t.seen, ran: t.ran, decoded: new Set(Object.keys(t.decoded).map(Number).filter(i => t.decoded[i])) };
}

export function ToolsPanel({ c, onFill, found: given }: { c: PhishCase; onFill?: (field: FillField, value: string) => void; found?: ToolsFound }) {
  const own = useToolsFound();
  const found = given ?? own;
  const a = c.artifact;
  const zone = useMemo(() => caseZone(c.org), [c.org]);
  const { urls, qrs } = useMemo(() => collectCase(c), [c]);
  const tabs: { id: Tab; label: string; Icon: typeof Mail }[] = [];
  if (a.kind === "email") tabs.push({ id: "headers", label: "Headers", Icon: Mail });
  if (urls.length || qrs.length || c.tools.urls.length) tabs.push({ id: "urls", label: "URLs", Icon: Link2 });
  // Wave R (R11 playtest): the page source is a tool step, fetched on demand, never the first thing shown.
  if (a.kind === "web") tabs.push({ id: "source", label: "View source", Icon: Code2 });
  tabs.push({ id: "domains", label: "Domain lookup", Icon: Globe });
  if (a.kind === "email") tabs.push({ id: "dns", label: "DNS query", Icon: Terminal });
  if (c.tools.ips?.length) tabs.push({ id: "ips", label: "IP lookup", Icon: Network });
  if (a.kind === "email" && a.attachments?.length) tabs.push({ id: "files", label: "Attachments", Icon: FileSearch });
  if (qrs.length) tabs.push({ id: "qr", label: "QR decoder", Icon: QrCode });
  if (c.tools.messageTrace) tabs.push({ id: "trace", label: "Message trace", Icon: Search });
  if (c.tools.mailboxSearch?.rows.length) tabs.push({ id: "mailbox", label: "Mail search", Icon: Inbox });
  if (c.tools.proxyLogs?.length) tabs.push({ id: "proxy", label: "Proxy logs", Icon: ScrollText });
  if (c.tools.signInLog?.rows.length) tabs.push({ id: "signin", label: "Sign-ins", Icon: KeyRound });
  if (c.tools.endpointEvents?.rows.length) tabs.push({ id: "endpoint", label: "Endpoint", Icon: MonitorSmartphone });
  if (c.tools.businessRecords?.length || c.tools.people?.length) tabs.push({ id: "records", label: "Records", Icon: Database });
  if (c.tools.auditLogs?.some(l => l.rows.length)) tabs.push({ id: "audit", label: "Audit logs", Icon: FileClock });
  const [tabState, setTabState] = useState<Tab>(tabs[0].id);
  // A case without the remembered tab (another case opened in the same panel) falls back to the first.
  const tab: Tab = tabs.some(t => t.id === tabState) ? tabState : tabs[0].id;
  const { see } = found;
  useEffect(() => { see(tab); }, [see, tab]);
  // Below xl the tabs stick under the top bar. When the learner switches tools from there, the
  // new tool opens at its top, right under the tabs, instead of the page jumping.
  const rootRef = useRef<HTMLDivElement>(null);
  const stuck = useRef(false);
  const setTab = (t: Tab) => {
    const r = rootRef.current?.getBoundingClientRect();
    stuck.current = window.innerWidth < 1280 && !!r && r.top < 60;
    setTabState(t);
  };
  useLayoutEffect(() => {
    if (!stuck.current || !rootRef.current) return;
    stuck.current = false;
    window.scrollTo({ top: rootRef.current.getBoundingClientRect().top + window.scrollY - 64 });
  }, [tab]);
  // A decoded QR payload joins the URL list, so the analyst can break it down and detonate it.
  const { decoded, setDecoded } = found;
  const f = useMemo(() => foundOf(found), [found]);
  // Artifact URLs, decoded QR payloads, then tools.urls entries found elsewhere, but only once the
  // learner has opened where they are (R2 G3). One shared list (collect.ts), which the gate checks (G11, G13).
  const urlRows = useMemo(() => urlToolEntries(c, i => !!decoded[i], f), [c, decoded, f]);
  const known = useMemo(() => knownDomains(c, f), [c, f]);
  const guide = guidanceAt(c.level);
  // R3 G9 and R3 playtest: beginner and intermediate get a glossary of the terms that appear in the
  // open tool's own data, and only there.
  // R6 playtest: advanced and expert get the same raw-term glossary, with the neutral definition
  // (what the field is, never what it means for this case's verdict). R8: one shared matcher (caseGlossary), URLs tool included.
  const terms = useMemo(() => {
    const gt = (tab === "dns" ? "domains" : tab) as GlossaryTab;
    return ["headers", "proxy", "signin", "mailbox", "records", "endpoint", "trace", "domains", "audit", "urls"].includes(gt) ? caseGlossary(c, gt) : [];
  }, [c, tab]);

  return (
    <div ref={rootRef} className="flex min-h-0 flex-col">
      {/* Below xl the panel is not sticky: keep the tool tabs in view and give the panel a
          steady height, so switching tools does not jump the page. */}
      <div role="tablist" aria-label="Investigation tools" data-tour="tools" className="sticky top-[60px] z-10 -mx-1 flex flex-wrap gap-1 border-b border-border bg-bg-panel px-1 pb-2 pt-1 xl:static xl:top-auto">
        {tabs.map(t => (
          <button key={t.id} role="tab" type="button" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
            className={cn("inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-[12px] font-medium transition-colors",
              tab === t.id ? "bg-cyber-400/15 text-cyber-200" : "text-slate-300 hover:bg-white/5")}>
            <t.Icon className="h-3.5 w-3.5" aria-hidden />{t.label}
          </button>
        ))}
      </div>
      <div className="min-h-[calc(100vh-140px)] space-y-4 pt-3 xl:min-h-0" role="tabpanel">
        <p className="text-[11px] leading-relaxed text-slate-400" data-testid="clock-note">
          <span className="font-semibold text-slate-300">Clock: {c.org.name} local time, {zoneLabel(zone)}.</span>{" "}
          Every log time is shown in it. Raw message headers keep each server&apos;s own zone, with local times listed under the source. Certificate and intel dates are UTC, as those services publish them.
        </p>
        {c.tools.phoneLogs && (
          <p className="text-[11px] leading-relaxed text-slate-400" data-testid="phone-logs-note">
            <span className="font-semibold text-slate-300">Phone logs:</span> {c.tools.phoneLogs}
          </p>
        )}
        {tab === "headers" && a.kind === "email" && <HeadersTool zone={zone} senderLocation={a.senderLocation} raw={a.rawHeaders} spots={a.headerSpots} onFill={onFill} stamp={a.stampView === "shown"} guide={guide} verify={a.verify ?? []} ran={found.ran.has("verify:message")} run={() => found.run("verify:message")} />}
        {tab === "source" && a.kind === "web" && (
          <Section title="View source (excerpt)">
            <Running label="Fetch the page source" done={found.ran.has("source")} onRun={() => found.run("source")}>
              <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-slate-200">{a.source}</pre>
              <p className="mt-2 text-[11px] leading-relaxed text-slate-400">Files the page loads (scripts, styles) are listed in the URLs tool; open one there to read it.</p>
            </Running>
          </Section>
        )}
        {tab === "urls" && (urlRows.length ? <UrlTool c={c} urls={urlRows} ran={found.ran} run={found.run} /> : <p className="text-[12px] text-slate-400">No URLs yet. Decode the QR code first.</p>)}
        {tab === "domains" && <DomainTool domains={c.tools.domains} known={known} plain={plainHelp(guide)} />}
        {tab === "dns" && <DnsTool domains={c.tools.domains} />}
        {tab === "proxy" && c.tools.proxyLogs && <ProxyTool rows={c.tools.proxyLogs} tz={c.tools.proxyTz} source={c.tools.proxySource} zone={zone} guide={guide} />}
        {tab === "signin" && c.tools.signInLog && <SignInTool log={c.tools.signInLog} zone={zone} />}
        {tab === "endpoint" && c.tools.endpointEvents && <EndpointTool log={c.tools.endpointEvents} zone={zone} />}
        {tab === "mailbox" && c.tools.mailboxSearch && <MailboxTool search={c.tools.mailboxSearch} zone={zone} ran={found.ran} run={found.run} />}
        {tab === "records" && <RecordsTool records={c.tools.businessRecords ?? []} people={c.tools.people} />}
        {tab === "audit" && c.tools.auditLogs && <AuditTool logs={c.tools.auditLogs} zone={zone} />}
        {tab === "ips" && c.tools.ips?.map(ip => (
          <Section key={ip.ip} title={ip.ip}>
            <KV k="ASN" v={ip.asn} /><KV k="Country" v={ip.country} mono={false} /><KV k="Reverse DNS" v={ip.rdns} />
            <KV k="Category" v={ip.category} mono={false} />
            <KV k="Domains here" v={`${ip.sharedDomains} (passive DNS: registered domains that resolve to this address)`} mono={false} />
            <KV k="First seen" v={ip.firstSeen} /><KV k="Last seen" v={ip.lastSeen} />
            <Reputation rep={ip.reputation} />
          </Section>
        ))}
        {tab === "files" && a.kind === "email" && a.attachments?.map(x => <FileTool key={x.spot} f={x} ran={found.ran.has(`file:${x.spot}`)} run={() => found.run(`file:${x.spot}`)} />)}
        {tab === "qr" && <QrTool payloads={qrs} open={decoded} setOpen={setDecoded} />}
        {tab === "trace" && c.tools.messageTrace && (
          <Section title="Message trace (same sender and subject, last 24 hours)">
            <WhoisSpot spot={c.tools.messageTrace.spot} label={`Message trace: ${c.tools.messageTrace.recipients} recipients, ${c.tools.messageTrace.delivered} delivered`}>
              <KV k="Recipients" v={String(c.tools.messageTrace.recipients)} />
              <KV k="Delivered" v={String(c.tools.messageTrace.delivered)} />
              <KV k="Note" v={c.tools.messageTrace.note} mono={false} />
            </WhoisSpot>
          </Section>
        )}
        {terms.length > 0 && <Glossary terms={terms} />}
      </div>
    </div>
  );
}

// X- headers an analyst reads in almost every investigation. The "hide" switch keeps these
// in every case alike, so what stays visible never points at a case's answer.
const KEY_X_HEADERS = new Set([
  "x-mailer", "x-originating-ip", "x-originatororg",
  "x-ms-exchange-organization-authas", "x-ms-exchange-organization-authsource",
  "x-ms-exchange-atpmessageproperties", "x-forefront-antispam-report", "x-microsoft-antispam",
]);

/** Drops X- header fields (with their folded lines) except the key ones. Stops at the body. */
function stripXHeaders(raw: string): { text: string; hidden: number } {
  const out: string[] = [];
  let skip = false, hidden = 0, body = false;
  for (const line of raw.split("\n")) {
    if (body) { out.push(line); continue; }
    if (line === "") { body = true; skip = false; out.push(line); continue; }
    if (/^[ \t]/.test(line)) { if (skip) hidden++; else out.push(line); continue; }
    const name = line.match(/^([A-Za-z0-9-]+):/)?.[1]?.toLowerCase();
    skip = !!name && name.startsWith("x-") && !KEY_X_HEADERS.has(name);
    if (skip) hidden++; else out.push(line);
  }
  return { text: out.join("\n"), hidden };
}

const HIDE_X_KEY = "phish.hideXHeaders";

interface FillToken { from: number; to: number; field: FillField; value: string }

/** Values the worksheet asks for, found in the displayed source: every Received IP, the Return-Path and From addresses, every DKIM-Signature d=. */
function fillTokens(raw: string): FillToken[] {
  const out: FillToken[] = [];
  let pos = 0, name = "";
  for (const line of raw.split("\n")) {
    if (line === "") break; // the body starts
    const h = /^([A-Za-z0-9-]+):/.exec(line);
    if (h) name = h[1].toLowerCase();
    const at = (re: RegExp, field: FillField, pick: (m: RegExpExecArray) => { text: string; value: string } | null) => {
      for (const m of line.matchAll(re)) {
        const r = pick(m as RegExpExecArray);
        if (!r) continue;
        const i = line.indexOf(r.text, m.index);
        out.push({ from: pos + i, to: pos + i + r.text.length, field, value: r.value });
      }
    };
    const off = h ? h[0].length : 0;
    const within = (re: RegExp, field: FillField, pick: (m: RegExpExecArray) => { text: string; value: string } | null) => {
      const before = out.length;
      at(re, field, pick);
      // Keep only tokens after the header name.
      for (let k = out.length - 1; k >= before; k--) if (out[k].from < pos + off) out.splice(k, 1);
    };
    if (name === "received") {
      within(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g, "sendingIp", m => m[1].split(".").every(o => Number(o) <= 255) ? { text: m[1], value: m[1] } : null);
    } else if (name === "return-path" || name === "from") {
      within(/<?([^<>\s"]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))>?/g, name === "from" ? "fromDomain" : "envelopeDomain", m => ({ text: m[1], value: m[2].toLowerCase() }));
    } else if (name === "dkim-signature") {
      within(/(?:^|[;\s])d=([A-Za-z0-9.-]+)/g, "dkimDomain", m => ({ text: m[1], value: m[1].toLowerCase() }));
    }
    pos += line.length + 1;
  }
  return out;
}

function HeadersTool({ raw: source, spots = [], onFill, stamp, guide, verify, ran, run, zone, senderLocation }: { zone: CaseZone; senderLocation?: { place: string; tz: string }; raw: string; spots?: { spot: string; header: string; match: string }[]; onFill?: (field: FillField, value: string) => void; stamp: boolean; guide: Guidance; verify: SigVerify[]; ran: boolean; run: () => void }) {
  // Raw only, by design (Tal, 2026-12-08): no parsed summary and no pass/fail badges. The
  // analyst reads the identifiers and proves SPF, DKIM and DMARC with the DNS tool. Header
  // values that can be flagged are spots like any other (benign ones too).
  // Tal, 2026-12-10: a switch hides the mail servers' own X- notes, remembered per browser.
  const [hideX, setHideX] = useState(false);
  useEffect(() => { try { setHideX(localStorage.getItem(HIDE_X_KEY) === "1"); } catch { /* storage blocked */ } }, []);
  const toggleX = () => {
    const next = !hideX;
    setHideX(next);
    try { localStorage.setItem(HIDE_X_KEY, next ? "1" : "0"); } catch { /* storage blocked */ }
  };
  // Wave R (R11 newcomer): beginners read the message without the ARC set, and are told it is hidden.
  const arc = useMemo(() => (guide === "full" ? stripArcHeaders(source) : { text: source, hidden: 0 }), [guide, source]);
  const full = arc.text;
  const stripped = useMemo(() => stripXHeaders(full), [full]);
  const raw = hideX ? stripped.text : full;
  const [menu, setMenu] = useState<{ x: number; y: number; token: FillToken; spot?: { id: string; label: string }; el: HTMLElement } | null>(null);
  const [filled, setFilled] = useState<string | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const spotCtx = useContext(SpotContext);
  useEffect(() => {
    if (!menu) return;
    const away = (e: MouseEvent) => { if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenu(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setMenu(null); };
    // Follow the clicked value while the page or the source scrolls; close once it leaves the screen.
    const scroll = (e: Event) => {
      if (menuRef.current?.contains(e.target as Node)) return;
      const r = menu.el.getBoundingClientRect();
      if (!menu.el.isConnected || r.bottom < 0 || r.top > window.innerHeight) { setMenu(null); return; }
      setMenu(m => (m ? { ...m, x: Math.min(r.left, window.innerWidth - 260), y: r.bottom + 4 + 120 > window.innerHeight ? r.top - 124 : r.bottom + 4 } : m));
    };
    window.addEventListener("mousedown", away); window.addEventListener("keydown", esc); window.addEventListener("scroll", scroll, true);
    menuRef.current?.querySelector<HTMLButtonElement>("button")?.focus({ preventScroll: true });
    return () => { window.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc); window.removeEventListener("scroll", scroll, true); };
  }, [menu]);
  useEffect(() => { if (!filled) return; const t = setTimeout(() => setFilled(null), 2600); return () => clearTimeout(t); }, [filled]);

  const segs = useMemo(() => {
    const ranges: { from: number; to: number; spot: string; label: string }[] = [];
    for (const h of spots) {
      // Header names are letters, digits and dashes only, so they need no escaping.
      const at = /^[A-Za-z0-9-]+$/.test(h.header) ? raw.search(new RegExp(`^${h.header}:`, "im")) : -1;
      if (at < 0) continue;
      const i = raw.indexOf(h.match, at);
      if (i < 0 || ranges.some(r => i < r.to && i + h.match.length > r.from)) continue;
      ranges.push({ from: i, to: i + h.match.length, spot: h.spot, label: `${h.header}: ${h.match}` });
    }
    ranges.sort((x, y) => x.from - y.from);
    // A token is kept when it sits wholly inside one spot or wholly outside all of them.
    const tokens = onFill ? fillTokens(raw).filter(t => !ranges.some(r => t.from < r.to && t.to > r.from && !(t.from >= r.from && t.to <= r.to))) : [];
    // Plain text with header names picked out, the way a mail source viewer shows them.
    const names = (t: string, k: string) => t.split(/(^|\n)([A-Za-z0-9-]+:)/).map((part, j) =>
      j % 3 === 2 ? <span key={`${k}-${j}`} className="font-semibold text-cyber-300">{part}</span> : part);
    const text = (from: number, to: number, k: string, spot?: { id: string; label: string }): React.ReactNode[] => {
      const out: React.ReactNode[] = [];
      let p = from;
      for (const t of tokens) {
        if (t.from < from || t.to > to) continue;
        if (t.from > p) out.push(...names(raw.slice(p, t.from), `${k}-${p}`));
        out.push(
          <button key={`${k}-t${t.from}`} type="button" title={`Use as ${FILL_LABEL[t.field]}`}
            onClick={e => { e.preventDefault(); e.stopPropagation(); const r = e.currentTarget.getBoundingClientRect();
              setMenu({ x: Math.min(r.left, window.innerWidth - 260), y: r.bottom + 4 + 120 > window.innerHeight ? r.top - 124 : r.bottom + 4, token: t, spot, el: e.currentTarget }); }}
            onKeyDown={e => e.stopPropagation()}
            className="rounded-sm underline decoration-cyber-400/70 decoration-dotted underline-offset-2 hover:bg-cyber-500/15 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-400">
            {raw.slice(t.from, t.to)}
          </button>);
        p = t.to;
      }
      if (p < to) out.push(...names(raw.slice(p, to), `${k}-${p}`));
      return out;
    };
    const out: React.ReactNode[] = [];
    let pos = 0;
    ranges.forEach((r, n) => {
      if (r.from > pos) out.push(...text(pos, r.from, `p${n}`));
      out.push(<Spot key={n} id={r.spot} label={r.label} inline>{text(r.from, r.to, `s${n}`, { id: r.spot, label: r.label })}</Spot>);
      pos = r.to;
    });
    out.push(...text(pos, raw.length, "end"));
    return out;
  }, [raw, spots, onFill]);
  const [wide, setWide] = useState(false);
  const lines = full.split("\n").length;
  const xSwitch = stripped.hidden > 0 && (
    <button type="button" role="switch" aria-checked={hideX} onClick={toggleX}
      title="Hides the mail servers' own X- notes. X-Mailer, X-Originating-IP, AuthAs and the anti-spam reports stay."
      className={cn("inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-1 text-[11.5px] font-medium",
        hideX ? "border-cyber-500/50 bg-cyber-500/10 text-cyber-200" : "border-border text-slate-200 hover:bg-white/5")}>
      <span aria-hidden className={cn("relative h-3 w-5 rounded-full transition-colors", hideX ? "bg-cyber-400" : "bg-slate-600")}>
        <span className={cn("absolute top-0.5 h-2 w-2 rounded-full bg-white transition-all", hideX ? "left-2.5" : "left-0.5")} />
      </span>
      Hide X- headers
    </button>
  );
  const hiddenNote = hideX && (
    <p className="text-[11px] leading-relaxed text-amber-300/90">{stripped.hidden} lines of X- headers are hidden. X-Mailer, X-Originating-IP, AuthAs and the anti-spam reports stay. Turn the switch off to read everything before you decide.</p>
  );
  const pre = (big: boolean) => (
    <pre className={cn("overflow-auto rounded-lg border border-border bg-bg/60 p-3 font-mono leading-relaxed text-slate-200",
      big ? "max-h-[calc(100vh-11rem)] whitespace-pre text-[12px]" : "max-h-[560px] whitespace-pre-wrap break-all text-[11px]")}>{segs}</pre>
  );
  return (
    <>
      {guide === "full" && stamp && (
        <div className="space-y-1 rounded-md border border-cyber-500/25 bg-cyber-500/5 px-2.5 py-2 text-[11.5px] leading-relaxed text-slate-200" data-testid="beginner-headers-first">
          {BEGINNER_HEADERS_LINES.map(l => <p key={l}>{l}</p>)}
        </div>
      )}
      <div className="flex items-start justify-between gap-3">
        <p className="text-[11.5px] leading-relaxed text-slate-400">
          The message source as our mailbox holds it ({lines} lines).{" "}
          {guide === "full" && <>Newest hop on top: the first outside server is the lowest Received line.{" "}
            {stamp && "Our gateway's verification stamp is the Authentication-Results and Received-SPF next to our MX's Received line (above it on Exchange Online and Postfix, below it on Google). Exchange Online writes no authserv-id, so its line starts with spf=; a gateway that writes one starts with its own host name. A result line anywhere else was written by someone else and proves nothing. A passing stamp says the sending domain is who it claims to be, not that the message is safe."}{" "}</>}
          {guide === "short" && "Our stamp sits next to our MX hop. "}
          Click a value to mark it.{onFill && guide !== "none" && " Dotted values (IPs, addresses, d=) can be copied into the authentication worksheet."}
        </p>
        <div className="flex shrink-0 flex-col items-end gap-1.5">
          <button type="button" onClick={() => setWide(true)} className="rounded-md border border-border px-2 py-1 text-[11.5px] font-medium text-slate-200 hover:bg-white/5">Full screen</button>
          {xSwitch}
        </div>
      </div>
      {hiddenNote}
      {/* R7 playtest (newcomer): ARC copies of the results looked like "ours". One plain line where both appear. */}
      {guide !== "none" && ARC_AND_AR.test(full) && /^Authentication-Results:/mi.test(full) && <p className="text-[11px] leading-relaxed text-slate-400">{ARC_LINE}</p>}
      {arc.hidden > 0 && <p className="text-[11px] leading-relaxed text-slate-400" data-testid="arc-hidden-note">{BEGINNER_ARC_NOTE}</p>}
      {filled && <p role="status" className="rounded-md border border-cyber-500/30 bg-cyber-500/10 px-2.5 py-1.5 text-[11.5px] text-cyber-200">{filled}</p>}
      {pre(false)}
      <HopTimes raw={full} zone={zone} senderLocation={senderLocation} />
      <VerifyPanel verify={guide === "full" ? verify.filter(v => v.header === "DKIM-Signature") : verify} ran={ran} run={run} />
      {menu && createPortal(
        <div ref={menuRef} role="menu" aria-label="Use this value" style={{ left: menu.x, top: menu.y }}
          className="fixed z-[70] w-[250px] rounded-lg border border-border-strong bg-bg-elevated p-1.5 shadow-2xl">
          <div className="truncate px-2 pb-1 pt-0.5 font-mono text-[11px] text-slate-400">{raw.slice(menu.token.from, menu.token.to)}</div>
          <button type="button" role="menuitem" onClick={() => { onFill?.(menu.token.field, menu.token.value); setFilled(`Worksheet: ${FILL_LABEL[menu.token.field]} set to ${menu.token.value}.`); setMenu(null); }}
            className="block w-full rounded-md px-2 py-1.5 text-left text-[12.5px] text-slate-100 hover:bg-white/5 focus-visible:bg-white/5 focus-visible:outline-none">
            Use as {FILL_LABEL[menu.token.field]}{menu.token.field !== "sendingIp" && <span className="block font-mono text-[11px] text-slate-400">{menu.token.value}</span>}
          </button>
          {menu.spot && (
            <button type="button" role="menuitem" onClick={() => { const sp = menu.spot!; const el = menu.el; setMenu(null); spotCtx.pick(sp.id, sp.label, el); }}
              className="block w-full rounded-md px-2 py-1.5 text-left text-[12.5px] text-slate-100 hover:bg-white/5 focus-visible:bg-white/5 focus-visible:outline-none">
              Flag or mark this value...
            </button>
          )}
        </div>,
        document.body,
      )}
      {wide && (
        <div role="dialog" aria-modal="true" aria-label="Message source" className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-6" onClick={() => setWide(false)}>
          <div className="w-full max-w-[1100px] rounded-xl border border-border-strong bg-bg-elevated p-4 shadow-2xl" onClick={e => e.stopPropagation()}>
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-[14px] font-semibold text-white">Message source</h3>
              <span className="text-[11.5px] text-slate-400">Ctrl+F searches the source. Lines are not wrapped.</span>
              {xSwitch}
              <button type="button" autoFocus onClick={() => setWide(false)} className="rounded-md border border-border px-2.5 py-1 text-[12px] text-slate-200 hover:bg-white/5">Close</button>
            </div>
            {pre(true)}
          </div>
        </div>
      )}
    </>
  );
}

function UrlTool({ c, urls, ran, run }: { c: PhishCase; urls: { url: string; where: string }[]; ran: ReadonlySet<string>; run: (key: string) => void }) {
  return (
    <>
      {urls.map(({ url, where }, n) => {
        const p = parseUrl(url);
        const intel = c.tools.urls.find(u => u.url === url);
        return (
          <Section key={`${n}-${url}`} title={where}>
            <div className="break-all py-1 font-mono text-[11.5px] text-slate-100">{url}</div>
            {p && (
              <div className="border-t border-border/60 pt-1">
                <KV k="Scheme" v={p.scheme} />
                <KV k="Host" v={p.host} />
                {p.hostUnicode !== p.host && <KV k="Host (Unicode)" v={p.hostUnicode} />}
                <KV k="Registered domain" v={p.registrable} />
                {p.isIp && <KV k="Note" v="The host is a raw IP address." mono={false} />}
                <KV k="Userinfo" v={p.userinfo} />
                <KV k="Path" v={p.path !== "/" ? p.path : undefined} />
                {p.params.map(q => <KV key={q.k} k={`?${q.k}`} v={q.v} />)}
              </div>
            )}
            {intel && (intel.redirects?.length || intel.finalUrl || intel.screenshotNote || intel.httpRequests?.length) ? (
              <div className="border-t border-border/60 pt-2">
                <Running label="Open in sandbox browser" done={ran.has(`url:${url}`)} onRun={() => run(`url:${url}`)}>
                  <div className="space-y-1.5">
                    {intel.redirects?.map((r, i) => (
                      <div key={i} className="flex gap-2 font-mono text-[11px]">
                        <span className="w-8 shrink-0 text-amber-300">{r.status}</span><span className="break-all text-slate-200">{r.url}</span>
                      </div>
                    ))}
                    <KV k="Final URL" v={intel.finalUrl} />
                    <KV k="Page title" v={intel.finalTitle} mono={false} />
                    <KV k="Screenshot" v={intel.screenshotNote} mono={false} />
                    <KV k="Form posts to" v={intel.formAction} />
                    {intel.httpRequests && intel.httpRequests.length > 0 && (
                      <div className="pt-1">
                        <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">HTTP requests</div>
                        {intel.httpRequests.map((r, i) => (
                          <div key={i} className="flex gap-2 font-mono text-[10.5px] text-slate-200">
                            <span className="w-10 shrink-0 text-slate-400">{r.method}</span><span className="w-8 shrink-0">{r.status}</span>
                            <span className="break-all">{r.url}{r.note && <span className="text-slate-500"> ({r.note})</span>}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </Running>
              </div>
            ) : null}
          </Section>
        );
      })}
    </>
  );
}

// Wave S (Tal 2026-12-14): the intel sources show facts only (category, first and last seen, the domains on an
// address, each engine's own note), never a verdict label. Gate G80.
function Reputation({ rep }: { rep: IntelNote[] }) {
  const noted = rep.filter(r => r.note);
  const quiet = rep.filter(r => !r.note).map(r => r.engine);
  return (
    <div className="mt-1 space-y-1 border-t border-border/60 pt-2">
      <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">Intel engine notes</div>
      {noted.map(r => (
        <div key={r.engine} className="text-[12px]"><span className="text-slate-300">{r.engine}</span><span className="text-slate-400"> · {r.note}</span></div>
      ))}
      {quiet.length > 0 && <div className="text-[12px] text-slate-500">No note from {quiet.join(", ")}.</div>}
    </div>
  );
}

function DomainTool({ domains, known, plain }: { domains: DomainIntel[]; known: string[]; plain: boolean }) {
  const [q, setQ] = useState(known[0] ?? "");
  const [shown, setShown] = useState<string | null>(null);
  const lookup = (d: string) => {
    const want = d.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    return domains.find(x => x.domain.toLowerCase() === want) ?? domains.find(x => x.domain.toLowerCase() === registrableDomain(want));
  };
  const d = shown ? lookup(shown) : undefined;
  const age = ageDays(d?.registered);
  return (
    <>
      <form className="flex gap-2" onSubmit={e => { e.preventDefault(); setShown(q); }}>
        <label className="sr-only" htmlFor="phish-domain">Domain</label>
        <input id="phish-domain" list="phish-domains" value={q} onChange={e => setQ(e.target.value)} placeholder="domain.tld"
          className="min-w-0 flex-1 rounded-md border border-border bg-bg px-2.5 py-1.5 font-mono text-[12px] text-slate-100 outline-none focus:border-cyber-500" />
        <datalist id="phish-domains">{known.map(x => <option key={x} value={x} />)}</datalist>
        <button type="submit" className="inline-flex items-center gap-1 rounded-md bg-cyber-500 px-3 py-1.5 text-[12px] font-semibold text-on-accent hover:bg-cyber-400"><Search className="h-3.5 w-3.5" aria-hidden />Look up</button>
      </form>
      {shown && !d && <p className="text-[12px] text-slate-400">No record for “{shown}” in the intel sources. Try a domain from the case (the list suggests them).</p>}
      {d && (
        <>
          {registrableDomain(d.domain) !== d.domain.toLowerCase() ? (
            <Section title="WHOIS / RDAP">
              <KV k="Domain" v={d.domain} />
              <p className="py-1 text-[12px] text-slate-400">A subdomain has no registration record of its own. Look up {registrableDomain(d.domain)} for its owner and age.</p>
              <KV k="First seen" v={d.firstSeen} /><KV k="Last seen" v={d.lastSeen} /><KV k="Categories" v={d.categories?.join(", ")} mono={false} />
            </Section>
          ) : (
            <Section title="WHOIS / RDAP">
              <WhoisSpot spot={d.spot} label={`WHOIS ${d.domain}`}>
                <KV k="Domain" v={d.domain} />
                <KV k="Created" v={d.registered ? `${d.registered}${age !== null ? `  (${age === 1 ? "1 day" : `${age} days`} before the report, ${REPORT_DATE})` : ""}` : undefined} />
                <KV k="Registrar" v={d.registrar} mono={false} /><KV k={plain ? "Owner (registrant)" : "Registrant"} v={d.registrant} mono={false} />
                <KV k="Name servers" v={d.nameServers?.join(", ")} />
              </WhoisSpot>
              <KV k="First seen" v={d.firstSeen} /><KV k="Last seen" v={d.lastSeen} />
              <KV k="Categories" v={d.categories?.join(", ")} mono={false} />
            </Section>
          )}
          <Section title="DNS (A, MX, NS)">
            <KV k="A" v={d.a?.join(", ")} /><KV k="CNAME" v={d.cname?.join(", ")} /><KV k="ASN" v={d.asn} mono={false} /><KV k="MX" v={d.mx?.join(", ")} />
            <KV k="NS" v={d.nameServers?.join(", ")} />
            {!d.a && !d.mx && <p className="py-1 text-[12px] text-slate-400">No A or MX records returned.</p>}
          </Section>
          <Section title="DNS (TXT)">
            <TxtRow name={d.domain} value={d.spf} empty="no v=spf1 TXT record (no SPF policy)" />
            <TxtRow name={`_dmarc.${d.domain}`} value={d.dmarc} empty="no TXT record (NXDOMAIN)" />
            {d.dkim?.map(k => k.cname ? (
              <div key={k.selector} className="py-1 font-mono text-[11px] leading-relaxed">
                <div className="break-all text-slate-400">{k.selector}._domainkey.{d.domain} CNAME</div>
                <div className="break-all text-slate-100">{k.cname}</div>
                <TxtRow name={k.cname} value={k.record} />
              </div>
            ) : <TxtRow key={k.selector} name={`${k.selector}._domainkey.${d.domain}`} value={k.record} />)}
          </Section>
          {d.cert && (
            <Section title="TLS certificate">
              <KV k="Subject" v={d.cert.subject} /><KV k="Issuer" v={d.cert.issuer} mono={false} /><KV k="SAN" v={d.cert.san.join(", ")} />
              <KV k="Valid from" v={d.cert.notBefore} /><KV k="Valid to" v={d.cert.notAfter} /><KV k="CT first seen" v={d.cert.ctFirstSeen} />
            </Section>
          )}
          <Section title="Intel sources"><Reputation rep={d.reputation} /></Section>
        </>
      )}
    </>
  );
}

function TxtRow({ name, value, empty = "no record" }: { name: string; value?: string; empty?: string }) {
  return (
    <div className="py-1 font-mono text-[11px] leading-relaxed">
      <div className="break-all text-slate-400">{name} TXT</div>
      <div className={cn("break-all", value ? "text-slate-100" : "text-amber-300")}>{value ? `"${value}"` : empty}</div>
    </div>
  );
}

/** Each dated header in local time: oldest hop first, the way a message travelled. */
function HopTimes({ raw, zone, senderLocation }: { raw: string; zone: CaseZone; senderLocation?: { place: string; tz: string } }) {
  const rows = useMemo(() => {
    const all = headerTimes(raw);
    const date = all.filter(r => r.header === "Date");
    const hops = all.filter(r => r.header === "Received").reverse();
    return [...date, ...hops];
  }, [raw]);
  if (!rows.length) return null;
  return (
    <Section title={`Header times in local time (${zoneLabel(zone)})`}>
      {/* Long host names wrap and the table scrolls inside itself, so it never widens the page on a phone. */}
      <div className="overflow-x-auto">
      <table className="w-full text-left font-mono text-[10.5px]">
        <thead className="text-slate-500"><tr><th className="py-1 pr-2 font-medium">header</th><th className="pr-2 font-medium">local time</th><th className="font-medium">as written</th></tr></thead>
        <tbody>{rows.map((r, i) => (
          <Fragment key={i}>
            <tr className="border-t border-border/50 align-top text-slate-200">
              <td className="py-1 pr-2 [overflow-wrap:anywhere]">{r.header === "Date" ? "Date header (stamped by the sending system)" : `Received by ${r.host ?? "?"}`}</td>
              <td className="whitespace-nowrap pr-2">{fmtLocal(r.utc, zone)}{zoneAbbr(zone, r.utc) !== zone.std ? ` ${zoneAbbr(zone, r.utc)}` : ""}</td>
              <td className="break-all text-slate-400">{r.logged}</td>
            </tr>
            {r.header === "Date" && senderLocation && fmtInZone(r.utc, senderLocation.tz) && (
              <tr className="align-top text-slate-300">
                <td className="py-1 pr-2 pl-3">{`Same moment in ${senderLocation.place} (sender's stated location)`}</td>
                <td className="whitespace-nowrap pr-2">{fmtInZone(r.utc, senderLocation.tz)}</td>
                <td className="text-slate-500">-</td>
              </tr>
            )}
          </Fragment>
        ))}</tbody>
      </table>
      </div>
    </Section>
  );
}

/** R6 playtest: say which proxy wrote the rows and which devices it sees. */
// R8 playtest: the mode is stated, because it decides what the endpoint log shows as the remote address. In tunnel
// mode the gateway client carries every application's web traffic and the endpoint keeps the real destination;
// a case with an explicit proxy says so in its own proxySource (gate G58).
export const PROXY_SOURCE = "Web proxy: cloud secure web gateway, client in tunnel mode on every managed laptop, desktop and phone, on site and remote (every application's web traffic; endpoint events show the real destination address)";

function ProxyTool({ rows, tz, source, zone, guide }: { rows: NonNullable<PhishCase["tools"]["proxyLogs"]>; tz?: string; source?: string; zone: CaseZone; guide: Guidance }) {
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const toggle = (i: number) => setOpen(o => ({ ...o, [i]: !o[i] }));
  const ua = (v: string | undefined, i: number) => !v ? <span className="text-slate-500">-</span> : (
    <button type="button" onClick={() => toggle(i)} aria-expanded={!!open[i]} title={open[i] ? "Collapse" : v}
      className={cn("text-left text-slate-300 hover:text-white", open[i] ? "whitespace-normal break-all" : "block max-w-[180px] truncate")}>{v}</button>
  );
  const title = `${source ?? PROXY_SOURCE}, around the click (${localTitle(zone, tz)})`;
  return (
    <Section title={title}>
      <p className="mb-2 text-[11px] text-slate-400">Click a row to mark it as an indicator or as benign.</p>
      {plainHelp(guide) && <p className="mb-2 rounded-md border border-border/70 bg-white/[0.02] px-2.5 py-1.5 text-[11px] leading-snug text-slate-300">{PROXY_HELP}</p>}
      {/* One card per row where the panel is narrow (phones, and the side column at xl); a table
          where the panel spans the page (sm to xl). */}
      <ul className="space-y-2 sm:hidden xl:block">
        {rows.map((r, i) => (
          <li key={i} className="rounded-md border border-border/60 font-mono text-[11px] text-slate-200">
            <RowSpot spot={r.spot} label={`Proxy row ${r.time} ${r.method} ${r.url}`}>
              <span className="block px-2.5 pb-0.5 pt-2">
                <span className="flex flex-wrap justify-between gap-x-3 text-slate-400"><span>{localTime(r.time, tz, zone)}</span><span>{r.user}{r.host ? ` · ${r.host}` : ""}{r.clientIp ? ` · ${r.clientIp}` : ""}</span></span>
                <span className="mt-0.5 block"><span className="text-slate-400">{r.method}</span> <span>{r.status}</span>{r.action && <span className="text-slate-400"> {r.action}</span>}
                  <span className="text-slate-400">{r.requestBytes !== undefined ? ` · sent ${r.requestBytes} B` : ""}{r.bytes !== undefined ? ` · received ${r.bytes} B` : ""}</span></span>
                <span className="mt-0.5 block break-all">{r.url}</span>
                {r.location && <span className="mt-0.5 block break-all text-slate-400">Location: {r.location}</span>}
                {r.referer && <span className="mt-0.5 block break-all text-slate-500">Referer: {r.referer}</span>}
                {r.category && <span className="mt-0.5 block font-sans text-slate-400">{r.category}</span>}
              </span>
            </RowSpot>
            <div className="px-2.5 pb-2">{ua(r.userAgent, i)}</div>
          </li>
        ))}
      </ul>
      <div className="hidden overflow-x-auto sm:block xl:hidden">
        <table className="w-full min-w-[720px] text-left font-mono text-[10.5px]">
          <thead className="text-slate-500"><tr>
            <th className="py-1 pr-2 font-medium">local time</th><th className="pr-2 font-medium">user</th><th className="pr-2 font-medium">method</th>
            <th className="pr-2 font-medium">status</th><th className="pr-2 font-medium">action</th><th className="pr-2 text-right font-medium">sent</th><th className="pr-2 text-right font-medium">received</th><th className="pr-2 font-medium">url</th>
            <th className="pr-2 font-medium">category</th><th className="font-medium">user agent</th>
          </tr></thead>
          <tbody>{rows.map((r, i) => {
            const cells = <>
              <td className="whitespace-nowrap py-1 pr-2">{localTime(r.time, tz, zone)}</td><td className="pr-2">{r.user}{r.host ? <span className="block text-slate-500">{r.host}</span> : null}</td>
              <td className="pr-2">{r.method}</td><td className="pr-2">{r.status}</td><td className="pr-2">{r.action ?? ""}</td>
              <td className="pr-2 text-right tabular-nums">{r.requestBytes ?? ""}</td><td className="pr-2 text-right tabular-nums">{r.bytes ?? ""}</td>
              <td className="min-w-[240px] break-all pr-2">{r.url}{r.location && <span className="block text-slate-400">Location: {r.location}</span>}{r.referer && <span className="block text-slate-500">Referer: {r.referer}</span>}</td>
              <td className="pr-2 font-sans text-slate-400">{r.category ?? ""}</td><td onClick={e => e.stopPropagation()}>{ua(r.userAgent, i)}</td>
            </>;
            // R2 G10: the whole row is the click target (the user agent cell only expands).
            return r.spot
              ? <Spot key={i} id={r.spot} label={`Proxy row ${r.time} ${r.method} ${r.url}`} row className="border-t border-border/50 align-top text-slate-200">{cells}</Spot>
              : <tr key={i} className="border-t border-border/50 align-top text-slate-200">{cells}</tr>;
          })}</tbody>
        </table>
      </div>
    </Section>
  );
}

function FileTool({ f, ran, run }: { f: NonNullable<Extract<PhishCase["artifact"], { kind: "email" }>["attachments"]>[number]; ran: boolean; run: () => void }) {
  return (
    <Section title={f.name}>
      <KV k="Declared type" v={f.mime} /><KV k="Size" v={f.size} /><KV k="SHA-256" v={f.sha256} />
      <KV k="File magic" v={f.analysis.magic} mono={false} />
      <ul className="list-disc space-y-0.5 py-1 pl-4 text-[12px] text-slate-200">{f.analysis.details.map((d, i) => <li key={i}>{d}</li>)}</ul>
      {f.analysis.sandbox && (
        <div className="border-t border-border/60 pt-2">
          <Running label="Detonate in sandbox" done={ran} onRun={run}>
            <ul className="space-y-1 font-mono text-[11px] text-slate-200">{f.analysis.sandbox.map((s, i) => <li key={i}>{s}</li>)}</ul>
          </Running>
        </div>
      )}
      {!f.analysis.sandbox && <p className="pt-1 text-[11.5px] text-slate-500"><Server className="mr-1 inline h-3 w-3" aria-hidden />No sandbox run for this file type.</p>}
    </Section>
  );
}

function QrTool({ payloads, open, setOpen }: { payloads: string[]; open: Record<number, boolean>; setOpen: React.Dispatch<React.SetStateAction<Record<number, boolean>>> }) {
  return (
    <>
      {payloads.map((p, i) => (
        <Section key={i} title={`QR code ${payloads.length > 1 ? i + 1 : ""}`.trim()}>
          <Running label="Decode QR" done={!!open[i]} onRun={() => setOpen(o => ({ ...o, [i]: true }))}>
            <KV k="Payload" v={p} />
            <p className="pt-1 text-[11.5px] text-slate-400">The URL is now in the URLs tool; look its domain up in Domain lookup. The QR image on the page is a safe stand-in and cannot be scanned.</p>
          </Running>
        </Section>
      ))}
    </>
  );
}

/** A dig-style TXT/MX/A query box: SPF, _dmarc and <selector>._domainkey records are proven here. */
function DnsTool({ domains }: { domains: DomainIntel[] }) {
  const [name, setName] = useState("");
  const [type, setType] = useState<"TXT" | "MX" | "A" | "CNAME">("TXT");
  const [out, setOut] = useState<{ q: string; lines: string[] }[]>([]);
  const run = () => {
    const q = name.trim().toLowerCase().replace(/\.$/, "");
    if (!q) return;
    const lines: string[] = [];
    const dm = /^_dmarc\.(.+)$/.exec(q);
    const dk = /^([^.]+)\._domainkey\.(.+)$/.exec(q);
    const find = (d: string) => domains.find(x => x.domain.toLowerCase() === d);
    if (type === "TXT" && dm) { const d = find(dm[1]); if (d?.dmarc) lines.push(`"${d.dmarc}"`); }
    else if ((type === "TXT" || type === "CNAME") && dk) {
      const d = find(dk[2]); const rec = d?.dkim?.find(k => k.selector.toLowerCase() === dk[1]);
      // A CNAME'd selector (Microsoft 365): dig shows the alias, then the TXT at its target.
      if (rec?.cname) { lines.push(`${q}. CNAME ${rec.cname}.`); if (type === "TXT") lines.push(`${rec.cname}. TXT "${rec.record}"`); }
      else if (rec && type === "TXT") lines.push(`"${rec.record}"`);
    }
    else if (type === "TXT" || type === "CNAME") {
      // The provider side of a CNAME'd selector can be queried directly too.
      const hit = domains.flatMap(d => d.dkim ?? []).find(k => k.cname?.toLowerCase() === q);
      if (hit && type === "TXT") lines.push(`"${hit.record}"`);
      else if (type === "TXT") { const d = find(q); if (d?.spf) lines.push(`"${d.spf}"`); }
    }
    else { const d = find(q);
      if (d && type === "MX") d.mx?.forEach(m => lines.push(m));
      if (d && type === "A") d.a?.forEach(a => lines.push(a)); }
    setOut(o => [{ q: `${type} ${q}`, lines }, ...o].slice(0, 12));
  };
  return (
    <>
      <form className="flex gap-2" onSubmit={e => { e.preventDefault(); run(); }}>
        <label className="sr-only" htmlFor="dns-type">Record type</label>
        <select id="dns-type" value={type} onChange={e => setType(e.target.value as "TXT" | "MX" | "A" | "CNAME")} className="rounded-md border border-border bg-bg px-2 py-1.5 font-mono text-[12px] text-slate-100">
          <option>TXT</option><option>MX</option><option>A</option><option>CNAME</option>
        </select>
        <label className="sr-only" htmlFor="dns-name">Name</label>
        <input id="dns-name" value={name} onChange={e => setName(e.target.value)} placeholder="example.com, _dmarc.example.com, s1._domainkey.example.com"
          className="min-w-0 flex-1 rounded-md border border-border bg-bg px-2.5 py-1.5 font-mono text-[12px] text-slate-100 outline-none focus:border-cyber-500" />
        <button type="submit" className="rounded-md bg-cyber-500 px-3 py-1.5 text-[12px] font-semibold text-on-accent hover:bg-cyber-400">Query</button>
      </form>
      <div className="space-y-2">
        {out.length === 0 && <p className="text-[11.5px] leading-relaxed text-slate-400">SPF lives in the TXT record of the envelope domain. DMARC lives at _dmarc.&lt;From domain&gt;. A DKIM key lives at &lt;s=&gt;._domainkey.&lt;d=&gt;.</p>}
        {out.map((r, i) => (
          <div key={i} className="rounded-lg border border-border bg-bg/60 px-3 py-2 font-mono text-[11px]">
            <div className="text-slate-400">;; QUESTION: {r.q}</div>
            {r.lines.length ? r.lines.map((l, j) => <div key={j} className="break-all text-slate-100">{l}</div>) : <div className="text-amber-300">;; no answer (NXDOMAIN or no record of this type)</div>}
          </div>
        ))}
      </div>
    </>
  );
}

/** An evidence row that can be flagged like any part of the artifact (W2-2). Rows without a spot are plain text. */
/** R3 playtest: the registration block is a spot, so the owner and age can be flagged where they sit. */
function WhoisSpot({ spot, label, children }: { spot?: string; label: string; children: React.ReactNode }) {
  if (!spot) return <>{children}</>;
  return <Spot id={spot} label={label} className="-mx-1 block px-1">{children}</Spot>;
}

function RowSpot({ spot, label, children }: { spot?: string; label: string; children: React.ReactNode }) {
  if (!spot) return <>{children}</>;
  return <Spot id={spot} label={label} inline>{children}</Spot>;
}

/** Raw rows in a fixed set of columns: cards in the side column and on phones, a table between. */
function RowsTool<T extends { spot?: string }>({ title, rows, cols, label }: {
  title: string; rows: T[]; cols: { k: string; get: (r: T) => string | undefined; wide?: boolean }[]; label: (r: T) => string;
}) {
  return (
    <Section title={title}>
      <p className="mb-2 text-[11px] text-slate-400">Click a row to mark it as an indicator or as benign.</p>
      <ul className="space-y-2 sm:hidden xl:block">
        {rows.map((r, i) => (
          <li key={i} className="rounded-md border border-border/60 px-2.5 py-2 font-mono text-[11px] text-slate-200">
            <RowSpot spot={r.spot} label={label(r)}>
              <span className="block space-y-0.5">
                {cols.map(c => { const v = c.get(r); return v ? <span key={c.k} className="block break-all"><span className="font-sans text-slate-500">{c.k} </span>{v}</span> : null; })}
              </span>
            </RowSpot>
          </li>
        ))}
      </ul>
      <div className="hidden overflow-x-auto sm:block xl:hidden">
        <table className="w-full min-w-[720px] text-left font-mono text-[10.5px]">
          <thead className="text-slate-500"><tr>{cols.map(c => <th key={c.k} className="py-1 pr-2 font-medium">{c.k}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => {
            const cells = cols.map(c => (
              <td key={c.k} className={cn("py-1 pr-2", c.wide ? "min-w-[200px] break-all" : "whitespace-nowrap")}>{c.get(r) ?? ""}</td>
            ));
            // R2 G10: the whole row is the click target.
            return r.spot
              ? <Spot key={i} id={r.spot} label={label(r)} row className="border-t border-border/50 align-top text-slate-200">{cells}</Spot>
              : <tr key={i} className="border-t border-border/50 align-top text-slate-200">{cells}</tr>;
          })}</tbody>
        </table>
      </div>
    </Section>
  );
}

type Tools = PhishCase["tools"];
function SignInTool({ log, zone }: { log: NonNullable<Tools["signInLog"]>; zone: CaseZone }) {
  return <RowsTool title={`${/sign-in/i.test(log.source) ? log.source : `${log.source} sign-in log`} (${localTitle(zone, log.tz)})`} rows={log.rows} label={r => `Sign-in ${r.time} ${r.user} ${r.eventType}`}
    cols={[
      { k: "local time", get: r => localTime(r.time, log.tz, zone) }, { k: "user", get: r => r.user }, { k: "app", get: r => r.app }, { k: "resource", get: r => r.resource }, { k: "event", get: r => r.eventType },
      { k: "outcome", get: r => r.outcome }, { k: "client IP", get: r => r.clientIp }, { k: "ASN", get: r => r.asn }, { k: "location", get: r => r.location },
      { k: "session", get: r => r.sessionId }, { k: "user agent", get: r => r.userAgent, wide: true },
      { k: "details", get: r => r.details, wide: true },
    ]} />;
}
function EndpointTool({ log, zone }: { log: NonNullable<Tools["endpointEvents"]>; zone: CaseZone }) {
  return <RowsTool title={`${log.source} endpoint events (${localTitle(zone, log.tz)})`} rows={log.rows} label={r => `Endpoint ${r.time} ${r.host} ${r.action}`}
    cols={[
      { k: "local time", get: r => localTime(r.time, log.tz, zone) }, { k: "host", get: r => r.host }, { k: "user", get: r => r.user }, { k: "action", get: r => r.action },
      { k: "process", get: r => r.process }, { k: "parent", get: r => r.parent }, { k: "command line", get: r => r.commandLine, wide: true },
      { k: "path", get: r => r.path, wide: true }, { k: "SHA-256", get: r => r.sha256, wide: true }, { k: "remote", get: r => r.remote },
      { k: "registry key", get: r => r.registryKey, wide: true }, { k: "value name", get: r => r.registryValueName }, { k: "value data", get: r => r.registryValueData, wide: true },
      { k: "additional fields", get: r => r.additionalFields, wide: true },
    ]} />;
}
function MailboxTool({ search, zone, ran, run }: { search: NonNullable<Tools["mailboxSearch"]>; zone: CaseZone; ran: ReadonlySet<string>; run: (key: string) => void }) {
  const [open, setOpen] = useState<string | null>(null);
  const msg = search.messages?.find(m => m.id === open);
  return (
    <>
      <Section title={`Mail search, delivery rows (${localTitle(zone, search.tz)})`}>
        {search.total !== undefined && (
          <p className="mb-2 text-[11px] text-slate-400">
            {search.total} delivery rows match the reported message. A sample is shown here; Message trace counts them all.
          </p>
        )}
        <ul className="space-y-2">
          {search.rows.map((r, i) => (
            <li key={i} className="rounded-md border border-border/60 px-2.5 py-2 font-mono text-[11px] text-slate-200">
              <RowSpot spot={r.spot} label={`Mail ${r.time} ${r.recipient} ${r.status}`}>
                <span className="block space-y-0.5">
                  <span className="flex flex-wrap justify-between gap-x-3 text-slate-400"><span>{localTime(r.time, search.tz, zone)}</span><span>{r.status}</span></span>
                  <span className="block break-all"><span className="font-sans text-slate-500">to </span>{r.recipient}</span>
                  <span className="block break-all"><span className="font-sans text-slate-500">from </span>{r.sender}</span>
                  <span className="block break-words font-sans">{r.subject}</span>
                  <span className="block break-all text-slate-500">{r.messageId}</span>
                </span>
              </RowSpot>
              {r.open && search.messages?.some(m => m.id === r.open) && (
                <button type="button" onClick={() => setOpen(o => (o === r.open ? null : r.open!))} aria-expanded={open === r.open}
                  className="mt-1.5 rounded-md border border-border px-2 py-0.5 font-sans text-[11.5px] text-slate-200 hover:bg-white/5">
                  {open === r.open ? "Close the message" : "Open the message"}
                </button>
              )}
            </li>
          ))}
        </ul>
      </Section>
      {msg && (
        <Section title={`Message: ${msg.subject}`}>
          <KV k="From" v={msg.from} /><KV k="To" v={msg.to} /><KV k="Date" v={mailDateLocal(msg.date, zone)} />
          <pre className="mt-1 max-h-[260px] overflow-auto whitespace-pre-wrap break-all rounded-md border border-border/60 bg-bg/60 p-2 font-mono text-[10.5px] leading-relaxed text-slate-300">{msg.rawHeaders}</pre>
          <div className="mt-2"><VerifyPanel verify={msg.verify ?? []} ran={ran.has(`verify:${msg.id}`)} run={() => run(`verify:${msg.id}`)} /></div>
          <p className="mt-2 whitespace-pre-wrap text-[12px] leading-relaxed text-slate-200">{msg.body}</p>
        </Section>
      )}
    </>
  );
}
/**
 * R4 playtest wave C: audit and server logs, one block per source. Each row shows the local time,
 * the account, the product's own event name and address; the record itself opens below it exactly
 * as the product writes it. The whole row is a spot.
 */
function AuditTool({ logs, zone }: { logs: NonNullable<Tools["auditLogs"]>; zone: CaseZone }) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  return (
    <>
      {logs.map((l, li) => (
        <Section key={li} title={`${l.source} (${localTitle(zone, l.tz)})`}>
          {l.note && <p className="mb-2 font-mono text-[11px] text-slate-300">{l.note}</p>}
          {l.rows.length > 0 && <p className="mb-2 text-[11px] text-slate-400">Click a row to mark it as an indicator or as benign. Show the record to read it as the product wrote it.</p>}
          <ul className="space-y-2">
            {l.rows.map((r, i) => {
              const id = `${li}:${i}`;
              return (
                <li key={i} className="rounded-md border border-border/60 px-2.5 py-2 font-mono text-[11px] text-slate-200">
                  <RowSpot spot={r.spot} label={`Audit ${r.time} ${r.user ?? ""} ${r.event}`}>
                    <span className="block space-y-0.5">
                      <span className="flex flex-wrap justify-between gap-x-3 text-slate-400"><span>{localTime(r.time, l.tz, zone)}</span><span>{r.host ?? ""}</span></span>
                      <span className="block break-all"><span className="font-sans text-slate-500">event </span>{r.event}</span>
                      {r.user && <span className="block break-all"><span className="font-sans text-slate-500">account </span>{r.user}</span>}
                      {r.ip && <span className="block break-all"><span className="font-sans text-slate-500">address </span>{r.ip}</span>}
                    </span>
                  </RowSpot>
                  <button type="button" aria-expanded={!!open[id]} onClick={() => setOpen(o => ({ ...o, [id]: !o[id] }))}
                    className="mt-1.5 rounded-md border border-border px-2 py-0.5 font-sans text-[11.5px] text-slate-200 hover:bg-white/5">
                    {open[id] ? "Hide the record" : "Show the record"}
                  </button>
                  {open[id] && (
                    <pre className="mt-1.5 max-h-[320px] overflow-auto whitespace-pre-wrap break-all rounded-md border border-border/60 bg-bg/60 p-2 text-[10.5px] leading-relaxed text-slate-300">
                      {l.format === "json" ? (() => { try { return JSON.stringify(JSON.parse(r.raw), null, 2); } catch { return r.raw; } })() : r.raw}
                    </pre>
                  )}
                </li>
              );
            })}
          </ul>
        </Section>
      ))}
    </>
  );
}

/** A message Date header with the local time after it. */
function mailDateLocal(date: string, zone: CaseZone): string {
  const u = parseMailDate(date);
  if (u === null) return date;
  const abbr = zoneAbbr(zone, u);
  return `${date} (local ${fmtLocal(u, zone)} ${abbr})`;
}
function RecordsTool({ records, people }: { records: NonNullable<Tools["businessRecords"]>; people?: Tools["people"] }) {
  return (
    <>
      {people?.length ? (
        <Section title="Staff directory: people named in this case">
          {people.map(p => <KV key={p.user} k={p.user} v={p.role} mono={false} />)}
        </Section>
      ) : null}
      {records.map((r, i) => (
        <Section key={i} title={r.system}>
          {/* R2 G10: the whole record is the click target. */}
          {r.spot ? (
            <Spot id={r.spot} label={`${r.system}: ${r.title}`} className="-mx-1 px-1">
              <span className="block py-1 text-[12.5px] font-semibold text-slate-100">{r.title}</span>
              {r.fields.map(f => <KV key={f.k} k={f.k} v={f.v} mono={false} />)}
            </Spot>
          ) : (
            <>
              <span className="block py-1 text-[12.5px] font-semibold text-slate-100">{r.title}</span>
              {r.fields.map(f => <KV key={f.k} k={f.k} v={f.v} mono={false} />)}
            </>
          )}
        </Section>
      ))}
    </>
  );
}

const ARC_AND_AR = /^ARC-Authentication-Results:/mi;

/**
 * R3: "Verify signatures". What a DKIM / ARC verifier prints per signature, raw output only (verify.ts).
 * A tool, not help: shown at every level.
 */
function VerifyPanel({ verify, ran, run }: { verify: SigVerify[]; ran: boolean; run: () => void }) {
  return (
    <Section title="Signature check">
      <Running label="Verify signatures" done={ran} onRun={run}>
        {verify.length === 0 ? <p className="py-1 text-[12px] text-slate-400">No DKIM-Signature or ARC set in this source.</p> : (<>
          {/* R5 playtest: say it plainly when only ARC sets are present. */}
          {!verify.some(v => /^DKIM-Signature/i.test(v.header)) && <p className="py-1 text-[12px] text-slate-400">No DKIM-Signature in this message.</p>}
          <ul className="space-y-2 py-1">
            {verify.map((v, i) => (
              <li key={i} className="font-mono text-[11px] leading-relaxed">
                <div className="flex flex-wrap items-center gap-2 text-slate-100">
                  <span>{v.header}{v.i !== undefined ? ` i=${v.i}` : ""} d={v.d} s={v.s}</span>
                  {v.ours && <span className="rounded border border-cyber-500/40 px-1.5 py-0 text-[10px] font-semibold uppercase text-cyber-300">added by our gateway</span>}
                  {/* Our own ARC set records what our gateway saw on arrival; its seal verifying is not a check of the sender. */}
                  {v.ours
                    ? <span className="rounded border border-slate-500/40 px-1.5 py-0 text-[10px] font-semibold uppercase text-slate-300">what we recorded</span>
                    : <span className={cn("rounded border px-1.5 py-0 text-[10px] font-semibold uppercase", v.result === "pass" ? "border-emerald-500/40 text-emerald-300" : v.result === "fail" ? "border-rose-500/40 text-rose-300" : "border-amber-500/40 text-amber-300")}>{v.result}</span>}
                </div>
                {v.ours && <div className="pl-3 font-sans text-[11px] text-slate-400">Our own mail system's record of the results it saw when the message arrived. It describes the message; it does not vouch for the sender. To mark a result, use our gateway's Authentication-Results line in the source.</div>}
                {v.lines.map((l, j) => <div key={j} className="break-all pl-3 text-slate-300">{l}</div>)}
              </li>
            ))}
          </ul>
        </>)}
      </Running>
    </Section>
  );
}

/** R3 G9: only the terms that appear in this case's data (R6: every level; neutral definitions at advanced and expert). */
export function Glossary({ terms }: { terms: { term: string; def: string }[] }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="rounded-lg border border-border bg-bg/40">
      <button type="button" aria-expanded={open} onClick={() => setOpen(o => !o)} className="flex w-full items-center justify-between px-3 py-2 text-left text-[11.5px] font-semibold text-slate-300 hover:text-white">
        Terms in this case<span aria-hidden className="text-slate-500">{open ? "Hide" : "Show"}</span>
      </button>
      {open && (
        <dl className="space-y-1.5 border-t border-border px-3 py-2 text-[11.5px] leading-snug">
          {terms.map(t => <div key={t.term}><dt className="font-mono font-semibold text-cyber-300">{t.term}</dt><dd className="text-slate-300">{t.def}</dd></div>)}
        </dl>
      )}
    </section>
  );
}

"use client";
/**
 * Tier-3 "Reported messages" window (Tal, 2026-12-06): a user pressed "Report phishing"; the analyst sees the
 * message as the user received it and investigates: raw headers, Safe Links decoding, URL and file sandboxes,
 * WHOIS and DNS lookups, the message trace and who clicked (proxy and sign-in logs). Nothing beyond the message
 * itself is shown until the analyst asks for it, and the grade counts what was checked.
 * Evidence upgrade (Tal, 2026-12-08): no parsed authentication summary, no pass/fail pills and no sandbox
 * verdict. The analyst fills an authentication worksheet and cites the identifiers behind the verdict; the
 * server grades both, and the debrief (true worksheet, real evidence) only arrives after the decision.
 * The body is drawn from structured blocks, never from raw HTML. This file imports only the client-safe module.
 */
import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Check, FileText, FlaskConical, Globe, Image as ImageIcon, Inbox, Link2, Mail, MousePointerClick, Paperclip, QrCode, Search, Users, X } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  ACTION_LABEL, EMPTY_WORKSHEET, FAILED_CONTROLS, FAILED_LABEL, STEP_LABEL, VERDICT_LABEL, WS_FIELDS, domainsInLookup, evidenceLabel, hostOf, senderDomains,
  type Block, type DomainFacts, type EvidenceRef, type EvidenceStatus, type FailedControl, type Lookup, type PhishDecisionInput, type PhishDecisionResult, type PhishReportState,
  type PhishSample, type PhishVerdict, type PublicPhishReport, type ResponseAction, type SandboxReport, type Seg, type StepKey, type Tone, type Worksheet,
} from "@/lib/team/phish/public";

export type { PhishDecisionInput, PhishDecisionResult, PhishReportState };

type Tab = "message" | "headers" | "links" | "domains" | "trace";
const TABS: { id: Tab; label: string; Icon: typeof Mail }[] = [
  { id: "message", label: "Message", Icon: Mail },
  { id: "headers", label: "Headers", Icon: FileText },
  { id: "links", label: "Links and files", Icon: Link2 },
  { id: "domains", label: "Domains", Icon: Globe },
  { id: "trace", label: "Trace and clicks", Icon: Users },
];

const TONE: Record<Tone, { bar: string; btn: string; text: string; bg: string }> = {
  blue: { bar: "bg-[#1f5fbf]", btn: "bg-[#1f5fbf] text-white", text: "text-[#1f5fbf]", bg: "from-[#1f5fbf] to-[#4b8be0]" },
  green: { bar: "bg-[#1d7f55]", btn: "bg-[#1d7f55] text-white", text: "text-[#1d7f55]", bg: "from-[#1d7f55] to-[#3fae7c]" },
  slate: { bar: "bg-[#3b4656]", btn: "bg-[#3b4656] text-white", text: "text-[#3b4656]", bg: "from-[#3b4656] to-[#66758a]" },
  amber: { bar: "bg-[#c77d12]", btn: "bg-[#c77d12] text-white", text: "text-[#a8670c]", bg: "from-[#c77d12] to-[#e5a443]" },
  violet: { bar: "bg-[#5b3fc4]", btn: "bg-[#5b3fc4] text-white", text: "text-[#5b3fc4]", bg: "from-[#5b3fc4] to-[#8b72e6]" },
  red: { bar: "bg-[#c4373b]", btn: "bg-[#c4373b] text-white", text: "text-[#c4373b]", bg: "from-[#c4373b] to-[#ec6d61]" },
  teal: { bar: "bg-[#13827f]", btn: "bg-[#13827f] text-white", text: "text-[#13827f]", bg: "from-[#13827f] to-[#3cb6ad]" },
};

const fmtTime = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC";
const ago = (date: string | null, ref: string) => {
  if (!date) return "";
  const d = Math.round((Date.parse(ref) - Date.parse(date)) / 86_400_000);
  return d < 1 ? "today" : d < 60 ? `${d} day${d === 1 ? "" : "s"} ago` : d < 730 ? `${Math.round(d / 30)} months ago` : `${Math.round(d / 365)} years ago`;
};
const initials = (name: string) => name.split(/[\s|]+/).filter(w => /^[A-Za-z]/.test(w)).slice(0, 2).map(w => w[0].toUpperCase()).join("");

interface Ctx { done: Set<StepKey>; results: Map<StepKey, Lookup | null>; run: (s: StepKey) => void }


// ── message body ───────────────────────────────────────────────────────────────

function FakeQr({ seed }: { seed: string }) {
  // A drawn QR look-alike (not scannable): finder squares plus a pattern from the link.
  const n = 25;
  let h = 2166136261;
  const bits: boolean[] = [];
  for (let i = 0; i < n * n; i++) { h ^= seed.charCodeAt(i % seed.length) + i; h = Math.imul(h, 16777619) >>> 0; bits.push((h & 7) < 3); }
  const finder = (x: number, y: number) => [0, 18].some(fx => [0, 18].some(fy => !(fx === 18 && fy === 18) && x >= fx && x < fx + 7 && y >= fy && y < fy + 7));
  const ring = (x: number, y: number) => { const fx = x >= 18 ? 18 : 0, fy = y >= 18 ? 18 : 0; const dx = x - fx, dy = y - fy; return dx === 0 || dy === 0 || dx === 6 || dy === 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4); };
  return (
    <svg viewBox={`0 0 ${n} ${n}`} className="h-36 w-36" role="img" aria-label="QR code">
      <rect width={n} height={n} fill="#fff" />
      {Array.from({ length: n * n }, (_, i) => { const x = i % n, y = Math.floor(i / n); return (finder(x, y) ? ring(x, y) : bits[i]) ? <rect key={i} x={x} y={y} width={1} height={1} fill="#111" /> : null; })}
    </svg>
  );
}

function Body({ r, ctx, onOpen }: { r: PublicPhishReport; ctx: Ctx; onOpen: (id: string) => void }) {
  const [hover, setHover] = useState<string | null>(null);
  const [pics, setPics] = useState(false);
  const m = r.message;
  const hoverOf = (id: string) => { const l = m.links.find(x => x.id === id); return l ? (l.wrapped ?? l.href) : null; };
  const hv = (id: string) => ({ onMouseEnter: () => setHover(hoverOf(id)), onMouseLeave: () => setHover(null), onFocus: () => setHover(hoverOf(id)), onBlur: () => setHover(null) });
  const segs = (ss: Seg[]) => ss.map((s, i) => typeof s === "string" ? <span key={i}>{s}</span>
    : <button key={i} type="button" className="text-[#1f5fbf] underline underline-offset-2" {...hv(s.link)} onClick={() => onOpen(s.link)}>{s.text ?? m.links.find(x => x.id === s.link)?.text}</button>);
  const hasImg = m.blocks.some(b => b.k === "img");
  const block = (b: Block, i: number) => {
    switch (b.k) {
      case "brand": return (
        <div key={i} className="mb-4 flex items-center gap-3">
          <span className={cn("h-7 w-1.5 rounded", TONE[b.tone].bar)} aria-hidden="true" />
          <span className={cn("text-lg font-bold tracking-tight", TONE[b.tone].text)}>{b.name}</span>
          {b.tagline && <span className="text-xs text-slate-500">{b.tagline}</span>}
        </div>);
      case "img": return pics ? (
        <div key={i} className={cn("mb-4 flex h-20 flex-col justify-center rounded bg-gradient-to-r px-5 text-white", TONE[b.tone].bg, b.link && "cursor-pointer")} {...(b.link ? hv(b.link) : {})} onClick={() => b.link && onOpen(b.link)}>
          <span className="text-xl font-bold tracking-tight">{b.text}</span>{b.sub && <span className="text-xs opacity-90">{b.sub}</span>}
        </div>) : (
        <div key={i} className="mb-4 flex h-20 items-center justify-center gap-2 rounded border border-dashed border-slate-300 bg-slate-50 text-[12px] text-slate-400">
          <ImageIcon className="h-4 w-4" aria-hidden="true" />{b.alt}
        </div>);
      case "h": return <h4 key={i} className="mb-3 text-[17px] font-semibold text-slate-900">{b.text}</h4>;
      case "p": return <p key={i} className="mb-3 text-[14px] leading-relaxed text-slate-800">{segs(b.segs)}</p>;
      case "small": return <p key={i} className="mt-4 text-[11px] leading-relaxed text-slate-500">{segs(b.segs)}</p>;
      case "button": return (
        <div key={i} className="my-4"><button type="button" className={cn("rounded px-5 py-2.5 text-[14px] font-semibold shadow-sm", TONE[b.tone].btn)} {...hv(b.link)} onClick={() => onOpen(b.link)}>{b.text}</button></div>);
      case "qr": {
        const key = `link:${b.link}` as StepKey;
        const res = ctx.results.get(key);
        return (
          <div key={i} className="my-4 flex items-end gap-4">
            <div className="rounded border border-slate-200 p-2"><FakeQr seed={m.links.find(x => x.id === b.link)?.href ?? b.link} /></div>
            <div className="space-y-2 pb-1">
              <p className="text-xs text-slate-500">{b.caption}</p>
              {!ctx.done.has(key)
                ? <button type="button" onClick={() => ctx.run(key)} className="inline-flex items-center gap-1.5 rounded border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50"><QrCode className="h-3.5 w-3.5" aria-hidden="true" /> Decode the QR code</button>
                : <p className="max-w-sm break-all rounded bg-slate-100 px-2 py-1 font-mono text-[11px] text-slate-800">{res?.kind === "link" ? res.href : ""}</p>}
            </div>
          </div>);
      }
      case "facts": return (
        <table key={i} className="mb-3 text-[13px]"><tbody>{b.rows.map(([k, v]) => <tr key={k}><td className="pr-4 align-top text-slate-500">{k}</td><td className="font-medium text-slate-900">{v}</td></tr>)}</tbody></table>);
      case "sig": return <div key={i} className="mt-4 text-[13px] leading-snug text-slate-700">{b.lines.map(l => <div key={l}>{l}</div>)}</div>;
      case "quote": return (
        <div key={i} className="mt-5 border-l-2 border-slate-300 pl-3 text-[13px] text-slate-600"><div className="mb-1 text-[12px] text-slate-500">{b.head}</div>{segs(b.segs)}</div>);
    }
  };
  return (
    <div className="overflow-hidden rounded-lg border border-slate-300 bg-white text-slate-900 shadow-inner">
      {m.external && <div className="border-b border-amber-200 bg-amber-50 px-4 py-1.5 text-[11px] font-semibold text-amber-800">[External] This message came from outside the organization. Be careful with links and attachments.</div>}
      {hasImg && !pics && <div className="flex items-center gap-2 border-b border-slate-200 bg-slate-50 px-4 py-1.5 text-[11px] text-slate-600">Some pictures in this message were not downloaded, to protect your privacy.<button type="button" onClick={() => setPics(true)} className="font-semibold text-[#1f5fbf] hover:underline">Show pictures</button></div>}
      <div className="border-b border-slate-200 px-6 py-4">
        <h3 className="mb-3 text-[18px] font-semibold text-slate-900">{m.subject}</h3>
        <div className="flex items-start gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-slate-200 text-[12px] font-bold text-slate-600" aria-hidden="true">{initials(m.fromName)}</span>
          <div className="min-w-0 flex-1 text-[13px]">
            <div className="flex flex-wrap items-baseline gap-x-2"><span className="font-semibold text-slate-900">{m.fromName}</span><span className="text-slate-500">&lt;{m.fromAddr}&gt;</span><span className="ml-auto text-[12px] text-slate-500">{fmtTime(m.date)}</span></div>
            <div className="text-[12px] text-slate-500">To: {m.to.join("; ")}{m.cc?.length ? ` · Cc: ${m.cc.join("; ")}` : ""}</div>
            {m.replyTo && <div className="text-[12px] text-slate-500">Reply to: {m.replyTo}</div>}
          </div>
        </div>
        {m.attachments.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {m.attachments.map(a => (
              <span key={a.name} className="inline-flex items-center gap-2 rounded border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-[12px] text-slate-800">
                <Paperclip className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />{a.name}<span className="text-slate-500">{Math.max(1, Math.round(a.size / 1024))} KB</span>
              </span>))}
          </div>)}
      </div>
      <div className="px-6 py-5">{m.blocks.map(block)}</div>
      <div className="min-h-7 break-all border-t border-slate-200 bg-slate-50 px-3 py-1 font-mono text-[11px] text-slate-600" aria-live="polite">{hover ?? "Point at a link to see where it goes."}</div>
    </div>
  );
}

// ── headers: raw, as the mailbox holds them ──────────────────────────────────────

function Headers({ r }: { r: PublicPhishReport }) {
  return (
    <div className="space-y-2 text-[12px]">
      <p className="text-slate-400">The Internet headers as Exchange Online stored them, newest hop first. Read the Received chain from the bottom up to find the server that handed the message to our gateway.</p>
      <pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-all rounded border border-border/50 bg-black/40 p-3 font-mono text-[11px] leading-relaxed text-slate-200">
        {r.headers.map(([k, v], i) => <span key={i}><span className="text-cyber-300">{k}:</span> {v}{"\n"}</span>)}
      </pre>
    </div>
  );
}

// ── links and files ─────────────────────────────────────────────────────────────

function Tool({ onClick, Icon, children }: { onClick: () => void; Icon: typeof Search; children: React.ReactNode }) {
  return <button type="button" onClick={onClick} className="inline-flex items-center gap-1.5 rounded border border-cyber-400/50 bg-cyber-500/10 px-2.5 py-1 text-[11px] font-semibold text-cyber-200 hover:bg-cyber-500/20"><Icon className="h-3.5 w-3.5" aria-hidden="true" />{children}</button>;
}

const Kv = ({ rows }: { rows: [string, React.ReactNode][] }) => (
  <table className="w-full"><tbody>{rows.map(([k, v]) => (
    <tr key={k} className="align-top"><td className="w-36 py-0.5 pr-2 text-slate-400">{k}</td><td className="break-all py-0.5 font-mono text-slate-100">{v}</td></tr>))}
  </tbody></table>
);

/** A raw sandbox report: what the sandbox saw. No verdict, no colour by outcome. */
function SandboxView({ rep }: { rep: SandboxReport }) {
  const sub = "mt-2 mb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400";
  return (
    <div className="mt-2 rounded border border-border/40 bg-black/30 p-2 text-[11px]">
      <Kv rows={[["Target", rep.target], ["Environment", <span key="e" className="font-sans text-slate-300">{rep.env}</span>]]} />
      {rep.redirects && (<>
        <p className={sub}>Redirect chain</p>
        <ol className="space-y-0.5 font-mono">{rep.redirects.map((x, i) => <li key={i} className="break-all text-slate-200"><span className="mr-2 text-slate-500">{x.status}</span>{x.url}</li>)}</ol>
      </>)}
      {rep.finalTitle && <Kv rows={[["Final page title", rep.finalTitle], ["Screenshot", <span key="s" className="font-sans text-slate-300">{rep.screenshot}</span>], ["Form submits to", rep.formAction ?? "(no form)"],
        ["TLS certificate", rep.tls ? `${rep.tls.subject}, issued by ${rep.tls.issuer} on ${rep.tls.issued}` : "(none: plain HTTP or no page)"]]} />}
      {rep.download && <Kv rows={[["Download", `${rep.download.name} (${rep.download.type}, ${rep.download.size.toLocaleString("en-GB")} bytes)`], ["SHA-256", rep.download.sha256]]} />}
      {rep.requests && rep.requests.length > 0 && (<>
        <p className={sub}>HTTP requests</p>
        <table className="w-full font-mono"><tbody>{rep.requests.map((q, i) => <tr key={i} className="align-top text-slate-200"><td className="pr-2 text-slate-500">{q.method}</td><td className="pr-2">{q.status || "-"}</td><td className="pr-2 text-slate-400">{q.type}</td><td className="break-all">{q.url}</td></tr>)}</tbody></table>
      </>)}
      {rep.file && (<>
        <p className={sub}>File</p>
        <Kv rows={[["Type", rep.file.type], ["Size", `${rep.file.size.toLocaleString("en-GB")} bytes`], ["SHA-256", rep.file.sha256], ...((rep.file.contents ?? []).map((c, i) => [i ? "" : "Contents", c] as [string, string]))]} />
      </>)}
      {rep.processes && (<>
        <p className={sub}>Process tree</p>
        {rep.processes.length === 0 ? <p className="text-slate-400">No process started.</p> : (
          <table className="w-full font-mono"><tbody>{rep.processes.map(p => <tr key={p.pid} className="align-top text-slate-200"><td className="pr-2 text-slate-500">{p.ppid} &gt; {p.pid}</td><td className="pr-2">{p.image}</td><td className="break-all text-slate-300">{p.cmd}</td></tr>)}</tbody></table>)}
      </>)}
      {rep.dropped && (<>
        <p className={sub}>Files written</p>
        {rep.dropped.length === 0 ? <p className="text-slate-400">None.</p> : <ul className="font-mono">{rep.dropped.map(d => <li key={d.path} className="break-all text-slate-200">{d.path} · {d.size.toLocaleString("en-GB")} bytes · {d.sha256}</li>)}</ul>}
      </>)}
      {rep.network && (<>
        <p className={sub}>Network</p>
        {rep.network.length === 0 ? <p className="text-slate-400">No connections.</p> : <ul className="font-mono">{rep.network.map((n, i) => <li key={i} className="break-all text-slate-200">{n.proto} {n.dst}:{n.port} · <span className="font-sans text-slate-300">{n.detail}</span></li>)}</ul>}
      </>)}
    </div>
  );
}

function Links({ r, ctx, focus }: { r: PublicPhishReport; ctx: Ctx; focus: string | null }) {
  const m = r.message;
  return (
    <div className="space-y-4 text-[12px]">
      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">Links ({m.links.length})</p>
        {m.links.length === 0 && <p className="text-slate-400">No links in this message.</p>}
        {m.links.map(l => {
          const key = `link:${l.id}` as StepKey, sKey = `sbx:${l.id}` as StepKey;
          const res = ctx.results.get(key), sres = ctx.results.get(sKey);
          const href = res?.kind === "link" ? res.href : null;
          const q = (() => { try { return href ? [...new URL(href).searchParams.entries()] : []; } catch { return []; } })();
          return (
            <div key={l.id} className={cn("mb-2 rounded border p-3", focus === l.id ? "border-cyber-400/70 bg-cyber-500/10" : "border-border/50 bg-black/20")}>
              <div className="text-slate-400">Link {l.id} · shown as <span className="text-slate-100">&quot;{l.text}&quot;</span></div>
              <div className="mt-1 break-all font-mono text-[11px] text-slate-300">{l.wrapped ?? l.href}</div>
              <div className="mt-2 flex flex-wrap gap-2">
                {!href && <Tool Icon={Search} onClick={() => ctx.run(key)}>{l.wrapped ? "Decode Safe Links" : "Inspect the link"}</Tool>}
                {sres?.kind !== "sandbox" && <Tool Icon={FlaskConical} onClick={() => ctx.run(sKey)}>Open in the URL sandbox</Tool>}
              </div>
              {href && (
                <div className="mt-2 rounded border border-border/40 bg-black/30 p-2">
                  <div className="text-slate-400">Real target</div>
                  <div className="break-all font-mono text-slate-100">{href}</div>
                  <div className="mt-1 text-slate-400">Host <span className="font-mono text-white">{hostOf(href)}</span>{/^http:/.test(href) && <span className="ml-2 text-slate-300">(plain HTTP)</span>}</div>
                  {q.length > 0 && <table className="mt-2 font-mono text-[11px]"><tbody>{q.map(([k, v]) => <tr key={k}><td className="pr-3 align-top text-slate-500">{k}</td><td className="break-all text-slate-200">{v}</td></tr>)}</tbody></table>}
                </div>)}
              {sres?.kind === "sandbox" && <SandboxView rep={sres.report} />}
            </div>);
        })}
      </div>
      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">Attachments ({m.attachments.length})</p>
        {m.attachments.length === 0 && <p className="text-slate-400">No attachments.</p>}
        {m.attachments.map(a => {
          const key = `att:${a.name}` as StepKey;
          const res = ctx.results.get(key);
          return (
            <div key={a.name} className="mb-2 rounded border border-border/50 bg-black/20 p-3">
              <div className="font-semibold text-slate-100">{a.name}</div>
              <div className="text-slate-400">{a.type} · {a.size.toLocaleString("en-GB")} bytes</div>
              <div className="mt-1 break-all font-mono text-[11px] text-slate-300">SHA-256 {a.sha256}</div>
              {res?.kind !== "sandbox" ? <div className="mt-2"><Tool Icon={FlaskConical} onClick={() => ctx.run(key)}>Detonate in the file sandbox</Tool></div> : <SandboxView rep={res.report} />}
            </div>);
        })}
      </div>
    </div>
  );
}

// ── domains: WHOIS and DNS ──────────────────────────────────────────────────────

const NO_REC = (v: string) => !v || v.startsWith("(");
function DnsRecords({ f, includes }: { f: DomainFacts; includes: [string, string][] }) {
  if (/^\d/.test(f.domain)) return null;
  const rows: [string, string, string][] = [];
  rows.push([`${f.domain}.`, "A", NO_REC(f.a) ? "; no answer" : f.a]);
  for (const mx of f.mx) rows.push([`${f.domain}.`, "MX", NO_REC(mx) ? "; no answer" : `10 ${mx}.`]);
  rows.push([`${f.domain}.`, "TXT", NO_REC(f.spf) ? "; no SPF record" : `"${f.spf}"`]);
  rows.push([`_dmarc.${f.domain}.`, "TXT", NO_REC(f.dmarc) ? "; NXDOMAIN" : `"${f.dmarc}"`]);
  for (const [n, v] of f.txt ?? []) rows.push([`${n}.`, "TXT", `"${v}"`]);
  return (
    <div className="mt-2">
      <p className="mb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">DNS</p>
      <pre className="overflow-auto whitespace-pre-wrap break-all rounded bg-black/40 p-2 font-mono text-[10.5px] leading-relaxed text-slate-200">
        {rows.map(([n, t, v]) => `${n}  3600  IN  ${t}  ${v}`).join("\n")}
        {includes.length > 0 && `\n; SPF includes, resolved\n${includes.map(([n, v]) => `${n}.  3600  IN  TXT  "${v}"`).join("\n")}`}
      </pre>
    </div>
  );
}

function Domains({ r, ctx }: { r: PublicPhishReport; ctx: Ctx }) {
  const found = [...ctx.results.values()].flatMap(x => domainsInLookup(x));
  const list = [...new Set([...senderDomains(r), ...found])];
  return (
    <div className="space-y-2 text-[12px]">
      <p className="text-slate-400">Domains and addresses from the sender fields{found.length ? " and the checks you ran" : ". Decode a link, run a sandbox or search the proxy log to add more"}. DKIM keys are listed under selector._domainkey.</p>
      <div className="grid gap-3 md:grid-cols-2">
        {list.map(d => {
          const key = `domain:${d}` as StepKey;
          const res = ctx.results.get(key);
          const f = res?.kind === "domain" ? res.facts : undefined;
          return (
            <div key={d} className="rounded border border-border/50 bg-black/20 p-3">
              <div className="mb-2 flex items-center gap-2"><Globe className="h-3.5 w-3.5 text-cyber-300" aria-hidden="true" /><span className="font-mono font-bold text-white">{d}</span>
                {!ctx.done.has(key) && <span className="ml-auto"><Tool Icon={Search} onClick={() => ctx.run(key)}>WHOIS and DNS</Tool></span>}</div>
              {ctx.done.has(key) && (f && res?.kind === "domain" ? (<>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-widest text-slate-400">WHOIS</p>
                <Kv rows={[["Created", f.registered ? `${f.registered} (${ago(f.registered, r.reportedAt)})` : "n/a (address block)"], ["Registrar", f.registrar], ["Network", `${f.a} · ${f.hosting}`]]} />
                <DnsRecords f={f} includes={res.includes} />
              </>) : <p className="text-slate-400">No record for this domain.</p>)}
            </div>);
        })}
      </div>
    </div>
  );
}

// ── trace and clicks ────────────────────────────────────────────────────────────

function Trace({ ctx }: { ctx: Ctx }) {
  const t = ctx.results.get("trace"), c = ctx.results.get("clicks");
  return (
    <div className="space-y-4 text-[12px]">
      <div>
        <div className="mb-1.5 flex items-center gap-2"><p className="text-[10px] font-semibold uppercase tracking-widest text-slate-400">Message trace</p>{t?.kind !== "trace" && <Tool Icon={Search} onClick={() => ctx.run("trace")}>Run message trace</Tool>}</div>
        {t?.kind === "trace" && (
          <div className="rounded border border-border/50 bg-black/20 p-3">
            <p className="text-slate-200"><b className="text-white">{t.trace.inbox + t.trace.junk + t.trace.quarantined}</b> mailboxes got the same message: {t.trace.inbox} in the inbox, {t.trace.junk} in junk, {t.trace.quarantined} quarantined.</p>
            <p className="mt-1 break-all font-mono text-[11px] text-slate-300">{t.trace.recipients.join(", ")}{t.trace.inbox + t.trace.junk + t.trace.quarantined > t.trace.recipients.length ? ` and ${t.trace.inbox + t.trace.junk + t.trace.quarantined - t.trace.recipients.length} more` : ""}</p>
          </div>)}
      </div>
      <div>
        <div className="mb-1.5 flex items-center gap-2"><p className="text-[10px] font-semibold uppercase tracking-widest text-slate-400">Who clicked or opened it</p>{c?.kind !== "clicks" && <Tool Icon={MousePointerClick} onClick={() => ctx.run("clicks")}>Search proxy and sign-in logs</Tool>}</div>
        {c?.kind === "clicks" && (c.clicks.length === 0 ? <p className="text-slate-300">No user reached the link or opened the file.</p> : (
          <div className="space-y-2">
            {c.clicks.map((k, i) => (
              <div key={i} className="rounded border border-border/50 bg-black/20 p-2 font-mono text-[11px] text-slate-200">
                <div><span className="text-white">{k.user}</span> · {fmtTime(k.at)} · {k.kind === "attachment" ? "opened the file" : `visited ${k.host}`} · form sent: {k.posted ? "yes" : "no"}</div>
                {k.proxyLog && k.proxyLog.length > 0 && (
                  <table className="mt-1 w-full"><tbody>{k.proxyLog.map((p, j) => (
                    <tr key={j} className="align-top"><td className="pr-2 text-slate-500">{new Date(p.at).toISOString().slice(11, 19)}</td><td className="pr-2">{p.method}</td><td className="pr-2">{p.status}</td><td className="pr-2 text-slate-400">{p.bytes.toLocaleString("en-GB")} B</td><td className="break-all">{p.url}</td></tr>))}
                  </tbody></table>)}
                <div className="mt-1 text-slate-300">Sign-in after: {k.signIn ? `${fmtTime(k.signIn.at)} from ${k.signIn.ip} (${k.signIn.country}), ${k.signIn.result}, ${k.signIn.app}` : "none"}</div>
              </div>))}
          </div>))}
      </div>
    </div>
  );
}

// ── decision: worksheet, verdict, the evidence behind it ─────────────────────────

const VERDICTS: PhishVerdict[] = ["malicious", "spam", "legitimate", "simulation"];
const ACTIONS: ResponseAction[] = ["purge", "block_sender", "block_url", "reset_users", "check_hosts", "notify_user"];
const inputCls = "mt-1 w-full rounded border border-border/60 bg-black/30 px-2 py-1 font-mono text-[12px] text-slate-100";

function WorksheetForm({ r, w, set, locked }: { r: PublicPhishReport; w: Worksheet; set: (w: Worksheet) => void; locked: boolean }) {
  const toggle = (x: FailedControl) => set({ ...w, failed: x === "none" ? (w.failed.includes("none") ? [] : ["none"]) : (w.failed.includes(x) ? w.failed.filter(y => y !== x) : [...w.failed.filter(y => y !== "none"), x]) });
  return (
    <fieldset disabled={locked} className="space-y-2">
      <legend className="mb-1 text-slate-400">Authentication worksheet: prove it from the headers and the DNS records</legend>
      <div className="grid gap-2 sm:grid-cols-2">
        {WS_FIELDS.filter(f => f.key !== "failed").map(f => (
          <label key={f.key} className="block">
            <span className="text-slate-200">{f.label}</span> <span className="text-[11px] text-slate-500">{f.help}</span>
            {f.options ? (
              <select value={w[f.key] as string} onChange={e => set({ ...w, [f.key]: e.target.value })} className={inputCls}>
                <option value="">Choose</option>
                {f.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            ) : <input value={w[f.key] as string} onChange={e => set({ ...w, [f.key]: e.target.value })} className={inputCls} placeholder={f.key === "sendingIp" ? "a.b.c.d" : f.key === "dkimDomain" ? "domain or none" : "domain"} name={`${r.id}-${f.key}`} autoComplete="off" />}
          </label>))}
      </div>
      <div>
        <span className="text-slate-200">Which control failed</span> <span className="text-[11px] text-slate-500">pick every one that applies</span>
        <div className="mt-1 grid gap-1 sm:grid-cols-2">
          {FAILED_CONTROLS.map(x => <label key={x} className="flex cursor-pointer items-center gap-2 text-slate-200"><input type="checkbox" className="accent-cyan-400" checked={w.failed.includes(x)} onChange={() => toggle(x)} />{FAILED_LABEL[x]}</label>)}
        </div>
        <input value={w.why} onChange={e => set({ ...w, why: e.target.value })} className={cn(inputCls, "font-sans")} placeholder="Why: the record or header that shows it" />
      </div>
    </fieldset>
  );
}

function Decision({ r, results, decided, onDecide }: { r: PublicPhishReport; results: Map<StepKey, Lookup | null>; decided: PhishDecisionResult | null; onDecide: (d: PhishDecisionInput, steps: StepKey[]) => Promise<PhishDecisionResult | null> }) {
  const [w, setW] = useState<Worksheet>(EMPTY_WORKSHEET);
  const [v, setV] = useState<PhishVerdict | null>(decided?.verdict ?? null);
  const [acts, setActs] = useState<ResponseAction[]>(decided?.actions ?? []);
  const [cite, setCite] = useState<EvidenceRef[]>([]);
  const [reply, setReply] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const result = decided;
  const toggle = (a: ResponseAction) => setActs(xs => xs.includes(a) ? xs.filter(x => x !== a) : [...xs, a]);
  const steps = [...results.keys()];
  // What can be cited: worksheet fields already filled, and checks already run.
  const filled = WS_FIELDS.filter(f => (f.key === "failed" ? w.failed.length > 0 : (w[f.key] as string) !== "")).map(f => `ws:${f.key}` as EvidenceRef);
  const citable: EvidenceRef[] = [...filled, ...steps];
  const valueOf = (e: EvidenceRef) => {
    if (!e.startsWith("ws:")) return "";
    const f = WS_FIELDS.find(x => x.key === e.slice(3));
    if (!f) return "";
    if (f.key === "failed") return w.failed.map(x => FAILED_LABEL[x].split(":")[0]).join(", ");
    const raw = w[f.key] as string;
    return f.options?.find(([k]) => k === raw)?.[1] ?? raw;
  };
  const toggleCite = (e: EvidenceRef) => setCite(xs => xs.includes(e) ? xs.filter(x => x !== e) : [...xs, e]);
  const cited = cite.filter(e => citable.includes(e));
  return (
    <div className="space-y-3 rounded-lg border border-border/60 bg-black/25 p-4 text-[12px]">
      <h4 className="text-sm font-bold text-white">Your decision</h4>
      {!result && <WorksheetForm r={r} w={w} set={setW} locked={busy} />}
      <fieldset>
        <legend className="mb-1 text-slate-400">What is it?</legend>
        <div className="grid gap-1.5 sm:grid-cols-2">
          {VERDICTS.map(x => (
            <label key={x} className={cn("flex cursor-pointer items-center gap-2 rounded border px-2.5 py-1.5", v === x ? "border-cyber-400/70 bg-cyber-500/15 text-white" : "border-border/50 text-slate-300")}>
              <input type="radio" name={`v-${r.id}`} className="accent-cyan-400" checked={v === x} onChange={() => setV(x)} disabled={!!result} />{VERDICT_LABEL[x]}
            </label>))}
        </div>
      </fieldset>
      {!result && (
        <fieldset>
          <legend className="mb-1 text-slate-400">The evidence behind your verdict: tick the findings that prove it (a right call without evidence counts as a guess)</legend>
          {citable.length === 0 ? <p className="text-slate-500">Fill the worksheet or run checks first; then cite them here.</p> : (
            <div className="grid gap-1 sm:grid-cols-2">
              {citable.map(e => (
                <label key={e} className="flex cursor-pointer items-start gap-2 text-slate-200">
                  <input type="checkbox" className="mt-0.5 accent-cyan-400" checked={cite.includes(e)} onChange={() => toggleCite(e)} />
                  <span>{evidenceLabel(e)}{valueOf(e) && <span className="ml-1 font-mono text-[11px] text-slate-400">{valueOf(e)}</span>}</span>
                </label>))}
            </div>)}
        </fieldset>)}
      <fieldset disabled={!!result}>
        <legend className="mb-1 text-slate-400">What do you do?</legend>
        <div className="grid gap-1 sm:grid-cols-2">
          {ACTIONS.map(a => <label key={a} className="flex cursor-pointer items-center gap-2 text-slate-200"><input type="checkbox" className="accent-cyan-400" checked={acts.includes(a)} onChange={() => toggle(a)} />{ACTION_LABEL[a]}</label>)}
        </div>
      </fieldset>
      {!result && acts.includes("notify_user") && (
        <label className="block"><span className="text-slate-400">Reply to {r.reporter}</span>
          <textarea value={reply} onChange={e => setReply(e.target.value)} rows={2} className="mt-1 w-full rounded border border-border/60 bg-black/30 p-2 text-slate-100" placeholder="For example: Thanks for reporting. We checked it and removed it from all mailboxes. If you clicked, tell us now." />
        </label>)}
      {!result && (
        <label className="block"><span className="text-slate-400">What you found</span>
          <textarea value={note} onChange={e => setNote(e.target.value)} rows={2} className="mt-1 w-full rounded border border-border/60 bg-black/30 p-2 text-slate-100" placeholder="The evidence behind your decision" />
        </label>)}
      {!result && <button type="button" disabled={!v || busy} onClick={async () => { if (!v) return; setBusy(true); await onDecide({ verdict: v, actions: acts, reply, note, worksheet: w, evidence: cited }, steps); setBusy(false); }}
        className="rounded bg-cyber-500 px-4 py-2 text-xs font-bold text-black disabled:opacity-40">{busy ? "Submitting..." : "Submit decision"}</button>}
      {result && <Debrief result={result} />}
    </div>
  );
}

const STATUS_TEXT: Record<EvidenceStatus, string> = { confirmed: "Confirmed: right call, backed by evidence", guess: "Guess: right call, but the evidence you cited does not prove it", wrong: "Wrong call" };

function Debrief({ result }: { result: PhishDecisionResult }) {
  const status = result.evidence_status ?? (result.verdict_right ? "confirmed" : "wrong");
  return (
    <div className={cn("space-y-2 rounded border p-3", status === "confirmed" ? "border-emerald-500/50 bg-emerald-500/10" : status === "guess" ? "border-neon-amber/60 bg-neon-amber/10" : "border-severity-high/60 bg-severity-high/10")}>
      <p className="font-bold text-white">{status === "confirmed" ? <Check className="mr-1 inline h-4 w-4" aria-hidden="true" /> : status === "wrong" ? <X className="mr-1 inline h-4 w-4" aria-hidden="true" /> : null}
        Score {result.score}/100 · {STATUS_TEXT[status]} · It was: {VERDICT_LABEL[result.expected_verdict]}</p>
      {result.summary && <p className="text-slate-200">{result.summary}</p>}
      {result.worksheet_rows && (
        <table className="w-full text-[11px]">
          <thead><tr className="text-left text-slate-400"><th className="py-1 pr-2 font-normal">Worksheet</th><th className="pr-2 font-normal">You wrote</th><th className="font-normal">From the records</th></tr></thead>
          <tbody>{result.worksheet_rows.map(row => (
            <tr key={row.field} className="border-t border-border/30 align-top">
              <td className="py-1 pr-2 text-slate-300">{row.right ? <Check className="mr-1 inline h-3 w-3 text-emerald-300" aria-label="right" /> : <X className="mr-1 inline h-3 w-3 text-severity-high" aria-label="wrong" />}{row.label}</td>
              <td className="break-all pr-2 font-mono text-slate-200">{row.given}</td><td className="break-all font-mono text-white">{row.expected}</td>
            </tr>))}</tbody>
        </table>)}
      {result.evidence_key && (
        <p className="text-slate-300">Evidence that proves it ({result.evidence_need ?? 2} needed): {result.evidence_key.map(e => `${evidenceLabel(e)}${result.evidence_valid?.includes(e) ? " (you cited it)" : ""}`).join("; ")}</p>)}
      {result.signs && result.signs.length > 0 && (
        <ul className="space-y-1">{result.signs.map((g, i) => <li key={i} className="text-slate-300"><span className="mr-1 rounded bg-black/30 px-1 font-mono text-[10px] uppercase text-slate-400">{g.where}</span><span className="text-white">{g.what}</span>: {g.why}</li>)}</ul>)}
      {result.missing.length > 0 && <p className="text-slate-200">Missing: {result.missing.map(a => ACTION_LABEL[a]).join("; ")}</p>}
      {result.extra.length > 0 && <p className="text-slate-200">Not needed: {result.extra.map(a => ACTION_LABEL[a]).join("; ")}</p>}
      {result.skipped.length > 0 && <p className="text-slate-200">Not checked: {result.skipped.map(STEP_LABEL).join("; ")}</p>}
    </div>
  );
}

function AnswerKey({ s }: { s: PhishSample }) {
  const t = s.answer.worksheet;
  return (
    <div className="space-y-2 rounded-lg border border-neon-amber/40 bg-neon-amber/5 p-4 text-[12px]">
      <p className="text-[10px] font-semibold uppercase tracking-widest text-neon-amber">Answer key (preview only)</p>
      <p className="font-semibold text-white">{s.title} · {VERDICT_LABEL[s.verdict]} · {s.kind} · {s.difficulty}</p>
      <p className="text-slate-200">{s.answer.summary}</p>
      <p className="font-mono text-[11px] text-slate-300">IP {t.sendingIp} · Return-Path {t.returnPathDomain} · From {t.fromDomain} · DKIM d={t.dkimDomain} · SPF authorises: {t.spfAuthorised} · SPF aligned: {t.spfAligned} · DKIM aligned: {t.dkimAligned} · DMARC p={t.dmarcPolicy} · failed: {t.failed.required.join(", ") || "none"}{t.failed.alsoOk.length ? ` (also fine: ${t.failed.alsoOk.join(", ")})` : ""}</p>
      <ul className="space-y-1">{s.answer.signs.map((g, i) => <li key={i} className="text-slate-300"><span className="mr-1 rounded bg-black/30 px-1 font-mono text-[10px] uppercase text-slate-400">{g.where}</span><span className="text-white">{g.what}</span>: {g.why}</li>)}</ul>
      <p className="text-slate-400">Expected actions: {s.answer.actions.map(a => ACTION_LABEL[a]).join("; ")}</p>
      <p className="text-slate-400">Checks that count: {s.investigation.required.map(STEP_LABEL).join("; ")}</p>
      <p className="text-slate-400">Evidence that confirms ({s.answer.evidence.need} needed): {s.answer.evidence.refs.map(evidenceLabel).join("; ")}</p>
    </div>
  );
}

// ── the window ──────────────────────────────────────────────────────────────────

export function PhishReportWindow({ reports, lookup, onDecide, initial, answers, focusId, onError }: {
  reports: PublicPhishReport[];
  /** Run one check (in a shift: the server records it and answers). */
  lookup: (id: string, step: StepKey) => Promise<Lookup | null> | Lookup | null;
  onDecide: (id: string, d: PhishDecisionInput, steps: StepKey[]) => Promise<PhishDecisionResult | null>;
  /** Checks and decisions already made (after a reload). */
  initial?: Record<string, PhishReportState>;
  /** Preview only: the answer key. */
  answers?: PhishSample[];
  /** Open this report (a new arrival). */
  focusId?: string | null;
  onError?: (msg: string) => void;
}) {
  const [sel, setSel] = useState(focusId ?? reports[0]?.id ?? "");
  const [tab, setTab] = useState<Tab>("message");
  const [focus, setFocus] = useState<string | null>(null);
  const [steps, setSteps] = useState<Record<string, Map<StepKey, Lookup | null>>>(() =>
    Object.fromEntries(Object.entries(initial ?? {}).map(([k, v]) => [k, new Map(v.checks.map(c => [c.step, c.result] as const))])));
  const [done, setDone] = useState<Record<string, PhishDecisionResult>>(() =>
    Object.fromEntries(Object.entries(initial ?? {}).flatMap(([k, v]) => (v.decision ? [[k, v.decision]] : []))));
  const [showKey, setShowKey] = useState(false);
  useEffect(() => { if (focusId) { setSel(focusId); setTab("message"); setFocus(null); } }, [focusId]);
  useEffect(() => { if (!sel && reports[0]) setSel(reports[0].id); }, [reports, sel]);
  const r = useMemo(() => reports.find(x => x.id === sel), [reports, sel]);
  if (!r) return null;
  const rid = r.id;
  const results = steps[rid] ?? new Map<StepKey, Lookup | null>();
  const record = (s: StepKey, v: Lookup | null) => setSteps(m => { const n = new Map(m[rid] ?? []); n.set(s, v); return { ...m, [rid]: n }; });
  const run = async (s: StepKey) => {
    if (results.has(s)) return;
    try { record(s, await lookup(rid, s)); } catch (e) { onError?.((e as Error).message || "That check failed. Try again."); }
  };
  const ctx: Ctx = { done: new Set(results.keys()), results, run: s => { void run(s); } };
  const openTab = (t: Tab) => { setTab(t); if (t === "headers") void run("headers"); };
  const decide = async (d: PhishDecisionInput, st: StepKey[]) => {
    const res = await onDecide(rid, d, st);
    if (res) setDone(x => ({ ...x, [rid]: { ...res, verdict: d.verdict, actions: d.actions } }));
    return res;
  };
  const answer = answers?.find(x => x.id === sel);
  return (
    <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
      <aside className="rounded-lg border border-border/60 bg-black/20">
        <div className="flex items-center gap-2 border-b border-border/50 px-3 py-2.5 text-sm font-bold text-white"><Inbox className="h-4 w-4 text-cyber-300" aria-hidden="true" /> Reported messages <span className="ml-auto font-mono text-xs text-slate-400">{reports.length - Object.keys(done).length} open</span></div>
        <ul>
          {reports.map(x => (
            <li key={x.id}>
              <button type="button" onClick={() => { setSel(x.id); setTab("message"); setFocus(null); }} className={cn("w-full border-b border-border/30 px-3 py-2.5 text-left", x.id === sel ? "bg-cyber-500/10" : "hover:bg-white/5")}>
                <div className="flex items-center gap-2 text-[11px] text-slate-400"><span className="truncate">{x.reporter}</span><span className="ml-auto shrink-0">{fmtTime(x.reportedAt).slice(-9)}</span></div>
                <div className={cn("mt-0.5 truncate text-[12px]", done[x.id] ? "text-slate-500 line-through" : "font-semibold text-white")}>{x.message.subject}</div>
                <div className="mt-0.5 truncate text-[11px] text-slate-500">{x.message.fromName}</div>
              </button>
            </li>))}
        </ul>
      </aside>
      <section className="min-w-0 space-y-3">
        <div className="rounded-lg border border-border/60 bg-black/20 p-3 text-[12px]">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <AlertTriangle className="h-3.5 w-3.5 text-neon-amber" aria-hidden="true" />
            <span><b className="text-white">{r.reporter}</b> reported this message at {fmtTime(r.reportedAt)}</span>
            {answers && <label className="ml-auto flex items-center gap-1.5 text-[11px] text-neon-amber"><input type="checkbox" checked={showKey} onChange={e => setShowKey(e.target.checked)} /> Show answer key</label>}
          </div>
          <p className="mt-1 italic text-slate-200">&quot;{r.reportNote}&quot;</p>
        </div>
        <div role="tablist" aria-label="Reported message" className="flex flex-wrap gap-1">
          {TABS.map(t => (
            <button key={t.id} role="tab" aria-selected={tab === t.id} type="button" onClick={() => openTab(t.id)}
              className={cn("inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold", tab === t.id ? "bg-cyber-500/20 text-white ring-1 ring-cyber-400/60" : "text-slate-400 hover:text-white")}>
              <t.Icon className="h-3.5 w-3.5" aria-hidden="true" />{t.label}
            </button>))}
          <span className="ml-auto self-center font-mono text-[11px] text-slate-500">{[...results.keys()].length} check{[...results.keys()].length === 1 ? "" : "s"} run</span>
        </div>
        <div className="rounded-lg border border-border/60 bg-slate-900/40 p-4">
          {tab === "message" && <Body key={r.id} r={r} ctx={ctx} onOpen={id => { setFocus(id); setTab("links"); }} />}
          {tab === "headers" && <Headers r={r} />}
          {tab === "links" && <Links r={r} ctx={ctx} focus={focus} />}
          {tab === "domains" && <Domains r={r} ctx={ctx} />}
          {tab === "trace" && <Trace ctx={ctx} />}
        </div>
        <Decision key={r.id} r={r} results={results} decided={done[r.id] ?? null} onDecide={decide} />
        {showKey && answer && <AnswerKey s={answer} />}
      </section>
    </div>
  );
}

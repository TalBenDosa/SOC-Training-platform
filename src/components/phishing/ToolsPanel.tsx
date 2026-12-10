"use client";
/**
 * The analyst's technical tools. Every tool lists everything in the case (never only the
 * suspicious items), so opening a tool is investigation, not a hint.
 */
import { useEffect, useMemo, useState } from "react";
import { Code2, FileSearch, Globe, Link2, Mail, Network, QrCode, Search, Server, Play, Loader2, Terminal, ScrollText } from "lucide-react";
import { cn } from "@/lib/utils";
import type { DomainIntel, PhishCase } from "@/lib/phishing/types";
import { collectCase } from "@/lib/phishing/collect";
import { Spot } from "./spots";
import { ageDays, parseUrl, registrableDomain, REPORT_DATE } from "@/lib/phishing/urlTools";

type Tab = "headers" | "urls" | "domains" | "dns" | "ips" | "files" | "qr" | "source" | "trace" | "proxy";

const VERDICT_CLS = {
  malicious: "border-rose-500/50 bg-rose-500/10 text-rose-300",
  suspicious: "border-amber-500/50 bg-amber-500/10 text-amber-300",
  clean: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  unrated: "border-slate-600 bg-slate-700/30 text-slate-300",
} as const;

function KV({ k, v, mono = true }: { k: string; v?: React.ReactNode; mono?: boolean }) {
  if (v === undefined || v === null || v === "") return null;
  return (
    <div className="grid grid-cols-[112px_1fr] gap-2 py-1 text-[12px]">
      <span className="text-slate-400">{k}</span>
      <span className={cn("break-all text-slate-100", mono && "font-mono text-[11.5px]")}>{v}</span>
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

export function ToolsPanel({ c }: { c: PhishCase }) {
  const a = c.artifact;
  const { urls, qrs } = useMemo(() => collectCase(c), [c]);
  const tabs: { id: Tab; label: string; Icon: typeof Mail }[] = [];
  if (a.kind === "email") tabs.push({ id: "headers", label: "Headers", Icon: Mail });
  if (a.kind === "web") tabs.push({ id: "source", label: "Page source", Icon: Code2 });
  if (urls.length || qrs.length) tabs.push({ id: "urls", label: "URLs", Icon: Link2 });
  tabs.push({ id: "domains", label: "Domain lookup", Icon: Globe });
  if (a.kind === "email") tabs.push({ id: "dns", label: "DNS query", Icon: Terminal });
  if (c.tools.ips?.length) tabs.push({ id: "ips", label: "IP lookup", Icon: Network });
  if (a.kind === "email" && a.attachments?.length) tabs.push({ id: "files", label: "Attachments", Icon: FileSearch });
  if (qrs.length) tabs.push({ id: "qr", label: "QR decoder", Icon: QrCode });
  if (c.tools.messageTrace) tabs.push({ id: "trace", label: "Message trace", Icon: Search });
  if (c.tools.proxyLogs?.length) tabs.push({ id: "proxy", label: "Proxy logs", Icon: ScrollText });
  const [tab, setTab] = useState<Tab>(tabs[0].id);
  // A decoded QR payload joins the URL list, so the analyst can break it down and detonate it.
  const [decoded, setDecoded] = useState<Record<number, boolean>>({});
  const allUrls = useMemo(() => [
    ...urls,
    ...qrs.filter((p, i) => decoded[i] && /^https?:\/\//i.test(p) && !urls.some(u => u.url === p)).map(p => ({ url: p, where: "QR code payload" })),
  ], [urls, qrs, decoded]);

  return (
    <div className="flex min-h-0 flex-col">
      <div role="tablist" aria-label="Investigation tools" className="flex flex-wrap gap-1 border-b border-border pb-2">
        {tabs.map(t => (
          <button key={t.id} role="tab" type="button" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
            className={cn("inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-[12px] font-medium transition-colors",
              tab === t.id ? "bg-cyber-400/15 text-cyber-200" : "text-slate-300 hover:bg-white/5")}>
            <t.Icon className="h-3.5 w-3.5" aria-hidden />{t.label}
          </button>
        ))}
      </div>
      <div className="space-y-4 pt-3" role="tabpanel">
        {tab === "headers" && a.kind === "email" && <HeadersTool raw={a.rawHeaders} spots={a.headerSpots} />}
        {tab === "source" && a.kind === "web" && (
          <Section title="View source (excerpt)">
            <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-slate-200">{a.source}</pre>
          </Section>
        )}
        {tab === "urls" && (allUrls.length ? <UrlTool c={c} urls={allUrls} /> : <p className="text-[12px] text-slate-400">No URLs yet. Decode the QR code first.</p>)}
        {tab === "domains" && <DomainTool domains={c.tools.domains} />}
        {tab === "dns" && <DnsTool domains={c.tools.domains} />}
        {tab === "proxy" && c.tools.proxyLogs && (
          <Section title="Web proxy, reporting user, around the click">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[520px] text-left font-mono text-[10.5px]">
                <thead className="text-slate-500"><tr><th className="py-1 pr-2 font-medium">time</th><th className="pr-2 font-medium">user</th><th className="pr-2 font-medium">method</th><th className="pr-2 font-medium">status</th><th className="pr-2 font-medium">url</th><th className="font-medium">category</th></tr></thead>
                <tbody>{c.tools.proxyLogs.map((r, i) => (
                  <tr key={i} className="border-t border-border/50 align-top text-slate-200" title={r.userAgent}>
                    <td className="py-1 pr-2 whitespace-nowrap">{r.time}</td><td className="pr-2">{r.user}</td><td className="pr-2">{r.method}</td><td className="pr-2">{r.status}</td><td className="break-all pr-2">{r.url}</td><td className="text-slate-400">{r.category ?? ""}</td>
                  </tr>))}</tbody>
              </table>
            </div>
          </Section>
        )}
        {tab === "ips" && c.tools.ips?.map(ip => (
          <Section key={ip.ip} title={ip.ip}>
            <KV k="ASN" v={ip.asn} /><KV k="Country" v={ip.country} mono={false} /><KV k="Reverse DNS" v={ip.rdns} />
            <Reputation rep={ip.reputation} />
          </Section>
        ))}
        {tab === "files" && a.kind === "email" && a.attachments?.map(f => <FileTool key={f.spot} f={f} />)}
        {tab === "qr" && <QrTool payloads={qrs} open={decoded} setOpen={setDecoded} />}
        {tab === "trace" && c.tools.messageTrace && (
          <Section title="Message trace (same sender and subject, last 24 hours)">
            <KV k="Recipients" v={String(c.tools.messageTrace.recipients)} />
            <KV k="Delivered" v={String(c.tools.messageTrace.delivered)} />
            <KV k="Clicked" v={c.tools.messageTrace.clicked !== undefined ? String(c.tools.messageTrace.clicked) : undefined} />
            <KV k="Replied" v={c.tools.messageTrace.replied !== undefined ? String(c.tools.messageTrace.replied) : undefined} />
            <KV k="Note" v={c.tools.messageTrace.note} mono={false} />
          </Section>
        )}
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

function HeadersTool({ raw: full, spots = [] }: { raw: string; spots?: { spot: string; header: string; match: string }[] }) {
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
  const stripped = useMemo(() => stripXHeaders(full), [full]);
  const raw = hideX ? stripped.text : full;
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
    const out: React.ReactNode[] = [];
    let pos = 0;
    // Plain text with header names picked out, the way a mail source viewer shows them.
    const plain = (t: string, k: string) => t.split(/(^|\n)([A-Za-z0-9-]+:)/).map((part, j) =>
      j % 3 === 2 ? <span key={`${k}-${j}`} className="font-semibold text-cyber-300">{part}</span> : part);
    ranges.forEach((r, n) => {
      if (r.from > pos) out.push(...plain(raw.slice(pos, r.from), `p${n}`));
      out.push(<Spot key={n} id={r.spot} label={r.label} inline>{raw.slice(r.from, r.to)}</Spot>);
      pos = r.to;
    });
    out.push(...plain(raw.slice(pos), "end"));
    return out;
  }, [raw, spots]);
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
      <div className="flex items-start justify-between gap-3">
        <p className="text-[11.5px] leading-relaxed text-slate-400">The original message source as our gateway received it ({lines} lines). Newest hop on top: the first outside server is the lowest Received line. The verification stamps are not part of this copy: read the identifiers, check them with DNS query, and click a value to flag it.</p>
        <div className="flex shrink-0 flex-col items-end gap-1.5">
          <button type="button" onClick={() => setWide(true)} className="rounded-md border border-border px-2 py-1 text-[11.5px] font-medium text-slate-200 hover:bg-white/5">Full screen</button>
          {xSwitch}
        </div>
      </div>
      {hiddenNote}
      {pre(false)}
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

function UrlTool({ c, urls }: { c: PhishCase; urls: { url: string; where: string }[] }) {
  const [ran, setRan] = useState<Record<string, boolean>>({});
  return (
    <>
      {urls.map(({ url, where }) => {
        const p = parseUrl(url);
        const intel = c.tools.urls.find(u => u.url === url);
        return (
          <Section key={url} title={where}>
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
                <Running label="Open in sandbox browser" done={!!ran[url]} onRun={() => setRan(r => ({ ...r, [url]: true }))}>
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

function Reputation({ rep }: { rep: DomainIntel["reputation"] }) {
  return (
    <div className="mt-1 space-y-1 border-t border-border/60 pt-2">
      <div className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">Reputation</div>
      {rep.map(r => (
        <div key={r.engine} className="flex items-center justify-between gap-2 text-[12px]">
          <span className="text-slate-300">{r.engine}{r.note && <span className="text-slate-500"> · {r.note}</span>}</span>
          <span className={cn("rounded border px-1.5 py-0.5 text-[10.5px] font-semibold uppercase", VERDICT_CLS[r.verdict])}>{r.verdict}</span>
        </div>
      ))}
    </div>
  );
}

function DomainTool({ domains }: { domains: DomainIntel[] }) {
  const [q, setQ] = useState(domains[0]?.domain ?? "");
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
        <datalist id="phish-domains">{domains.map(x => <option key={x.domain} value={x.domain} />)}</datalist>
        <button type="submit" className="inline-flex items-center gap-1 rounded-md bg-cyber-500 px-3 py-1.5 text-[12px] font-semibold text-on-accent hover:bg-cyber-400"><Search className="h-3.5 w-3.5" aria-hidden />Look up</button>
      </form>
      {shown && !d && <p className="text-[12px] text-slate-400">No record for “{shown}” in the intel sources. Try a domain from the case (the list suggests them).</p>}
      {d && (
        <>
          <Section title="WHOIS / RDAP">
            <KV k="Domain" v={d.domain} />
            <KV k="Created" v={d.registered ? `${d.registered}${age !== null ? `  (${age} days before the report, ${REPORT_DATE})` : ""}` : undefined} />
            <KV k="Registrar" v={d.registrar} mono={false} /><KV k="Registrant" v={d.registrant} mono={false} />
            <KV k="Name servers" v={d.nameServers?.join(", ")} /><KV k="First seen" v={d.firstSeen} />
            <KV k="Categories" v={d.categories?.join(", ")} mono={false} />
          </Section>
          <Section title="DNS (A, MX, NS)">
            <KV k="A" v={d.a?.join(", ")} /><KV k="ASN" v={d.asn} mono={false} /><KV k="MX" v={d.mx?.join(", ")} />
            <KV k="NS" v={d.nameServers?.join(", ")} />
            {!d.a && !d.mx && <p className="py-1 text-[12px] text-slate-400">No A or MX records returned.</p>}
          </Section>
          {d.cert && (
            <Section title="TLS certificate">
              <KV k="Subject" v={d.cert.subject} /><KV k="Issuer" v={d.cert.issuer} mono={false} /><KV k="SAN" v={d.cert.san.join(", ")} />
              <KV k="Valid from" v={d.cert.notBefore} /><KV k="Valid to" v={d.cert.notAfter} /><KV k="CT first seen" v={d.cert.ctFirstSeen} />
            </Section>
          )}
          <Section title="Threat intel"><Reputation rep={d.reputation} /></Section>
        </>
      )}
    </>
  );
}

function FileTool({ f }: { f: NonNullable<Extract<PhishCase["artifact"], { kind: "email" }>["attachments"]>[number] }) {
  const [ran, setRan] = useState(false);
  return (
    <Section title={f.name}>
      <KV k="Declared type" v={f.mime} /><KV k="Size" v={f.size} /><KV k="SHA-256" v={f.sha256} />
      <KV k="File magic" v={f.analysis.magic} mono={false} />
      <ul className="list-disc space-y-0.5 py-1 pl-4 text-[12px] text-slate-200">{f.analysis.details.map((d, i) => <li key={i}>{d}</li>)}</ul>
      {f.analysis.sandbox && (
        <div className="border-t border-border/60 pt-2">
          <Running label="Detonate in sandbox" done={ran} onRun={() => setRan(true)}>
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
  const [type, setType] = useState<"TXT" | "MX" | "A">("TXT");
  const [out, setOut] = useState<{ q: string; lines: string[] }[]>([]);
  const run = () => {
    const q = name.trim().toLowerCase().replace(/\.$/, "");
    if (!q) return;
    const lines: string[] = [];
    const dm = /^_dmarc\.(.+)$/.exec(q);
    const dk = /^([^.]+)\._domainkey\.(.+)$/.exec(q);
    const find = (d: string) => domains.find(x => x.domain.toLowerCase() === d);
    if (type === "TXT" && dm) { const d = find(dm[1]); if (d?.dmarc) lines.push(`"${d.dmarc}"`); }
    else if (type === "TXT" && dk) { const d = find(dk[2]); const rec = d?.dkim?.find(k => k.selector.toLowerCase() === dk[1]); if (rec) lines.push(`"${rec.record}"`); }
    else { const d = find(q);
      if (d && type === "TXT" && d.spf) lines.push(`"${d.spf}"`);
      if (d && type === "MX") d.mx?.forEach(m => lines.push(m));
      if (d && type === "A") d.a?.forEach(a => lines.push(a)); }
    setOut(o => [{ q: `${type} ${q}`, lines }, ...o].slice(0, 12));
  };
  return (
    <>
      <form className="flex gap-2" onSubmit={e => { e.preventDefault(); run(); }}>
        <label className="sr-only" htmlFor="dns-type">Record type</label>
        <select id="dns-type" value={type} onChange={e => setType(e.target.value as "TXT" | "MX" | "A")} className="rounded-md border border-border bg-bg px-2 py-1.5 font-mono text-[12px] text-slate-100">
          <option>TXT</option><option>MX</option><option>A</option>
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

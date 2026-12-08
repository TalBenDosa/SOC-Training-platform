"use client";
/**
 * The analyst's technical tools. Every tool lists everything in the case (never only the
 * suspicious items), so opening a tool is investigation, not a hint.
 */
import { useMemo, useState } from "react";
import { Code2, FileSearch, Globe, Link2, Mail, Network, QrCode, Search, Server, ShieldCheck, ShieldX, ShieldAlert, Play, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";
import type { DomainIntel, PhishCase } from "@/lib/phishing/types";
import { parseHeaders } from "@/lib/phishing/headers";
import { collectCase } from "@/lib/phishing/collect";
import { ageDays, parseUrl, registrableDomain, REPORT_DATE } from "@/lib/phishing/urlTools";

type Tab = "headers" | "urls" | "domains" | "ips" | "files" | "qr" | "source" | "trace";

const VERDICT_CLS = {
  malicious: "border-rose-500/50 bg-rose-500/10 text-rose-300",
  suspicious: "border-amber-500/50 bg-amber-500/10 text-amber-300",
  clean: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  unrated: "border-slate-600 bg-slate-700/30 text-slate-300",
} as const;

function AuthPill({ label, v }: { label: string; v?: string }) {
  const cls = v === "pass" ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-300"
    : v === "fail" ? "border-rose-500/60 bg-rose-500/10 text-rose-300"
    : v ? "border-amber-500/50 bg-amber-500/10 text-amber-300" : "border-slate-600 bg-slate-700/30 text-slate-400";
  const Icon = v === "pass" ? ShieldCheck : v === "fail" ? ShieldX : ShieldAlert;
  return (
    <div className={cn("flex items-center justify-between rounded-md border px-2.5 py-1.5", cls)}>
      <span className="text-[11px] font-semibold uppercase tracking-wider">{label}</span>
      <span className="flex items-center gap-1 font-mono text-[12px] font-bold"><Icon className="h-3.5 w-3.5" aria-hidden />{v ?? "absent"}</span>
    </div>
  );
}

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
  if (c.tools.ips?.length) tabs.push({ id: "ips", label: "IP lookup", Icon: Network });
  if (a.kind === "email" && a.attachments?.length) tabs.push({ id: "files", label: "Attachments", Icon: FileSearch });
  if (qrs.length) tabs.push({ id: "qr", label: "QR decoder", Icon: QrCode });
  if (c.tools.messageTrace) tabs.push({ id: "trace", label: "Message trace", Icon: Search });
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
        {tab === "headers" && a.kind === "email" && <HeadersTool raw={a.rawHeaders} />}
        {tab === "source" && a.kind === "web" && (
          <Section title="View source (excerpt)">
            <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-slate-200">{a.source}</pre>
          </Section>
        )}
        {tab === "urls" && (allUrls.length ? <UrlTool c={c} urls={allUrls} /> : <p className="text-[12px] text-slate-400">No URLs yet. Decode the QR code first.</p>)}
        {tab === "domains" && <DomainTool domains={c.tools.domains} />}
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

function HeadersTool({ raw }: { raw: string }) {
  const h = useMemo(() => parseHeaders(raw), [raw]);
  const [view, setView] = useState<"parsed" | "raw">("parsed");
  return (
    <>
      <div className="flex gap-1">
        {(["parsed", "raw"] as const).map(v => (
          <button key={v} type="button" onClick={() => setView(v)} aria-pressed={view === v}
            className={cn("rounded px-2 py-1 text-[11.5px] font-medium", view === v ? "bg-white/10 text-white" : "text-slate-400 hover:text-white")}>
            {v === "parsed" ? "Parsed" : "Raw source"}
          </button>
        ))}
      </div>
      {view === "raw" ? (
        <pre className="max-h-[520px] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-bg/60 p-3 font-mono text-[11px] leading-relaxed text-slate-200">{raw}</pre>
      ) : (
        <>
          <Section title="Authentication results">
            <div className="grid grid-cols-3 gap-2 py-1">
              <AuthPill label="SPF" v={h.auth.spf} /><AuthPill label="DKIM" v={h.auth.dkim} /><AuthPill label="DMARC" v={h.auth.dmarc} />
            </div>
            {h.auth.compauth && <KV k="compauth" v={h.auth.compauth} />}
            <KV k="Full result" v={h.auth.raw} />
          </Section>
          <Section title="Addresses">
            <KV k="From" v={h.get("From")} /><KV k="Reply-To" v={h.get("Reply-To")} /><KV k="Return-Path" v={h.get("Return-Path")} />
            <KV k="To" v={h.get("To")} /><KV k="Message-ID" v={h.get("Message-ID")} /><KV k="Date" v={h.get("Date")} />
            <KV k="X-Mailer" v={h.get("X-Mailer") ?? h.get("User-Agent")} />
          </Section>
          <Section title={`Delivery path (${h.received.length} hops, origin first)`}>
            <ol className="space-y-2 py-1">
              {h.received.map((r, i) => (
                <li key={i} className="flex gap-2 text-[11.5px]">
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-white/10 text-[9px] font-bold text-slate-300">{i + 1}</span>
                  <div className="min-w-0 space-y-0.5 font-mono">
                    <div className="break-all text-slate-100"><span className="text-slate-500">from </span>{r.from || "-"}</div>
                    <div className="break-all text-slate-300"><span className="text-slate-500">by </span>{r.by || "-"} {r.with && <span className="text-slate-500">with {r.with}</span>}</div>
                    <div className="text-slate-400">{r.date}</div>
                  </div>
                </li>
              ))}
            </ol>
          </Section>
        </>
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
            {intel && (intel.redirects?.length || intel.finalUrl || intel.screenshotNote) ? (
              <div className="border-t border-border/60 pt-2">
                <Running label="Detonate in sandbox browser" done={!!ran[url]} onRun={() => setRan(r => ({ ...r, [url]: true }))}>
                  <div className="space-y-1.5">
                    {intel.redirects?.map((r, i) => (
                      <div key={i} className="flex gap-2 font-mono text-[11px]">
                        <span className="w-8 shrink-0 text-amber-300">{r.status}</span><span className="break-all text-slate-200">{r.url}</span>
                      </div>
                    ))}
                    <KV k="Final URL" v={intel.finalUrl} />
                    <KV k="Page title" v={intel.finalTitle} mono={false} />
                    <KV k="Rendered" v={intel.screenshotNote} mono={false} />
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
          <Section title="DNS">
            <KV k="A" v={d.a?.join(", ")} /><KV k="ASN" v={d.asn} mono={false} /><KV k="MX" v={d.mx?.join(", ")} />
            <KV k="SPF (TXT)" v={d.spf} /><KV k="DMARC" v={d.dmarc} />
            {!d.a && !d.mx && !d.spf && !d.dmarc && <p className="py-1 text-[12px] text-slate-400">No DNS records returned.</p>}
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

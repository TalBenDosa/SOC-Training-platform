"use client";
/**
 * Tier-3 "Reported messages" window (Tal, 2026-12-06): a user pressed "Report phishing"; the analyst sees the
 * message as the user received it, reads the headers, the links and files and the domains, and decides.
 * The message body is drawn from structured blocks (library.ts), never from raw HTML.
 */
import { useMemo, useState } from "react";
import { AlertTriangle, Check, FileText, Globe, Inbox, Link2, Mail, Paperclip, QrCode, ShieldAlert, ShieldCheck, ShieldX, X } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  ACTION_LABEL, VERDICT_LABEL, gradePhishDecision, receivedHops,
  type Block, type DomainFacts, type MailLink, type PhishSample, type PhishVerdict, type PublicPhishReport, type ResponseAction, type Seg, type Tone,
} from "@/lib/team/phish/library";

type Tab = "message" | "headers" | "links" | "domains";
const TABS: { id: Tab; label: string; Icon: typeof Mail }[] = [
  { id: "message", label: "Message", Icon: Mail },
  { id: "headers", label: "Headers", Icon: FileText },
  { id: "links", label: "Links and files", Icon: Link2 },
  { id: "domains", label: "Domains", Icon: Globe },
];

const TONE: Record<Tone, { bar: string; btn: string; text: string }> = {
  blue: { bar: "bg-[#1f5fbf]", btn: "bg-[#1f5fbf] text-white", text: "text-[#1f5fbf]" },
  green: { bar: "bg-[#1d7f55]", btn: "bg-[#1d7f55] text-white", text: "text-[#1d7f55]" },
  slate: { bar: "bg-[#3b4656]", btn: "bg-[#3b4656] text-white", text: "text-[#3b4656]" },
  amber: { bar: "bg-[#c77d12]", btn: "bg-[#c77d12] text-white", text: "text-[#a8670c]" },
  violet: { bar: "bg-[#5b3fc4]", btn: "bg-[#5b3fc4] text-white", text: "text-[#5b3fc4]" },
  red: { bar: "bg-[#c4373b]", btn: "bg-[#c4373b] text-white", text: "text-[#c4373b]" },
  teal: { bar: "bg-[#13827f]", btn: "bg-[#13827f] text-white", text: "text-[#13827f]" },
};

const fmtTime = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) + " UTC";
const ago = (date: string | null, ref: string) => {
  if (!date) return "hidden by the registry";
  const d = Math.round((Date.parse(ref) - Date.parse(date)) / 86_400_000);
  return d < 1 ? "today" : d < 60 ? `${d} day${d === 1 ? "" : "s"} ago` : d < 730 ? `${Math.round(d / 30)} months ago` : `${Math.round(d / 365)} years ago`;
};
const hostOf = (href: string) => { try { return new URL(href).host; } catch { return href; } };

// ── message body ───────────────────────────────────────────────────────────────

function FakeQr({ seed }: { seed: string }) {
  // A drawn QR look-alike (not a scannable code): finder squares plus a pattern from the link.
  const n = 25;
  let h = 2166136261;
  const bits: boolean[] = [];
  for (let i = 0; i < n * n; i++) { h ^= seed.charCodeAt(i % seed.length) + i; h = Math.imul(h, 16777619) >>> 0; bits.push((h & 7) < 3); }
  const finder = (x: number, y: number) => [0, 18].some(fx => [0, 18].some(fy => !(fx === 18 && fy === 18) && x >= fx && x < fx + 7 && y >= fy && y < fy + 7));
  const ring = (x: number, y: number) => { const fx = x >= 18 ? 18 : 0, fy = y >= 18 ? 18 : 0; const dx = x - fx, dy = y - fy; return dx === 0 || dy === 0 || dx === 6 || dy === 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4); };
  return (
    <svg viewBox={`0 0 ${n} ${n}`} className="h-36 w-36" role="img" aria-label="QR code">
      <rect width={n} height={n} fill="#fff" />
      {Array.from({ length: n * n }, (_, i) => {
        const x = i % n, y = Math.floor(i / n);
        const on = finder(x, y) ? ring(x, y) : bits[i];
        return on ? <rect key={i} x={x} y={y} width={1} height={1} fill="#111" /> : null;
      })}
    </svg>
  );
}

function Segs({ segs, links, onHover, onOpen }: { segs: Seg[]; links: MailLink[]; onHover: (h: string | null) => void; onOpen: (id: string) => void }) {
  return <>{segs.map((s, i) => {
    if (typeof s === "string") return <span key={i}>{s}</span>;
    const l = links.find(x => x.id === s.link);
    return (
      <button key={i} type="button" className="text-[#1f5fbf] underline underline-offset-2" onMouseEnter={() => onHover(l?.href ?? null)} onMouseLeave={() => onHover(null)} onFocus={() => onHover(l?.href ?? null)} onBlur={() => onHover(null)} onClick={() => onOpen(s.link)}>
        {s.text ?? l?.text}
      </button>
    );
  })}</>;
}

function Body({ r, onOpen, decoded, onDecode }: { r: PublicPhishReport; onOpen: (id: string) => void; decoded: boolean; onDecode: () => void }) {
  const [hover, setHover] = useState<string | null>(null);
  const m = r.message;
  const block = (b: Block, i: number) => {
    switch (b.k) {
      case "brand": return (
        <div key={i} className="-mx-6 -mt-5 mb-4 flex items-center gap-3 px-6 py-3" style={{}}>
          <span className={cn("h-7 w-1.5 rounded", TONE[b.tone].bar)} aria-hidden="true" />
          <span className={cn("text-lg font-bold tracking-tight", TONE[b.tone].text)}>{b.name}</span>
          {b.tagline && <span className="text-xs text-slate-500">{b.tagline}</span>}
        </div>);
      case "h": return <h4 key={i} className="mb-3 text-[17px] font-semibold text-slate-900">{b.text}</h4>;
      case "p": return <p key={i} className="mb-3 text-[14px] leading-relaxed text-slate-800"><Segs segs={b.segs} links={m.links} onHover={setHover} onOpen={onOpen} /></p>;
      case "small": return <p key={i} className="mt-4 text-[11px] leading-relaxed text-slate-500"><Segs segs={b.segs} links={m.links} onHover={setHover} onOpen={onOpen} /></p>;
      case "button": {
        const l = m.links.find(x => x.id === b.link);
        return (
          <div key={i} className="my-4">
            <button type="button" className={cn("rounded px-5 py-2.5 text-[14px] font-semibold shadow-sm", TONE[b.tone].btn)}
              onMouseEnter={() => setHover(l?.href ?? null)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(l?.href ?? null)} onBlur={() => setHover(null)} onClick={() => onOpen(b.link)}>{b.text}</button>
          </div>);
      }
      case "qr": {
        const l = m.links.find(x => x.id === b.link);
        return (
          <div key={i} className="my-4 flex items-end gap-4">
            <div className="rounded border border-slate-200 p-2"><FakeQr seed={l?.href ?? b.link} /></div>
            <div className="space-y-2 pb-1">
              <p className="text-xs text-slate-500">{b.caption}</p>
              {!decoded
                ? <button type="button" onClick={onDecode} className="inline-flex items-center gap-1.5 rounded border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50"><QrCode className="h-3.5 w-3.5" aria-hidden="true" /> Decode the QR code</button>
                : <p className="max-w-sm break-all rounded bg-slate-100 px-2 py-1 font-mono text-[11px] text-slate-800">{l?.href}</p>}
            </div>
          </div>);
      }
      case "facts": return (
        <table key={i} className="mb-3 text-[13px]"><tbody>
          {b.rows.map(([k, v]) => <tr key={k}><td className="pr-4 align-top text-slate-500">{k}</td><td className="font-medium text-slate-900">{v}</td></tr>)}
        </tbody></table>);
      case "sig": return <div key={i} className="mt-4 text-[13px] leading-snug text-slate-700">{b.lines.map(l => <div key={l}>{l}</div>)}</div>;
      case "quote": return (
        <div key={i} className="mt-5 border-l-2 border-slate-300 pl-3 text-[13px] text-slate-600">
          <div className="mb-1 text-[12px] text-slate-500">{b.head}</div>
          <Segs segs={b.segs} links={m.links} onHover={setHover} onOpen={onOpen} />
        </div>);
    }
  };
  return (
    <div className="overflow-hidden rounded-lg border border-slate-300 bg-white text-slate-900 shadow-inner">
      {m.external && <div className="border-b border-amber-200 bg-amber-50 px-4 py-1.5 text-[11px] font-semibold text-amber-800">[External] This message came from outside {r.message.to[0]?.split("@")[1]}. Be careful with links and attachments.</div>}
      <div className="border-b border-slate-200 px-6 py-4">
        <h3 className="mb-2 text-[18px] font-semibold text-slate-900">{m.subject}</h3>
        <div className="flex flex-wrap items-baseline gap-x-2 text-[13px]">
          <span className="font-semibold text-slate-900">{m.fromName}</span>
          <span className="text-slate-500">&lt;{m.fromAddr}&gt;</span>
          <span className="ml-auto text-[12px] text-slate-500">{fmtTime(m.date)}</span>
        </div>
        <div className="mt-1 text-[12px] text-slate-500">To: {m.to.join("; ")}{m.cc?.length ? ` · Cc: ${m.cc.join("; ")}` : ""}</div>
        {m.replyTo && <div className="text-[12px] text-slate-500">Reply to: {m.replyTo}</div>}
        {m.attachments.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {m.attachments.map(a => (
              <span key={a.name} className="inline-flex items-center gap-2 rounded border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-[12px] text-slate-800">
                <Paperclip className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />{a.name}<span className="text-slate-500">{Math.max(1, Math.round(a.size / 1024))} KB</span>
              </span>))}
          </div>)}
      </div>
      <div className="px-6 py-5">{m.blocks.map(block)}</div>
      <div className="h-7 border-t border-slate-200 bg-slate-50 px-3 py-1 font-mono text-[11px] text-slate-600" aria-live="polite">{hover ? hover : "Point at a link to see where it goes."}</div>
    </div>
  );
}

// ── headers ─────────────────────────────────────────────────────────────────────

function authOf(headers: [string, string][]) {
  const ar = headers.find(([k]) => k === "Authentication-Results")?.[1] ?? "";
  const g = (k: string) => new RegExp(`${k}=(\\w+)`).exec(ar)?.[1] ?? "none";
  const fr = headers.find(([k]) => k === "X-Forefront-Antispam-Report")?.[1] ?? "";
  const ms = headers.find(([k]) => k === "X-Microsoft-Antispam")?.[1] ?? "";
  return {
    spf: g("spf"), dkim: g("dkim"), dmarc: g("dmarc"), compauth: g("compauth"),
    dkimD: /header\.d=([^;\s]+)/.exec(ar)?.[1] ?? "", mailfrom: /smtp\.mailfrom=([^;\s]+)/.exec(ar)?.[1] ?? "",
    ip: /CIP:([^;]+)/.exec(fr)?.[1] ?? "", ctry: /CTRY:([^;]+)/.exec(fr)?.[1] ?? "", scl: /SCL:(-?\d+)/.exec(fr)?.[1] ?? "", ptr: /PTR:([^;]+)/.exec(fr)?.[1] ?? "",
    bcl: /BCL:(\d+)/.exec(ms)?.[1] ?? "",
  };
}

function Badge({ label, v }: { label: string; v: string }) {
  const good = v === "pass" || v === "bestguesspass", bad = v === "fail" || v === "softfail";
  const Icon = good ? ShieldCheck : bad ? ShieldX : ShieldAlert;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded border px-2 py-1 font-mono text-[11px] font-bold",
      good ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-300" : bad ? "border-severity-high/60 bg-severity-high/10 text-severity-high" : "border-slate-600 bg-slate-700/30 text-slate-300")}>
      <Icon className="h-3 w-3" aria-hidden="true" />{label} {v}
    </span>
  );
}

function Headers({ r }: { r: PublicPhishReport }) {
  const [raw, setRaw] = useState(false);
  const a = authOf(r.headers);
  const hv = (k: string) => r.headers.find(([x]) => x.toLowerCase() === k.toLowerCase())?.[1];
  const hops = receivedHops(r.headers);
  const rows: [string, string | undefined][] = [
    ["From", hv("From")], ["Reply-To", hv("Reply-To")], ["Return-Path (envelope sender)", hv("Return-Path")], ["Message-ID", hv("Message-ID")],
    ["Sending server", `${a.ip}${a.ptr && a.ptr !== "(none)" ? ` (${a.ptr})` : " (no reverse name)"}, country ${a.ctry}`],
    ["DKIM signed by", a.dkimD || "not signed"], ["X-Mailer", hv("X-Mailer")], ["X-Originating-IP", hv("X-Originating-IP")], ["List-Unsubscribe", hv("List-Unsubscribe")], ["X-PHISHTEST", hv("X-PHISHTEST")],
  ];
  return (
    <div className="space-y-4 text-[12px]">
      <div className="flex flex-wrap gap-2">
        <Badge label="SPF" v={a.spf} /><Badge label="DKIM" v={a.dkim} /><Badge label="DMARC" v={a.dmarc} /><Badge label="compauth" v={a.compauth} />
        <span className="inline-flex items-center rounded border border-slate-600 bg-slate-700/30 px-2 py-1 font-mono text-[11px] text-slate-300">SCL {a.scl} · BCL {a.bcl || 0}</span>
      </div>
      <table className="w-full"><tbody>
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <tr key={k} className="border-b border-border/30"><td className="w-52 py-1.5 pr-3 align-top text-slate-400">{k}</td><td className="break-all py-1.5 font-mono text-slate-100">{v}</td></tr>))}
      </tbody></table>
      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">Route (oldest hop first)</p>
        <table className="w-full font-mono text-[11px]">
          <thead><tr className="text-left text-slate-500"><th className="py-1 pr-2 font-normal">#</th><th className="pr-2 font-normal">From</th><th className="pr-2 font-normal">Address</th><th className="pr-2 font-normal">By</th><th className="font-normal">Delay</th></tr></thead>
          <tbody>{hops.map((h, i) => (
            <tr key={i} className="border-t border-border/30 align-top text-slate-200"><td className="py-1 pr-2 text-slate-500">{i + 1}</td><td className="break-all pr-2">{h.from}</td><td className="pr-2">{h.ip}</td><td className="break-all pr-2">{h.by}</td><td>{h.delaySec}s</td></tr>))}
          </tbody>
        </table>
      </div>
      <div>
        <button type="button" onClick={() => setRaw(v => !v)} className="text-[11px] font-semibold text-cyber-300 hover:underline">{raw ? "Hide" : "Show"} the full raw header</button>
        {raw && <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded border border-border/50 bg-black/40 p-3 font-mono text-[10.5px] leading-relaxed text-slate-200">{r.headers.map(([k, v]) => `${k}: ${v}`).join("\n")}</pre>}
      </div>
    </div>
  );
}

// ── links, files, domains ───────────────────────────────────────────────────────

function Links({ r, focus }: { r: PublicPhishReport; focus: string | null }) {
  const m = r.message;
  return (
    <div className="space-y-4 text-[12px]">
      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">Links ({m.links.length})</p>
        {m.links.length === 0 && <p className="text-slate-400">No links in this message.</p>}
        {m.links.map(l => {
          const q = (() => { try { return [...new URL(l.href).searchParams.entries()]; } catch { return []; } })();
          return (
            <div key={l.id} className={cn("mb-2 rounded border p-3", focus === l.id ? "border-cyber-400/70 bg-cyber-500/10" : "border-border/50 bg-black/20")}>
              <div className="text-slate-400">Shown as <span className="text-slate-100">&quot;{l.text}&quot;</span></div>
              <div className="mt-1 break-all font-mono text-slate-100">{l.href}</div>
              <div className="mt-1 text-slate-400">Host <span className="font-mono text-white">{hostOf(l.href)}</span>{/^http:/.test(l.href) ? <span className="ml-2 text-neon-amber">plain HTTP</span> : null}</div>
              {q.length > 0 && <table className="mt-2 font-mono text-[11px]"><tbody>{q.map(([k, v]) => <tr key={k}><td className="pr-3 text-slate-500">{k}</td><td className="break-all text-slate-200">{v}</td></tr>)}</tbody></table>}
            </div>);
        })}
      </div>
      <div>
        <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-400">Attachments ({m.attachments.length})</p>
        {m.attachments.length === 0 && <p className="text-slate-400">No attachments.</p>}
        {m.attachments.map(a => (
          <div key={a.name} className="mb-2 rounded border border-border/50 bg-black/20 p-3">
            <div className="font-semibold text-slate-100">{a.name}</div>
            <div className="text-slate-400">{a.type} · {a.size.toLocaleString("en-GB")} bytes</div>
            <div className="mt-1 break-all font-mono text-[11px] text-slate-300">SHA-256 {a.sha256}</div>
          </div>))}
      </div>
    </div>
  );
}

function Domains({ r }: { r: PublicPhishReport }) {
  return (
    <div className="grid gap-3 text-[12px] md:grid-cols-2">
      {r.domains.map((d: DomainFacts) => (
        <div key={d.domain} className="rounded border border-border/50 bg-black/20 p-3">
          <div className="mb-2 flex items-center gap-2"><Globe className="h-3.5 w-3.5 text-cyber-300" aria-hidden="true" /><span className="font-mono font-bold text-white">{d.domain}</span></div>
          <table className="w-full"><tbody>
            {([["Registered", d.registered ? `${d.registered} (${ago(d.registered, r.reportedAt)})` : "hidden by the registry"], ["Registrar", d.registrar], ["Resolves to", `${d.a} · ${d.hosting}`],
              ["Mail servers (MX)", d.mx.join(", ")], ["SPF record", d.spf], ["DMARC record", d.dmarc]] as [string, string][]).map(([k, v]) => (
              <tr key={k} className="align-top"><td className="w-32 py-0.5 pr-2 text-slate-400">{k}</td><td className="break-all py-0.5 font-mono text-slate-100">{v}</td></tr>))}
          </tbody></table>
        </div>))}
    </div>
  );
}

// ── decision ────────────────────────────────────────────────────────────────────

const VERDICTS: PhishVerdict[] = ["malicious", "spam", "legitimate", "simulation"];
const ACTIONS: ResponseAction[] = ["purge", "block_sender", "block_url", "check_clicks", "reset_user", "notify_user"];

function Decision({ r, answer, onDone }: { r: PublicPhishReport; answer?: PhishSample; onDone: (v: PhishVerdict) => void }) {
  const [v, setV] = useState<PhishVerdict | null>(null);
  const [acts, setActs] = useState<ResponseAction[]>([]);
  const [note, setNote] = useState("");
  const [result, setResult] = useState<ReturnType<typeof gradePhishDecision> | null>(null);
  const toggle = (a: ResponseAction) => setActs(xs => xs.includes(a) ? xs.filter(x => x !== a) : [...xs, a]);
  return (
    <div className="space-y-3 rounded-lg border border-border/60 bg-black/25 p-4 text-[12px]">
      <h4 className="text-sm font-bold text-white">Your decision</h4>
      <fieldset>
        <legend className="mb-1 text-slate-400">What is it?</legend>
        <div className="grid gap-1.5 sm:grid-cols-2">
          {VERDICTS.map(x => (
            <label key={x} className={cn("flex cursor-pointer items-center gap-2 rounded border px-2.5 py-1.5", v === x ? "border-cyber-400/70 bg-cyber-500/15 text-white" : "border-border/50 text-slate-300")}>
              <input type="radio" name={`v-${r.id}`} className="accent-cyan-400" checked={v === x} onChange={() => setV(x)} />{VERDICT_LABEL[x]}
            </label>))}
        </div>
      </fieldset>
      <fieldset>
        <legend className="mb-1 text-slate-400">What do you do? <span className="text-slate-500">({r.sameMessageCount} mailbox{r.sameMessageCount === 1 ? "" : "es"} got this message)</span></legend>
        <div className="grid gap-1 sm:grid-cols-2">
          {ACTIONS.map(a => (
            <label key={a} className="flex cursor-pointer items-center gap-2 text-slate-200"><input type="checkbox" className="accent-cyan-400" checked={acts.includes(a)} onChange={() => toggle(a)} />{ACTION_LABEL[a]}</label>))}
        </div>
      </fieldset>
      <label className="block"><span className="text-slate-400">Why (what you found)</span>
        <textarea value={note} onChange={e => setNote(e.target.value)} rows={2} className="mt-1 w-full rounded border border-border/60 bg-black/30 p-2 text-slate-100" placeholder="For example: look-alike domain registered 3 days ago, login page outside our sign-in service" />
      </label>
      <button type="button" disabled={!v} onClick={() => { if (!v) return; if (answer) setResult(gradePhishDecision(answer, v, acts)); onDone(v); }}
        className="rounded bg-cyber-500 px-4 py-2 text-xs font-bold text-black disabled:opacity-40">Submit decision</button>
      {result && answer && (
        <div className={cn("rounded border p-3", result.verdictRight ? "border-emerald-500/50 bg-emerald-500/10" : "border-severity-high/60 bg-severity-high/10")}>
          <p className="font-bold text-white">{result.verdictRight ? <Check className="mr-1 inline h-4 w-4" aria-hidden="true" /> : <X className="mr-1 inline h-4 w-4" aria-hidden="true" />}Score {result.score}/100 · {VERDICT_LABEL[answer.verdict]}</p>
          {result.missing.length > 0 && <p className="mt-1 text-slate-200">Missing: {result.missing.map(a => ACTION_LABEL[a]).join("; ")}</p>}
          {result.extra.length > 0 && <p className="mt-1 text-slate-200">Not needed: {result.extra.map(a => ACTION_LABEL[a]).join("; ")}</p>}
        </div>)}
    </div>
  );
}

function AnswerKey({ s }: { s: PhishSample }) {
  return (
    <div className="space-y-2 rounded-lg border border-neon-amber/40 bg-neon-amber/5 p-4 text-[12px]">
      <p className="text-[10px] font-semibold uppercase tracking-widest text-neon-amber">Answer key (preview only)</p>
      <p className="font-semibold text-white">{s.title} · {VERDICT_LABEL[s.verdict]} · {s.kind} · {s.difficulty}</p>
      <p className="text-slate-200">{s.answer.summary}</p>
      <ul className="space-y-1">
        {s.answer.signs.map((g, i) => <li key={i} className="text-slate-300"><span className="mr-1 rounded bg-black/30 px-1 font-mono text-[10px] uppercase text-slate-400">{g.where}</span><span className="text-white">{g.what}</span>: {g.why}</li>)}
      </ul>
      <p className="text-slate-400">Expected actions: {s.answer.actions.map(a => ACTION_LABEL[a]).join("; ")}</p>
    </div>
  );
}

// ── the window ──────────────────────────────────────────────────────────────────

export function PhishReportWindow({ reports, answers }: { reports: PublicPhishReport[]; answers?: PhishSample[] }) {
  const [sel, setSel] = useState(reports[0]?.id ?? "");
  const [tab, setTab] = useState<Tab>("message");
  const [focus, setFocus] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<Record<string, boolean>>({});
  const [done, setDone] = useState<Record<string, PhishVerdict>>({});
  const [showKey, setShowKey] = useState(false);
  const r = useMemo(() => reports.find(x => x.id === sel), [reports, sel]);
  const answer = answers?.find(x => x.id === sel);
  if (!r) return null;
  return (
    <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
      <aside className="rounded-lg border border-border/60 bg-black/20">
        <div className="flex items-center gap-2 border-b border-border/50 px-3 py-2.5 text-sm font-bold text-white"><Inbox className="h-4 w-4 text-cyber-300" aria-hidden="true" /> Reported messages <span className="ml-auto font-mono text-xs text-slate-400">{reports.length - Object.keys(done).length} open</span></div>
        <ul>
          {reports.map(x => (
            <li key={x.id}>
              <button type="button" onClick={() => { setSel(x.id); setTab("message"); setFocus(null); }}
                className={cn("w-full border-b border-border/30 px-3 py-2.5 text-left", x.id === sel ? "bg-cyber-500/10" : "hover:bg-white/5")}>
                <div className="flex items-center gap-2 text-[11px] text-slate-400">
                  <span className="truncate">{x.reporter}</span><span className="ml-auto shrink-0">{fmtTime(x.reportedAt).slice(-9)}</span>
                </div>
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
            <button key={t.id} role="tab" aria-selected={tab === t.id} type="button" onClick={() => setTab(t.id)}
              className={cn("inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold", tab === t.id ? "bg-cyber-500/20 text-white ring-1 ring-cyber-400/60" : "text-slate-400 hover:text-white")}>
              <t.Icon className="h-3.5 w-3.5" aria-hidden="true" />{t.label}
            </button>))}
        </div>
        <div className="rounded-lg border border-border/60 bg-slate-900/40 p-4">
          {tab === "message" && <Body r={r} decoded={!!decoded[r.id]} onDecode={() => setDecoded(d => ({ ...d, [r.id]: true }))} onOpen={id => { setFocus(id); setTab("links"); }} />}
          {tab === "headers" && <Headers r={r} />}
          {tab === "links" && <Links r={r} focus={focus} />}
          {tab === "domains" && <Domains r={r} />}
        </div>
        <Decision key={r.id} r={r} answer={answer} onDone={v => setDone(d => ({ ...d, [r.id]: v }))} />
        {showKey && answer && <AnswerKey s={answer} />}
      </section>
    </div>
  );
}

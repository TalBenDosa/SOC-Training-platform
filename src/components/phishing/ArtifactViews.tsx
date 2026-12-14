"use client";
/**
 * The three artifact viewers. Our own design (no copy of a real mail client, phone or
 * browser), built to read like the real thing: a light message window, a phone, a browser.
 * Nothing here navigates: links and buttons are spots, and hovering shows the real target
 * in the status line, the way a mail client or browser does.
 */
import { smsTimeLabel } from "@/lib/phishing/smsTime";
import { replyAddressOf } from "@/lib/phishing/headers";
import { useContext, useState } from "react";
import {
  Archive, ChevronLeft, Forward, Lock, MoreHorizontal, Paperclip, Reply, RotateCw, Signal, Star, Trash2,
  TriangleAlert, Wifi, BatteryFull, ShieldAlert, Info, X, ArrowLeft, ArrowRight,
} from "lucide-react";
import type { EmailArtifact, MailTheme, SmsArtifact, WebArtifact } from "@/lib/phishing/types";
import { Blocks, Inlines, Spot, SpotContext } from "./spots";
import { BrandIcon } from "./Brandmark";
import { addressBarParts, addressBarText } from "@/lib/phishing/urlTools";

const FONTS: Record<NonNullable<MailTheme["font"]>, string> = {
  sans: "'Helvetica Neue', Helvetica, Arial, sans-serif",
  google: "Roboto, 'Helvetica Neue', Arial, sans-serif",
  apple: "-apple-system, BlinkMacSystemFont, 'Helvetica Neue', Arial, sans-serif",
  serif: "Georgia, 'Times New Roman', serif",
  system: "'Segoe UI', 'Segoe UI Web', Tahoma, Arial, sans-serif",
};

/** CSS variables the body blocks read, so each sender's mail keeps its own look. */
function themeVars(t: { text: string; muted?: string; link?: string; font?: MailTheme["font"] } | undefined): React.CSSProperties {
  if (!t) return {};
  return {
    ["--pm-text" as string]: t.text, ["--pm-heading" as string]: t.text,
    ["--pm-muted" as string]: t.muted ?? "#6b7280", ["--pm-link" as string]: t.link ?? "#1a56db",
    ["--pm-accent" as string]: t.link ?? "#1a56db", ["--pm-rule" as string]: "rgba(0,0,0,0.1)",
    fontFamily: t.font ? FONTS[t.font] : undefined,
  } as React.CSSProperties;
}

/** A link target as a browser's status bubble shows it: the same display rules as the address bar. */
function statusText(href: string): string {
  try { return /^https?:\/\//i.test(href) ? addressBarText(href) : href; } catch { return href; }
}

function StatusLine({ href }: { href: string | null }) {
  return (
    <div aria-live="polite" className="h-7 truncate border-t border-[#e5e7eb] bg-[#f8f9fb] px-3 font-mono text-[11.5px] leading-7 text-[#4b5563]">
      {href ?? " "}
    </div>
  );
}

function initials(name: string): string {
  const p = name.replace(/["<>]/g, "").trim().split(/\s+/);
  return ((p[0]?.[0] ?? "") + (p[1]?.[0] ?? "")).toUpperCase() || "?";
}

// ─── Email ────────────────────────────────────────────────────────────────────


export function EmailView({ a, company }: { a: EmailArtifact; company: string }) {
  const [href, setHref] = useState<string | null>(null);
  // Tal 7 (2026-12-11): like a real mail client, the reading pane does not show Reply-To. It
  // shows when the learner presses Reply: the draft is addressed to where an answer would go.
  const [replying, setReplying] = useState(false);
  const replyAddr = replyAddressOf(a);
  const replyDiffers = replyAddr.toLowerCase() !== a.fromAddress.toLowerCase();
  // After grading, a marked Reply-To spot is shown without pressing Reply.
  const ctx = useContext(SpotContext);
  const draftOpen = replying || (!!a.replyToSpot && !!ctx.marks?.[a.replyToSpot]);
  return (
    <SpotContext.Provider value={{ ...ctx, hover: setHref }}>
      <div className="overflow-hidden rounded-xl border border-black/10 bg-white shadow-[0_18px_50px_-20px_rgba(0,0,0,0.6)]">
        {/* Window bar */}
        <div className="flex items-center justify-between border-b border-[#e5e7eb] bg-[#f3f4f7] px-3 py-2">
          <div className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#d4d7dd]" /><span className="h-2.5 w-2.5 rounded-full bg-[#d4d7dd]" /><span className="h-2.5 w-2.5 rounded-full bg-[#d4d7dd]" />
            <span className="ml-3 text-[12px] font-medium text-[#4b5563]">Mail · {company} · {a.folder}</span>
          </div>
          <div className="flex items-center gap-3 text-[#6b7280]">
            <button type="button" onClick={() => setReplying(r => !r)} aria-expanded={draftOpen} aria-controls="reply-draft"
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[12px] font-medium text-[#374151] hover:bg-[#e9ecf1]">
              <Reply className="h-4 w-4" aria-hidden />Reply
            </button>
            <span className="flex items-center gap-3" aria-hidden><Forward className="h-4 w-4" /><Archive className="h-4 w-4" /><Trash2 className="h-4 w-4" /><MoreHorizontal className="h-4 w-4" /></span>
          </div>
        </div>

        {/* Header */}
        <div className="space-y-3 px-6 pb-4 pt-5">
          <div className="flex items-start justify-between gap-4">
            <Spot id={a.subjectSpot} label={`Subject: ${a.subject}`} className="-mx-1 px-1">
              <h2 className="text-[20px] font-semibold leading-snug text-[#111827]">{a.subject}</h2>
            </Spot>
            <Star className="mt-1.5 h-4 w-4 shrink-0 text-[#c4c8d0]" aria-hidden />
          </div>
          <div className="flex items-start gap-3">
            {a.avatar
              ? <span className="overflow-hidden rounded-full"><BrandIcon brand={a.avatar} size={40} /></span>
              : <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-[#e8ecf3] text-[13px] font-semibold text-[#475569]">{initials(a.fromName)}</span>}
            <div className="min-w-0 flex-1 text-[13px] leading-5 text-[#374151]">
              <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                <Spot id={a.fromSpot} label={`From: ${a.fromName} <${a.fromAddress}>`} inline className="px-0.5">
                  <span className="font-semibold text-[#111827]">{a.fromName}</span>{" "}
                  <span className="text-[#6b7280]">&lt;{a.fromAddress}&gt;</span>
                </Spot>
                <Spot id={a.dateSpot} label={`Date: ${a.date}`} inline className="px-0.5"><span className="text-[12px] text-[#6b7280]">{a.date}</span></Spot>
              </div>
              <div className="truncate"><span className="text-[#6b7280]">To: </span>{a.to}</div>
              {a.cc && <div className="truncate"><span className="text-[#6b7280]">Cc: </span>{a.cc}</div>}
            </div>
          </div>
          {draftOpen && (
            <div id="reply-draft" className="rounded-md border border-[#d9dde4] bg-[#f8f9fb] px-3 py-2.5 text-[13px] text-[#374151]">
              <div className="flex items-center justify-between gap-2 pb-1.5">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#6b7280]">Reply (draft, not sent)</span>
                <button type="button" onClick={() => setReplying(false)} className="rounded px-1.5 text-[12px] text-[#6b7280] hover:bg-[#e9ecf1]">Discard</button>
              </div>
              <div><span className="text-[#6b7280]">To: </span>
                {/* Always a spot, so the draft looks the same with or without a Reply-To header. */}
                <Spot id={replyDiffers && a.replyToSpot ? a.replyToSpot : a.fromSpot} label={`Reply goes to: ${replyAddr}`} inline className="px-0.5">{replyAddr}</Spot>
              </div>
              <div className="truncate"><span className="text-[#6b7280]">Subject: </span>{/^re:/i.test(a.subject) ? a.subject : `RE: ${a.subject}`}</div>
            </div>
          )}
          {a.clientBanners?.map(b => (
            <Spot key={b.spot} id={b.spot} label={`Mail banner: ${b.text}`}>
              <div className="flex items-start gap-2 rounded-md border border-[#f1d08a] bg-[#fff9eb] px-3 py-2 text-[12.5px] text-[#7a4b00]">
                <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />{b.text}
              </div>
            </Spot>
          ))}
          {a.attachments && a.attachments.length > 0 && (
            <div className="flex flex-wrap gap-2 pt-1">
              {a.attachments.map(att => (
                <Spot key={att.spot} id={att.spot} label={`Attachment: ${att.name}`} inline className="inline-flex">
                  <span className="inline-flex items-center gap-2 rounded-md border border-[#e5e7eb] bg-[#f9fafb] px-2.5 py-1.5 text-[12.5px]">
                    <Paperclip className="h-3.5 w-3.5 text-[#6b7280]" aria-hidden />
                    <span className="font-medium text-[#111827]">{att.name}</span>
                    <span className="text-[#9ca3af]">{att.size}</span>
                  </span>
                </Spot>
              ))}
            </div>
          )}
        </div>

        {/* Body */}
        {a.theme ? (
          <div className="border-t border-[#eef0f3] px-3 py-8 sm:px-6" style={{ background: a.theme.page }}>
            <div
              className="mx-auto overflow-hidden"
              style={{ maxWidth: a.theme.width ?? 600, background: a.theme.card, border: a.theme.border ? "1px solid rgba(0,0,0,0.12)" : undefined, borderRadius: a.theme.border ? 8 : 0, ...themeVars(a.theme) }}
            >
              {a.theme.headerBar && <div aria-hidden style={{ height: 6, background: a.theme.headerBar }} />}
              <div className="px-7 py-8 sm:px-10"><Blocks blocks={a.body} /></div>
            </div>
          </div>
        ) : (
          <div className="border-t border-[#eef0f3] bg-[#fbfbfc] px-4 py-6 sm:px-8">
            <div className="mx-auto max-w-[620px] rounded-lg bg-white px-6 py-6 shadow-[0_1px_3px_rgba(0,0,0,0.06)] ring-1 ring-black/5">
              <Blocks blocks={a.body} />
            </div>
          </div>
        )}
        <StatusLine href={href} />
      </div>
    </SpotContext.Provider>
  );
}

// ─── SMS ──────────────────────────────────────────────────────────────────────

export function SmsView({ a }: { a: SmsArtifact }) {
  const [href, setHref] = useState<string | null>(null);
  const ctx = useContext(SpotContext);
  const android = a.device === "android";
  return (
    <SpotContext.Provider value={{ ...ctx, hover: setHref }}>
      <div className="flex flex-col items-center gap-3">
        <div className="relative w-[340px] rounded-[44px] bg-[#0b0d12] p-3 shadow-[0_30px_60px_-25px_rgba(0,0,0,0.8)] ring-1 ring-white/10">
          <div className="overflow-hidden rounded-[34px] bg-white">
            {/* status bar */}
            <div className="flex items-center justify-between px-6 pb-1 pt-3 text-[12px] font-semibold text-[#111]">
              <span>{(a.messages[a.messages.length - 1]?.time.match(/\d{1,2}:\d{2}/)?.[0]) ?? "08:30"}</span>
              <span className={android ? "h-3 w-3 rounded-full bg-black" : "h-5 w-24 rounded-full bg-black"} aria-hidden />
              <span className="flex items-center gap-1" aria-hidden><Signal className="h-3.5 w-3.5" /><Wifi className="h-3.5 w-3.5" /><BatteryFull className="h-4 w-4" /></span>
            </div>
            {/* thread header */}
            <div className="flex flex-col items-center gap-1 border-b border-[#eceef2] pb-3 pt-1">
              <div className="flex w-full items-center px-3"><ChevronLeft className="h-5 w-5 text-[#2563eb]" aria-hidden /></div>
              <span className="flex h-11 w-11 items-center justify-center rounded-full bg-[#d7dbe2] text-[15px] font-semibold text-white">
                {/[A-Za-z]/.test(a.sender) ? a.sender.replace(/[^A-Za-z]/g, "").slice(0, 1).toUpperCase() : "#"}
              </span>
              <Spot id={a.senderSpot} label={`Sender: ${a.sender}`} inline className="px-1">
                <span className="text-[13px] font-medium text-[#111]">{a.sender}</span>
              </Spot>
              <span className="text-[10.5px] text-[#8a8f98]">Text Message</span>
            </div>
            {/* messages */}
            <div className="flex min-h-[420px] flex-col gap-2 px-3 py-4">
              {a.messages.map((m, i) => (
                <div key={i} className={m.from === "me" ? "flex flex-col items-end" : "flex flex-col items-start"}>
                  <span className="mb-1 self-center text-[10px] text-[#8a8f98]">{smsTimeLabel(m.time)}</span>
                  <div className={m.from === "me"
                    ? "max-w-[78%] rounded-2xl rounded-br-md bg-[#2563eb] px-3 py-2 text-[13.5px] leading-snug text-white"
                    : "max-w-[78%] rounded-2xl rounded-bl-md bg-[#e9ebef] px-3 py-2 text-[13.5px] leading-snug text-[#111]"}>
                    <Inlines inl={m.inl} linkCls={m.from === "me" ? "text-white underline" : "text-[#1d4ed8] underline"} />
                  </div>
                </div>
              ))}
            </div>
            <div className="mx-3 mb-4 rounded-full border border-[#e3e6eb] px-4 py-2 text-[12.5px] text-[#9aa0a9]">Text Message</div>
          </div>
        </div>
        <div className="w-[340px] truncate rounded-md bg-black/30 px-3 py-1.5 font-mono text-[11px] text-slate-300" aria-live="polite">
          {href ? `Link target: ${href}` : "Press and hold a link to see where it goes (hover here)."}
        </div>
      </div>
    </SpotContext.Provider>
  );
}

// ─── Web page ─────────────────────────────────────────────────────────────────

export function WebView({ a }: { a: WebArtifact }) {
  const [href, setHref] = useState<string | null>(null);
  const ctx = useContext(SpotContext);
  // R5: the bar shows the host the way a browser displays it (an internationalised name in Unicode,
  // addressBarText); the URL tool, the logs and DNS keep the ASCII (punycode) form.
  const { host, rest, scheme } = addressBarParts(a.url);
  return (
    <SpotContext.Provider value={{ ...ctx, hover: setHref }}>
      <div className="overflow-hidden rounded-xl border border-black/10 bg-[#dfe3ea] shadow-[0_18px_50px_-20px_rgba(0,0,0,0.6)]">
        {/* tab strip */}
        <div className="flex items-end gap-2 px-3 pt-2">
          <div className="flex items-center gap-1.5 pb-2" aria-hidden>
            <span className="h-2.5 w-2.5 rounded-full bg-[#c3c8d1]" /><span className="h-2.5 w-2.5 rounded-full bg-[#c3c8d1]" /><span className="h-2.5 w-2.5 rounded-full bg-[#c3c8d1]" />
          </div>
          <div className="flex max-w-[260px] items-center gap-2 rounded-t-lg bg-white px-3 py-1.5 text-[12px] text-[#1f2937]">
            {a.faviconBrand
              ? <BrandIcon brand={a.faviconBrand} size={16} />
              : <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded bg-[#1f2937] text-[8px] font-bold text-white">{a.favicon.slice(0, 2)}</span>}
            <span className="truncate">{a.tabTitle}</span>
            <X className="h-3 w-3 shrink-0 text-[#9ca3af]" aria-hidden />
          </div>
        </div>
        {/* address bar */}
        <div className="flex items-center gap-2 bg-white px-3 py-2">
          <span className="flex items-center gap-2 text-[#9ca3af]" aria-hidden><ArrowLeft className="h-4 w-4" /><ArrowRight className="h-4 w-4" /><RotateCw className="h-3.5 w-3.5" /></span>
          <Spot id={a.urlSpot} label={`Address bar: ${addressBarText(a.url)}`} className="flex min-w-0 flex-1 items-center gap-2 rounded-full bg-[#f1f3f6] px-3 py-1.5">
            {a.secure
              ? <Lock className="h-3.5 w-3.5 shrink-0 text-[#4b5563]" aria-label="Connection is secure" />
              : <span className="flex shrink-0 items-center gap-1 text-[12px] font-medium text-[#b42318]"><TriangleAlert className="h-3.5 w-3.5" aria-hidden />Not secure</span>}
            <span className="truncate font-mono text-[13px]">
              <span className="text-[#9ca3af]">{scheme}</span><span className="text-[#111827]">{host}</span><span className="text-[#9ca3af]">{rest}</span>
            </span>
          </Spot>
        </div>
        {/* page */}
        <div className="max-h-[720px] min-h-[460px] overflow-auto border-t border-[#e5e7eb] bg-[#f6f7f9] px-4 py-8"
          style={a.theme ? { background: a.theme.page, ...themeVars(a.theme) } : undefined}>
          <div className="mx-auto max-w-[440px]"><Blocks blocks={a.body} /></div>
        </div>
        {/* R6: the status bubble formats a link target like the address bar (an internationalised host in Unicode). */}
        <StatusLine href={href ? statusText(href) : null} />
      </div>
      <p className="mt-2 flex items-center gap-1.5 text-[12px] text-slate-400"><ShieldAlert className="h-3.5 w-3.5" aria-hidden />Opened in the isolated analysis browser. {a.arrivedFrom}</p>
    </SpotContext.Provider>
  );
}

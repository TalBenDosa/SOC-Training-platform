"use client";
/**
 * Clickable spots on a phishing artifact. Every spot (indicator or not) looks and behaves
 * the same while investigating, so the page never hints which ones matter.
 */
import { createContext, useContext } from "react";
import { cn } from "@/lib/utils";
import { CLEAR_REASONS, INDICATOR_TYPES, type Block, type ClearReason, type Inline, type IndicatorType } from "@/lib/phishing/types";
import type { SpotMark } from "@/lib/phishing/grade";
import { PseudoQr } from "./PseudoQr";
import { Wordmark } from "./Brandmark";
import { BRANDS } from "@/lib/phishing/brands";

export type { SpotMark };

export interface SpotCtx {
  /** Labels the learner put on each spot (up to three). */
  flags: Record<string, IndicatorType[]>;
  /** "Checked: benign" marks with their reason. */
  clears?: Record<string, ClearReason[]>;
  marks?: Record<string, SpotMark>;      // debrief only
  /** Opens the label picker next to `anchor` (the spot, or the header value that was clicked). */
  pick: (spot: string, label: string, anchor: HTMLElement) => void;
  hover: (href: string | null) => void;
  locked: boolean;
}
export const SpotContext = createContext<SpotCtx>({ flags: {}, pick: () => {}, hover: () => {}, locked: false });

const MARK_CLS: Record<SpotMark, string> = {
  hit: "ring-2 ring-emerald-500 bg-emerald-400/15",
  cleared: "ring-2 ring-sky-500 bg-sky-400/15",
  bonus: "ring-2 ring-emerald-500/70 bg-emerald-400/10",
  missed: "bg-rose-400/15 outline-dashed outline-2 outline-offset-1 outline-rose-500",
  decoy: "ring-2 ring-amber-500 bg-amber-300/20",
  benign: "ring-1 ring-slate-400 bg-slate-300/20",
};

/**
 * Wraps any element as a spot. `inline` keeps it in the text flow; `row` makes a whole table row
 * the click target (R2 G10), with the marks shown as the row's background.
 */
export function Spot({ id, label, children, inline, className, href, row }: {
  id: string; label: string; children: React.ReactNode; inline?: boolean; className?: string; href?: string; row?: boolean;
}) {
  const ctx = useContext(SpotContext);
  const labels = ctx.flags[id];
  const flagged = !!labels?.length;
  const cleared = ctx.clears?.[id]?.length ? ctx.clears[id] : undefined;
  const mark = ctx.marks?.[id];
  const badgeTitle = flagged ? labels!.map(t => INDICATOR_TYPES[t].label).join("\n") : cleared ? `Checked: benign. ${cleared.map(r => CLEAR_REASONS[r].label).join("; ")}` : undefined;
  const Tag = row ? "tr" : inline ? "span" : "div";
  return (
    <Tag
      role="button"
      tabIndex={0}
      data-spot={id}
      data-marked={!mark && (flagged || cleared) ? "" : undefined}
      aria-label={`${label}${flagged ? ` (marked as indicator: ${labels!.map(t => INDICATOR_TYPES[t].label).join("; ")})` : cleared ? " (checked: benign)" : ""}`}
      title={!mark ? badgeTitle : undefined}
      onClick={e => { e.preventDefault(); e.stopPropagation(); ctx.pick(id, label, e.currentTarget); }}
      onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.pick(id, label, e.currentTarget); } }}
      onMouseEnter={() => href && ctx.hover(href)}
      onMouseLeave={() => href && ctx.hover(null)}
      onFocus={() => href && ctx.hover(href)}
      onBlur={() => href && ctx.hover(null)}
      className={cn(
        "relative cursor-pointer outline-none transition-[box-shadow,background-color] duration-150",
        row ? "hover:bg-sky-400/10 focus-visible:bg-sky-400/15" : "rounded-[3px] hover:bg-sky-400/15 hover:ring-1 hover:ring-sky-500/60 focus-visible:ring-2 focus-visible:ring-sky-500",
        flagged && !mark && "bg-amber-300/25 ring-2 ring-amber-500",
        !flagged && cleared && !mark && "bg-sky-300/15 ring-2 ring-sky-500/80",
        mark && MARK_CLS[mark],
        className,
      )}
    >
      {children}
      {!row && flagged && !mark && (
        <span aria-hidden className="pointer-events-none absolute -right-1.5 -top-1.5 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-amber-500 px-0.5 text-[8px] font-bold text-white shadow">{labels!.length > 1 ? labels!.length : "!"}</span>
      )}
      {!row && !flagged && cleared && !mark && (
        <span aria-hidden className="pointer-events-none absolute -right-1.5 -top-1.5 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-sky-500 text-[9px] font-bold text-white shadow">&#10003;</span>
      )}
    </Tag>
  );
}

function plain(inl: Inline[]): string {
  return inl.map(i => (typeof i === "string" ? i : i.text)).join("");
}

export function Inlines({ inl, linkCls = "text-[color:var(--pm-link,#1a56db)] underline underline-offset-2" }: { inl: Inline[]; linkCls?: string }) {
  return (
    <>
      {inl.map((i, n) => {
        if (typeof i === "string") return <span key={n}>{i}</span>;
        switch (i.t) {
          case "b": return <strong key={n}>{i.text}</strong>;
          case "i": return <em key={n}>{i.text}</em>;
          case "spot": return <Spot key={n} id={i.spot} label={i.text} inline><span className={i.bold ? "font-semibold" : undefined}>{i.text}</span></Spot>;
          case "link": return <Spot key={n} id={i.spot} label={`Link: ${i.text}`} inline href={i.href}><span className={linkCls}>{i.text}</span></Spot>;
        }
      })}
    </>
  );
}

/** Renders body blocks on a light "paper" surface (email body, web page). */
export function Blocks({ blocks }: { blocks: Block[] }) {
  return (
    <div className="space-y-4 text-[14px] leading-relaxed text-[color:var(--pm-text,#1f2328)]">
      {blocks.map((b, n) => <BlockView key={n} b={b} />)}
    </div>
  );
}

function BlockView({ b }: { b: Block }) {
  switch (b.t) {
    case "p": return <p><Inlines inl={b.inl} /></p>;
    case "h": return <h3 className="text-[21px] font-bold leading-snug tracking-[-0.01em] text-[color:var(--pm-heading,#111)]"><Inlines inl={b.inl} /></h3>;
    case "small": return <p className="text-[11.5px] leading-relaxed text-[color:var(--pm-muted,#6b7280)]"><Inlines inl={b.inl} linkCls="text-[color:var(--pm-muted,#6b7280)] underline" /></p>;
    case "hr": return <hr className="border-[color:var(--pm-rule,#e5e7eb)]" />;
    case "list": return (
      <ul className="list-disc space-y-1 pl-5">{b.items.map((it, i) => <li key={i}><Inlines inl={it} /></li>)}</ul>
    );
    case "table": return (
      <table className="w-full border-collapse text-[13px]">
        <tbody>{b.rows.map((row, r) => (
          <tr key={r} className="border-b border-[color:var(--pm-rule,#eef0f3)] last:border-0">
            {row.map((cell, c) => <td key={c} className={cn("px-2 py-1.5 align-top", c === 0 && "text-[color:var(--pm-muted,#6b7280)]")}><Inlines inl={cell} /></td>)}
          </tr>
        ))}</tbody>
      </table>
    );
    case "button": {
      const bg = b.color ?? "var(--pm-accent,#1a56db)";
      const shape = b.shape ?? "rect";
      return (
        <div className={b.full ? "block" : undefined}>
          <Spot id={b.spot} label={`Button: ${b.text}`} href={b.href} inline className={b.full ? "block" : "inline-block"}>
            <span
              className={cn("inline-block px-7 py-3 text-center text-[15px] font-semibold", b.full && "block w-full",
                shape === "pill" ? "rounded-full" : shape === "outline" ? "rounded-md border-2 bg-transparent" : "rounded-[4px]")}
              style={shape === "outline" ? { borderColor: bg, color: b.textColor ?? bg } : { backgroundColor: bg, color: b.textColor ?? "#fff" }}
            >{b.text}</span>
          </Spot>
        </div>
      );
    }
    case "brandmark": return (
      <div className={b.align === "center" ? "flex justify-center" : "flex"}>
        <Spot id={b.spot} label={`Logo: ${b.text ?? BRANDS[b.brand].name}`} inline className="inline-flex p-0.5">
          <Wordmark brand={b.brand} text={b.text} size={b.size ?? 28} />
        </Spot>
      </div>
    );
    case "hero": {
      const inner = (
        <div className={cn("rounded-md px-6 py-7", b.align === "center" && "text-center")} style={{ background: b.bg, color: b.color }}>
          <div className="text-[24px] font-bold leading-tight tracking-[-0.015em]"><Inlines inl={b.inl} linkCls="underline" /></div>
          {b.sub && <div className="mt-2 text-[14.5px] leading-relaxed opacity-90"><Inlines inl={b.sub} linkCls="underline" /></div>}
        </div>
      );
      return b.spot ? <Spot id={b.spot} label="Header banner">{inner}</Spot> : inner;
    }
    case "footerlinks": return (
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11.5px]">
        {b.links.map(l => (
          <Spot key={l.spot} id={l.spot} label={`Link: ${l.text}`} inline href={l.href}>
            <span className="text-[color:var(--pm-muted,#6b7280)] underline underline-offset-2">{l.text}</span>
          </Spot>
        ))}
      </div>
    );
    case "qr": return (
      <div className="flex flex-col items-start gap-1.5">
        <Spot id={b.spot} label="QR code" inline className="inline-block p-1"><PseudoQr seed={b.payload} /></Spot>
        {b.caption && <span className="text-[12px] text-[color:var(--pm-muted,#6b7280)]">{b.caption}</span>}
      </div>
    );
    case "logo": return (
      <Spot id={b.spot} label={`Logo: ${b.brand}`} inline className="inline-flex">
        <span className="inline-flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg text-[15px] font-bold text-white" style={{ backgroundColor: b.color }}>
            {b.brand.replace(/[^A-Za-z]/g, "").slice(0, 2).toUpperCase() || "•"}
          </span>
          <span className="flex flex-col leading-tight">
            <span className="text-[16px] font-bold tracking-tight" style={{ color: b.color }}>{b.brand}</span>
            {b.sub && <span className="text-[11px] text-[#6b7280]">{b.sub}</span>}
          </span>
        </span>
      </Spot>
    );
    case "banner": return (
      <Spot id={b.spot} label={`Banner: ${b.text}`}>
        <div className={cn("rounded-md border px-3 py-2 text-[12.5px]",
          b.tone === "external" ? "border-[#f5c26b] bg-[#fff8e6] text-[#7a4b00]" :
          b.tone === "warn" ? "border-[#f3a6a6] bg-[#fff1f1] text-[#8a1c1c]" : "border-[#bcd3f5] bg-[#f0f6ff] text-[#1e3a6e]")}>
          {b.text}
        </div>
      </Spot>
    );
    case "popup": return (
      <Spot id={b.spot} label={`Window: ${b.title}`}>
        <div className="overflow-hidden rounded-lg border border-[#c9ced6] bg-white shadow-[0_20px_45px_-18px_rgba(0,0,0,0.45)]">
          <div className="flex items-center justify-between bg-[#eef0f4] px-3 py-1.5 text-[12px] text-[#374151]">
            <span className="truncate font-medium">{b.title}</span>
            <span className="flex gap-1.5" aria-hidden><span className="h-2.5 w-2.5 rounded-full bg-[#c3c8d1]" /><span className="h-2.5 w-2.5 rounded-full bg-[#c3c8d1]" /></span>
          </div>
          <div className="border-b border-[#e5e7eb] bg-white px-2 py-1.5">
            <Spot id={b.urlSpot} label={`Window address bar: ${b.url}`} className="flex items-center gap-1.5 rounded-full bg-[#f1f3f6] px-2.5 py-1">
              {b.secure ? <span aria-label="Secure" className="text-[11px]">&#128274;</span> : <span className="text-[11px] font-medium text-[#b42318]">Not secure</span>}
              <span className="truncate font-mono text-[11.5px] text-[#111827]">{b.url}</span>
            </Spot>
          </div>
          <div className="px-5 py-5"><Blocks blocks={b.body} /></div>
        </div>
      </Spot>
    );
    case "form": return (
      <Spot id={b.spot} label={`Form: ${b.submit}`}>
        <form onSubmit={e => e.preventDefault()} className="space-y-3 rounded-lg border border-[#e5e7eb] bg-white p-5 shadow-sm">
          {b.fields.map((f, i) => {
            const input = (
              <input readOnly tabIndex={-1} type={f.type} value={f.value ?? ""} placeholder={f.type === "password" ? "••••••••" : ""}
                className="mt-1 w-full rounded-md border border-[#d1d5db] bg-white px-3 py-2 text-[14px] text-[#111] outline-none" />
            );
            return (
              <label key={i} className="block text-[12.5px] font-medium text-[#374151]">
                {f.label}
                {f.spot ? <Spot id={f.spot} label={`Field: ${f.label}${f.value ? ` = ${f.value}` : ""}`}>{input}</Spot> : input}
              </label>
            );
          })}
          <span className="block w-full rounded-md py-2.5 text-center text-[14px] font-semibold text-white" style={{ backgroundColor: b.submitColor ?? "var(--pm-accent,#1f2937)" }}>{b.submit}</span>
        </form>
      </Spot>
    );
  }
}

export { plain as inlineText };

/**
 * Wordmarks and icons of the FICTIONAL brands in src/lib/phishing/brands.ts, drawn in code.
 * `text` swaps the word for a look-alike ("Flikwave") drawn in the same style, which is how
 * a fake reads at a glance. No real brand is drawn here (legal memo, 2026-12-09).
 */
import { BRANDS, type BrandId, type BrandSpec } from "@/lib/phishing/brands";

const SANS = "'Helvetica Neue', Helvetica, Arial, sans-serif";
const CONDENSED = "'Arial Narrow', 'Roboto Condensed', 'Helvetica Neue', Arial, sans-serif";
const ROUND = "'Nunito', 'Arial Rounded MT Bold', 'Varela Round', Arial, sans-serif";
const SERIF = "Georgia, 'Times New Roman', serif";

export function BrandIcon({ brand, size = 40 }: { brand: BrandId; size?: number }) {
  const { icon }: BrandSpec = BRANDS[brand];
  const rx = icon.shape === "circle" ? 20 : icon.shape === "squircle" ? 11 : 6;
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden className="shrink-0">
      <rect width="40" height="40" rx={rx} fill={icon.bg} />
      <text x="20" y="21.5" dominantBaseline="middle" textAnchor="middle" fill={icon.fg} fontFamily={SANS} fontWeight={800}
        fontSize={icon.glyph.length > 1 ? 15 : 22}>{icon.glyph}</text>
    </svg>
  );
}

export function Wordmark({ brand, text, size = 28 }: { brand: BrandId; text?: string; size?: number }) {
  const b: BrandSpec = BRANDS[brand];
  const word = text ?? b.name;
  const s = size;
  switch (b.style) {
    case "caps-condensed":
      return (
        <span className="inline-flex items-center" style={{ gap: s * 0.25 }}>
          <span style={{ fontFamily: CONDENSED, fontWeight: 900, fontSize: s, color: b.color, letterSpacing: "0.01em", lineHeight: 1, display: "inline-block", transform: "scaleY(1.1)" }}>{word.toUpperCase()}</span>
          {b.accent && <span aria-hidden style={{ width: s * 0.28, height: s * 0.28, borderRadius: "50%", background: b.accent }} />}
        </span>
      );
    case "lower-round":
      return (
        <span className="inline-flex items-center" style={{ gap: s * 0.3 }}>
          <BrandIcon brand={brand} size={s * 1.05} />
          <span style={{ fontFamily: ROUND, fontWeight: 800, fontSize: s * 0.95, color: b.color, letterSpacing: "-0.02em", lineHeight: 1 }}>{word.toLowerCase()}</span>
        </span>
      );
    case "two-tone": {
      const cut = Math.ceil(word.length / 2);
      return (
        <span style={{ fontFamily: SANS, fontWeight: 800, fontSize: s, letterSpacing: "-0.03em", lineHeight: 1 }}>
          <span style={{ color: b.color }}>{word.slice(0, cut)}</span><span style={{ color: b.accent ?? b.color }}>{word.slice(cut)}</span>
        </span>
      );
    }
    case "boxed":
      return (
        <span className="inline-flex flex-col" style={{ lineHeight: 1 }}>
          <span style={{ background: b.color, color: "#fff", fontFamily: SANS, fontWeight: 800, fontSize: s * 0.8, padding: `${s * 0.22}px ${s * 0.4}px`, letterSpacing: "0.04em" }}>{word.toUpperCase()}</span>
          <span aria-hidden style={{ height: s * 0.14, background: b.accent ?? b.color }} />
        </span>
      );
    case "serif-caps":
      return (
        <span className="inline-flex items-center" style={{ gap: s * 0.35 }}>
          <BrandIcon brand={brand} size={s * 1.05} />
          <span style={{ fontFamily: SERIF, fontWeight: 600, fontSize: s * 0.78, color: b.color, letterSpacing: "0.14em", lineHeight: 1 }}>{word.toUpperCase()}</span>
        </span>
      );
    case "word-badge":
      return (
        <span className="inline-flex items-center" style={{ gap: s * 0.18, fontFamily: SANS, lineHeight: 1 }}>
          <span style={{ fontWeight: 800, fontSize: s, color: b.color, letterSpacing: "-0.025em" }}>{word}</span>
          <span aria-hidden style={{ background: b.accent ?? b.color, width: s * 0.36, height: s * 0.36, borderRadius: s * 0.08, transform: `translateY(-${s * 0.25}px)` }} />
        </span>
      );
    case "icon-word":
    default:
      return (
        <span className="inline-flex items-center" style={{ gap: s * 0.32 }}>
          <BrandIcon brand={brand} size={s * 1.05} />
          <span style={{ fontFamily: SANS, fontWeight: 700, fontSize: s * 0.82, color: brand === "generic" ? "#111" : b.color, letterSpacing: "-0.01em", lineHeight: 1 }}>{word}</span>
        </span>
      );
  }
}

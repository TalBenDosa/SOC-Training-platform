/**
 * Brand wordmarks drawn in code (text and simple shapes in the brand's colours and type),
 * never downloaded logo files. `text` swaps the word for a look-alike ("Netfflix"), drawn in
 * the same style, which is exactly how the fake reads at a glance.
 */
import type { BrandId } from "@/lib/phishing/types";

const SANS = "Helvetica Neue, Helvetica, Arial, sans-serif";
const GOOGLE_COLORS = ["#4285F4", "#EA4335", "#FBBC05", "#4285F4", "#34A853", "#EA4335"];

export const BRAND_NAME: Record<BrandId, string> = {
  netflix: "NETFLIX", google: "Google", gmail: "Gmail", facebook: "facebook", instagram: "Instagram", whatsapp: "WhatsApp",
  microsoft: "Microsoft", outlook: "Outlook", amazon: "amazon", paypal: "PayPal", apple: "Apple", dhl: "DHL", fedex: "FedEx",
  ups: "UPS", linkedin: "Linked", docusign: "DocuSign", dropbox: "Dropbox", zoom: "zoom", spotify: "Spotify",
  coinbase: "coinbase", chase: "CHASE", irs: "IRS", usps: "USPS", royalmail: "Royal Mail", booking: "Booking.com",
  airbnb: "airbnb", x: "X", generic: "",
};

/** Small square mark (avatar, favicon). */
export function BrandIcon({ brand, size = 40 }: { brand: BrandId; size?: number }) {
  const r = size * 0.22;
  const box = (bg: string, node: React.ReactNode, round = false) => (
    <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden className="shrink-0">
      {round ? <circle cx="20" cy="20" r="20" fill={bg} /> : <rect width="40" height="40" rx={r * (40 / size)} fill={bg} />}
      {node}
    </svg>
  );
  const letter = (ch: string, color: string, opts: { weight?: number; family?: string; sizePx?: number; italic?: boolean } = {}) => (
    <text x="20" y="21" dominantBaseline="middle" textAnchor="middle" fill={color} fontFamily={opts.family ?? SANS}
      fontWeight={opts.weight ?? 800} fontSize={opts.sizePx ?? 22} fontStyle={opts.italic ? "italic" : "normal"}>{ch}</text>
  );
  switch (brand) {
    case "netflix": return box("#000", letter("N", "#E50914", { weight: 900, sizePx: 26 }));
    case "google": case "gmail": return box("#fff", <>
      <circle cx="20" cy="20" r="19.5" fill="#fff" stroke="#e2e5e9" />
      {letter("G", "#4285F4", { weight: 700, sizePx: 22 })}</>, true);
    case "facebook": return box("#1877F2", letter("f", "#fff", { weight: 800, sizePx: 28 }), true);
    case "instagram": return (
      <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden className="shrink-0">
        <defs><linearGradient id="igg" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stopColor="#FEDA75" /><stop offset=".35" stopColor="#FA7E1E" /><stop offset=".6" stopColor="#D62976" /><stop offset="1" stopColor="#4F5BD5" /></linearGradient></defs>
        <rect width="40" height="40" rx="10" fill="url(#igg)" /><rect x="10" y="10" width="20" height="20" rx="6" fill="none" stroke="#fff" strokeWidth="2.4" />
        <circle cx="20" cy="20" r="4.6" fill="none" stroke="#fff" strokeWidth="2.4" /><circle cx="26.2" cy="13.8" r="1.4" fill="#fff" />
      </svg>);
    case "whatsapp": return box("#25D366", letter("W", "#fff", { sizePx: 20 }), true);
    case "microsoft": case "outlook": return (
      <svg width={size} height={size} viewBox="0 0 40 40" aria-hidden className="shrink-0">
        <rect width="40" height="40" rx="8" fill="#fff" stroke="#e2e5e9" />
        <rect x="9" y="9" width="10" height="10" fill="#F25022" /><rect x="21" y="9" width="10" height="10" fill="#7FBA00" />
        <rect x="9" y="21" width="10" height="10" fill="#00A4EF" /><rect x="21" y="21" width="10" height="10" fill="#FFB900" />
      </svg>);
    case "amazon": return box("#232F3E", <>{letter("a", "#fff", { sizePx: 22 })}<path d="M11 27 Q20 32 29 27" stroke="#FF9900" strokeWidth="2.4" fill="none" strokeLinecap="round" /></>);
    case "paypal": return box("#003087", letter("P", "#fff", { italic: true, sizePx: 22 }));
    case "apple": return box("#000", letter("A", "#fff", { weight: 600 }));
    case "dhl": return box("#FFCC00", letter("DHL", "#D40511", { italic: true, sizePx: 13, weight: 900 }));
    case "fedex": return box("#4D148C", letter("Fx", "#FF6600", { sizePx: 16 }));
    case "ups": return box("#351C15", letter("UPS", "#FFB500", { sizePx: 12 }));
    case "linkedin": return box("#0A66C2", letter("in", "#fff", { sizePx: 20 }));
    case "docusign": return box("#4C00FF", letter("D", "#fff", { sizePx: 20 }));
    case "dropbox": return box("#0061FE", <path d="M14 11 L20 15 L14 19 L8 15Z M26 11 L32 15 L26 19 L20 15Z M14 21 L20 25 L14 29 L8 25Z M26 21 L32 25 L26 29 L20 25Z" fill="#fff" />);
    case "zoom": return box("#0B5CFF", letter("Z", "#fff", { sizePx: 20 }), true);
    case "spotify": return box("#1DB954", letter("S", "#000", { sizePx: 20 }), true);
    case "coinbase": return box("#0052FF", letter("C", "#fff", { sizePx: 20 }), true);
    case "chase": return box("#117ACA", letter("C", "#fff", { sizePx: 20 }));
    case "irs": return box("#1A4480", letter("IRS", "#fff", { sizePx: 13 }));
    case "usps": return box("#333366", letter("US", "#fff", { sizePx: 15 }));
    case "royalmail": return box("#DA202A", letter("RM", "#FFD300", { sizePx: 15 }));
    case "booking": return box("#003580", letter("B.", "#fff", { sizePx: 18 }));
    case "airbnb": return box("#FF385C", letter("a", "#fff", { sizePx: 22 }), true);
    case "x": return box("#000", letter("X", "#fff", { sizePx: 20 }));
    default: return box("#e8ecf3", letter("?", "#475569", { sizePx: 18 }), true);
  }
}

/** Full wordmark as it appears at the top of a brand's e-mail or page. */
export function Wordmark({ brand, text, size = 28 }: { brand: BrandId; text?: string; size?: number }) {
  const word = text ?? BRAND_NAME[brand];
  const s = size;
  switch (brand) {
    case "netflix":
      return <span style={{ fontFamily: "'Arial Narrow', 'Helvetica Neue Condensed', Impact, Arial, sans-serif", fontWeight: 900, fontSize: s * 1.05, color: "#E50914", letterSpacing: "-0.02em", transform: "scaleY(1.15)", display: "inline-block", lineHeight: 1 }}>{word.toUpperCase()}</span>;
    case "google": case "gmail":
      return <span style={{ fontFamily: "'Product Sans', 'Google Sans', Arial, sans-serif", fontWeight: 500, fontSize: s, letterSpacing: "-0.01em", lineHeight: 1 }}>
        {[...word].map((ch, i) => <span key={i} style={{ color: GOOGLE_COLORS[i % GOOGLE_COLORS.length] }}>{ch}</span>)}
      </span>;
    case "facebook":
      return <span style={{ fontFamily: "'Helvetica Neue', Arial, sans-serif", fontWeight: 800, fontSize: s, color: "#1877F2", letterSpacing: "-0.035em", lineHeight: 1 }}>{word.toLowerCase()}</span>;
    case "instagram":
      return <span style={{ fontFamily: "'Brush Script MT', 'Segoe Script', cursive", fontSize: s * 1.15, color: "#262626", lineHeight: 1 }}>{word}</span>;
    case "microsoft": case "outlook":
      return <span className="inline-flex items-center" style={{ gap: s * 0.35 }}><BrandIcon brand="microsoft" size={s * 0.95} />
        <span style={{ fontFamily: "'Segoe UI', 'Segoe UI Web', Arial, sans-serif", fontWeight: 600, fontSize: s * 0.8, color: "#737373", lineHeight: 1 }}>{word}</span></span>;
    case "amazon":
      return <span className="relative inline-block" style={{ fontFamily: "Arial, sans-serif", fontWeight: 700, fontSize: s, color: "#111", letterSpacing: "-0.02em", lineHeight: 1, paddingBottom: s * 0.25 }}>
        {word.toLowerCase()}
        <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="absolute left-[6%] w-[80%]" style={{ bottom: 0, height: s * 0.3 }} aria-hidden><path d="M2 4 Q50 22 92 6" stroke="#FF9900" strokeWidth="5" fill="none" strokeLinecap="round" /><path d="M86 2 L95 6 L88 13" stroke="#FF9900" strokeWidth="4" fill="none" strokeLinecap="round" /></svg>
      </span>;
    case "paypal":
      return <span style={{ fontFamily: "Verdana, Arial, sans-serif", fontWeight: 800, fontStyle: "italic", fontSize: s, lineHeight: 1 }}>
        <span style={{ color: "#003087" }}>{word.slice(0, Math.ceil(word.length / 2))}</span><span style={{ color: "#009CDE" }}>{word.slice(Math.ceil(word.length / 2))}</span></span>;
    case "dhl":
      return <span style={{ background: "#FFCC00", padding: `${s * 0.18}px ${s * 0.45}px`, display: "inline-block", lineHeight: 1 }}>
        <span style={{ fontFamily: "Arial Black, Arial, sans-serif", fontWeight: 900, fontStyle: "italic", fontSize: s, color: "#D40511", letterSpacing: "-0.04em" }}>{word.toUpperCase()}</span></span>;
    case "linkedin":
      return <span className="inline-flex items-center" style={{ fontFamily: "Arial, sans-serif", fontWeight: 700, fontSize: s, color: "#0A66C2", lineHeight: 1 }}>
        {word}<span style={{ background: "#0A66C2", color: "#fff", borderRadius: s * 0.12, padding: `0 ${s * 0.1}px`, marginLeft: s * 0.06 }}>in</span></span>;
    case "docusign":
      return <span style={{ fontFamily: "Arial, sans-serif", fontWeight: 800, fontSize: s, color: "#000", lineHeight: 1 }}>{word}</span>;
    case "dropbox":
      return <span className="inline-flex items-center" style={{ gap: s * 0.3 }}><BrandIcon brand="dropbox" size={s} /><span style={{ fontFamily: "Arial, sans-serif", fontWeight: 700, fontSize: s * 0.85, color: "#1E1919" }}>{word}</span></span>;
    case "zoom":
      return <span style={{ fontFamily: "Arial Rounded MT Bold, Arial, sans-serif", fontWeight: 800, fontSize: s, color: "#0B5CFF", letterSpacing: "-0.02em", lineHeight: 1 }}>{word.toLowerCase()}</span>;
    case "spotify":
      return <span className="inline-flex items-center" style={{ gap: s * 0.25 }}><BrandIcon brand="spotify" size={s} /><span style={{ fontFamily: "Arial, sans-serif", fontWeight: 800, fontSize: s * 0.85, color: "#191414" }}>{word}</span></span>;
    case "coinbase":
      return <span style={{ fontFamily: "Arial, sans-serif", fontWeight: 700, fontSize: s, color: "#0052FF", lineHeight: 1 }}>{word.toLowerCase()}</span>;
    case "chase":
      return <span style={{ fontFamily: "Arial, sans-serif", fontWeight: 800, fontSize: s * 0.9, color: "#117ACA", letterSpacing: "0.08em", lineHeight: 1 }}>{word.toUpperCase()}</span>;
    case "fedex":
      return <span style={{ fontFamily: "Arial Black, Arial, sans-serif", fontWeight: 900, fontSize: s, lineHeight: 1, letterSpacing: "-0.04em" }}>
        <span style={{ color: "#4D148C" }}>{word.slice(0, 3)}</span><span style={{ color: "#FF6600" }}>{word.slice(3)}</span></span>;
    case "airbnb":
      return <span style={{ fontFamily: "Arial, sans-serif", fontWeight: 800, fontSize: s, color: "#FF385C", lineHeight: 1 }}>{word.toLowerCase()}</span>;
    case "booking":
      return <span style={{ fontFamily: "Arial, sans-serif", fontWeight: 800, fontSize: s, color: "#003580", lineHeight: 1 }}>{word}</span>;
    default:
      return <span className="inline-flex items-center" style={{ gap: s * 0.3 }}><BrandIcon brand={brand} size={s} />
        <span style={{ fontFamily: SANS, fontWeight: 700, fontSize: s * 0.8, color: "#111" }}>{word}</span></span>;
  }
}

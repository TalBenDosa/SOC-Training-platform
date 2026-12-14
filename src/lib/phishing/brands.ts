/**
 * Fictional everyday brands for phishing cases. Real brands are NOT used (legal memo
 * research/phishing/legal/TRADEMARK-CASELAW-he.md, 2026-12-09): no real names, logos, trade
 * dress or real-brand typos. Each brand here has its own invented identity, drawn in code
 * (Brandmark.tsx), so a mail or page looks like a real company's at a glance. Typosquats are
 * of THESE names ("Flickwave" -> "Flikwave"). Before production every name gets a trademark
 * register check (Israel ILPO, EUIPO, USPTO).
 */
export type WordStyle =
  | "caps-condensed"  // heavy condensed capitals
  | "lower-round"     // rounded lowercase
  | "icon-word"       // square or round mark + word
  | "two-tone"        // word split into two colours
  | "boxed"           // word on a coloured block with an accent bar
  | "serif-caps"      // spaced serif capitals
  | "word-badge";     // word + small coloured badge

export interface BrandSpec {
  name: string;          // display name as the brand writes it
  category: string;
  color: string;         // primary
  accent?: string;       // second colour
  style: WordStyle;
  icon: { bg: string; fg: string; glyph: string; shape: "square" | "circle" | "squircle" };
}

export const BRANDS = {
  flickwave: { name: "Flickwave", category: "video streaming", color: "#6D28D9", accent: "#F59E0B", style: "caps-condensed", icon: { bg: "#1E1033", fg: "#F59E0B", glyph: "F", shape: "squircle" } },
  circlo: { name: "circlo", category: "social network", color: "#0E9F9A", style: "lower-round", icon: { bg: "#0E9F9A", fg: "#fff", glyph: "c", shape: "circle" } },
  orbimail: { name: "Orbimail", category: "personal email and account", color: "#2459D6", accent: "#5B8DEF", style: "icon-word", icon: { bg: "#2459D6", fg: "#fff", glyph: "O", shape: "circle" } },
  cartwell: { name: "Cartwell", category: "online marketplace", color: "#E2571B", accent: "#1F2937", style: "two-tone", icon: { bg: "#E2571B", fg: "#fff", glyph: "C", shape: "squircle" } },
  paylio: { name: "Paylio", category: "payments wallet", color: "#05704F", accent: "#14B87A", style: "two-tone", icon: { bg: "#05704F", fg: "#fff", glyph: "P", shape: "squircle" } },
  veltrapost: { name: "Veltra Post", category: "parcel courier", color: "#1E3A8A", accent: "#A3E635", style: "boxed", icon: { bg: "#1E3A8A", fg: "#A3E635", glyph: "V", shape: "square" } },
  workvine: { name: "Workvine", category: "professional network", color: "#166534", accent: "#4ADE80", style: "word-badge", icon: { bg: "#166534", fg: "#fff", glyph: "W", shape: "square" } },
  inkpath: { name: "Inkpath", category: "e-signature", color: "#BE185D", accent: "#F9A8D4", style: "icon-word", icon: { bg: "#BE185D", fg: "#fff", glyph: "i", shape: "squircle" } },
  boxlane: { name: "Boxlane", category: "file sharing", color: "#0369A1", accent: "#38BDF8", style: "icon-word", icon: { bg: "#0369A1", fg: "#fff", glyph: "B", shape: "square" } },
  meetro: { name: "meetro", category: "video meetings", color: "#0891B2", style: "lower-round", icon: { bg: "#0891B2", fg: "#fff", glyph: "m", shape: "circle" } },
  orvane: { name: "Orvane Bank", category: "retail bank", color: "#0F1E3D", accent: "#C99A2E", style: "serif-caps", icon: { bg: "#0F1E3D", fg: "#C99A2E", glyph: "O", shape: "square" } },
  telvio: { name: "Telvio", category: "mobile carrier", color: "#D61F4E", style: "word-badge", icon: { bg: "#D61F4E", fg: "#fff", glyph: "T", shape: "circle" } },
  chirpa: { name: "Chirpa", category: "messaging app", color: "#CA8A04", accent: "#1C1917", style: "lower-round", icon: { bg: "#FACC15", fg: "#1C1917", glyph: "c", shape: "circle" } },
  nimbus: { name: "Nimbus 365", category: "work suite (mail, files, sign-in)", color: "#1D4ED8", accent: "#93C5FD", style: "icon-word", icon: { bg: "#1D4ED8", fg: "#fff", glyph: "N", shape: "square" } },
  // Wave Q (2026-12-14): the two-step sign-in (MFA) service AZ Meerhoven runs behind its AD FS.
  loqvane: { name: "Loqvane", category: "two-step sign-in (MFA) service", color: "#3730A3", accent: "#A5B4FC", style: "icon-word", icon: { bg: "#3730A3", fg: "#fff", glyph: "L", shape: "squircle" } },
  tripsela: { name: "Tripsela", category: "travel booking", color: "#0E7490", accent: "#FB923C", style: "two-tone", icon: { bg: "#0E7490", fg: "#fff", glyph: "t", shape: "squircle" } },
  generic: { name: "", category: "no brand", color: "#475569", style: "icon-word", icon: { bg: "#E8ECF3", fg: "#475569", glyph: "?", shape: "circle" } },
} satisfies Record<string, BrandSpec>;

export type BrandId = keyof typeof BRANDS;
export const brandSpec = (id: BrandId): BrandSpec => BRANDS[id];

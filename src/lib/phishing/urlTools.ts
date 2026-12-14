/** URL helpers for the analyst tools (isomorphic, no dependencies). */

// Minimal RFC 3492 punycode decoder for "xn--" labels.
function decodeLabel(input: string): string {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const out: number[] = [];
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
  const adapt = (delta: number, numPoints: number, first: boolean) => {
    let k = 0;
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
    return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      const c = input.charCodeAt(idx++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) return input;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
      if (idx > input.length) return input;
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

export function hostToUnicode(host: string): string {
  return host.split(".").map(l => (l.toLowerCase().startsWith("xn--") ? decodeLabel(l.slice(4)) : l)).join(".");
}

const TWO_LEVEL = new Set(["co.uk", "org.uk", "ac.uk", "co.il", "org.il", "ac.il", "gov.il", "com.au", "co.jp", "com.br", "co.za", "com.mx", "co.nz", "org.nz", "ac.nz", "govt.nz", "com.sg", "edu.sg", "org.au", "net.au", "com.pt"]);
export function registrableDomain(host: string): string {
  const h = host.replace(/\.$/, "").toLowerCase();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return h;
  const p = h.split(".");
  if (p.length <= 2) return h;
  const last2 = p.slice(-2).join(".");
  return TWO_LEVEL.has(last2) ? p.slice(-3).join(".") : last2;
}

export interface UrlParts {
  scheme: string; host: string; hostUnicode: string; port: string; registrable: string; path: string;
  params: { k: string; v: string }[]; isIp: boolean; userinfo: string;
}
export function parseUrl(raw: string): UrlParts | null {
  try {
    const u = new URL(raw);
    const params: { k: string; v: string }[] = [];
    u.searchParams.forEach((v, k) => params.push({ k, v }));
    return {
      scheme: u.protocol.replace(":", ""), host: u.hostname, hostUnicode: hostToUnicode(u.hostname), port: u.port,
      registrable: registrableDomain(u.hostname), path: u.pathname + (u.hash || ""), params,
      isIp: /^\d+\.\d+\.\d+\.\d+$/.test(u.hostname), userinfo: u.username ? `${u.username}${u.password ? ":***" : ""}` : "",
    };
  } catch { return null; }
}

/**
 * R5 playtest: what a browser's address bar shows for a URL. Browsers display an internationalised
 * host in Unicode when it passes their spoof checks (Chromium docs/idn.md: one script, no
 * whole-script confusable, not a top domain once diacritics are removed), so the bar shows the Unicode
 * form while the request, the proxy log and DNS carry the xn-- form. No case uses an IDN host since wave K
 * (round 7: a visible homoglyph decided an expert case); the rule stays for any future one.
 */
export function addressBarParts(url: string): { scheme: string; host: string; rest: string } {
  const scheme = url.startsWith("https://") ? "https://" : url.startsWith("http://") ? "http://" : "";
  try {
    const u = new URL(url);
    const at = url.toLowerCase().indexOf(u.host.toLowerCase());
    const rest = at >= 0 ? url.slice(at + u.host.length) : url.slice(scheme.length + u.host.length);
    return { scheme, host: hostToUnicode(u.host), rest };
  } catch { return { scheme: "", host: url, rest: "" }; }
}
export const addressBarText = (url: string): string => { const p = addressBarParts(url); return `${p.scheme}${p.host}${p.rest}`; };

export function defang(url: string): string {
  return url.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
}

/** Age in days on the report date (all cases are set on this date). */
export const REPORT_DATE = "2026-12-08";
export function ageDays(iso?: string): number | null {
  if (!iso || !/^\d{4}-\d{2}-\d{2}/.test(iso)) return null;
  return Math.round((Date.parse(REPORT_DATE) - Date.parse(iso.slice(0, 10))) / 86400000);
}

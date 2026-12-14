/** Parse a raw RFC 5322 header block for the Headers tool (isomorphic). */
export interface ParsedHeaders {
  fields: { name: string; value: string }[];
  get: (name: string) => string | undefined;
  getAll: (name: string) => string[];
  received: { from: string; by: string; with: string; date: string; raw: string }[];
  auth: { spf?: string; dkim?: string; dmarc?: string; compauth?: string; raw?: string };
}

export function parseHeaders(raw: string): ParsedHeaders {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const fields: { name: string; value: string }[] = [];
  for (const line of lines) {
    if (/^[ \t]/.test(line) && fields.length) { fields[fields.length - 1].value += " " + line.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(line);
    if (m) fields.push({ name: m[1], value: m[2] });
  }
  const getAll = (n: string) => fields.filter(f => f.name.toLowerCase() === n.toLowerCase()).map(f => f.value);
  const get = (n: string) => getAll(n)[0];
  // Received headers are prepended by each hop, so the LAST one is the first hop. Show origin first.
  const received = getAll("Received").map(v => {
    const pick = (re: RegExp) => re.exec(v)?.[1]?.trim() ?? "";
    return { from: pick(/from\s+(.+?)\s+(?:by|with|id|;)/i), by: pick(/by\s+(.+?)\s+(?:with|id|via|;)/i), with: pick(/with\s+(\S+)/i), date: v.includes(";") ? v.slice(v.lastIndexOf(";") + 1).trim() : "", raw: v };
  }).reverse();
  const ar = getAll("Authentication-Results")[0] ?? getAll("ARC-Authentication-Results")[0];
  const res = (k: string) => ar ? new RegExp(`\b${k}=(\w+)`, "i").exec(ar)?.[1]?.toLowerCase() : undefined;
  return { fields, get, getAll, received, auth: { spf: res("spf"), dkim: res("dkim"), dmarc: res("dmarc"), compauth: res("compauth"), raw: ar } };
}

/**
 * Wave Q (R10 tier1): where a reply would go. A real mail client does not show Reply-To in the reading pane; it uses it
 * when you press Reply. The artifact's `replyTo` (when set) or else the Reply-To header of the raw source, else From.
 */
export function replyAddressOf(a: { replyTo?: string; rawHeaders: string; fromAddress: string }): string {
  if (a.replyTo) return a.replyTo;
  const v = parseHeaders(a.rawHeaders).get("Reply-To");
  const m = v ? /<([^>]+)>/.exec(v)?.[1] ?? /[^\s,;<>"]+@[^\s,;<>"]+/.exec(v)?.[0] : undefined;
  return m ?? a.fromAddress;
}

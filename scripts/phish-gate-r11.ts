/**
 * Gate checks for the round 9 playtest fixes, wave O (2026-12-14). Called by validate-phishing.ts.
 *
 *  G64  every host the scope step and the host targets offer is a device: it is the host of an endpoint or proxy
 *       row, or a record names it in a device field (Device, Host, Hostname, Laptop, Phone...) or in its title.
 *       A booking or document number that only looks like a host name (TS-7305-2281) is never offered.
 *  G65  one byte rule per proxy: a proxy row's received bytes include the response headers, so a 200 row for a
 *       URL whose body size the URLs tool states exactly ("5,906 bytes") is larger than the body by a plausible
 *       header size, never equal or within a few bytes of it (a different answer to the user, such as a signed-in
 *       page or a compressed body, is not compared).
 *  G66  one proxy mode per company: a CONNECT row with no user agent needs a proxySource that says TLS is
 *       passed through (a tunnel-mode gateway that did not decrypt it); a CONNECT row with a user agent needs a
 *       proxySource that names an explicit proxy (the client itself sent CONNECT with its headers).
 *  G67  one scope rule (R9 tier1): a host is in scope only when attack code ran on it, so every scope host has a
 *       payload_ran indicator with an endpoint row on that host; a host is never in scope in a case whose key
 *       has no payload_ran indicator (a file saved and never started is quarantined, not scoped).
 *  G68  the staff directory is complete (R9, every tester): every case has tools.people, and every person of the
 *       organisation named in the brief, in a tool row (user, recipient, sender) or in a record is in it, the
 *       reporter included. A person seen only at another domain (a partner) is not required.
 */
import { scopeCandidates } from "../src/lib/phishing/collect";
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

const DEVICE_FIELD = /device|host|computer|laptop|phone|workstation|machine|iphone|serial/i;

// ── G64 ──────────────────────────────────────────────────────────────────────
export function checkR11Hosts(c: PhishCase, report: Report): void {
  const t = c.tools;
  const seen = new Set<string>();
  t.endpointEvents?.rows.forEach(r => seen.add(r.host.toUpperCase()));
  t.proxyLogs?.forEach(r => { if (r.host) seen.add(r.host.toUpperCase()); });
  const recordHay = (t.businessRecords ?? []).map(r => `${r.title}\n${r.fields.filter(f => DEVICE_FIELD.test(f.k) || DEVICE_FIELD.test(r.system)).map(f => f.v).join("\n")}`).join("\n").toUpperCase();
  for (const h of scopeCandidates(c).hosts) {
    if (seen.has(h.toUpperCase()) || recordHay.includes(h.toUpperCase())) continue;
    report("G64", c.id, `"${h}" is offered as a host but no endpoint or proxy row runs on it and no record names it as a device`);
  }
}

// ── G65 ──────────────────────────────────────────────────────────────────────
const EXACT_BYTES = /(?:^|[\s,;(])(\d{1,3}(?:,\d{3})+|\d+) bytes\b/;
export function checkR11Bytes(c: PhishCase, report: Report): void {
  const body = new Map<string, number>();
  for (const u of c.tools.urls) for (const r of u.httpRequests ?? []) {
    if (r.status !== 200 || !r.note) continue;
    const m = EXACT_BYTES.exec(r.note);
    if (m) body.set(r.url, Number(m[1].replace(/,/g, "")));
  }
  for (const r of c.tools.proxyLogs ?? []) {
    if (r.status !== 200 || r.bytes === undefined || r.method !== "GET") continue;
    const b = body.get(r.url);
    if (b === undefined) continue;
    // A user's browser can get another answer than the sandbox (a signed-in page, a compressed body): only a count
    // within a few bytes of the sandbox body is checked, since that is the same body counted without its headers.
    const over = r.bytes - b;
    if (over > -100 && over < 100)
      report("G65", c.id, `proxy ${r.spot ?? r.time} ${r.url}: received ${r.bytes} bytes for a ${b}-byte body; the proxy counts the response headers too, so expect 100 to 1,500 bytes more`);
  }
}

// ── G66 ──────────────────────────────────────────────────────────────────────
export function checkR11ProxyMode(c: PhishCase, report: Report): void {
  const src = c.tools.proxySource ?? "";
  for (const r of c.tools.proxyLogs ?? []) {
    if (r.method !== "CONNECT") continue;
    if (!r.userAgent && !/passed through/i.test(src))
      report("G66", c.id, `proxy ${r.spot ?? r.time}: a CONNECT row without a user agent needs a proxySource that says the TLS connection was passed through`);
    if (r.userAgent && !/explicit/i.test(src))
      report("G66", c.id, `proxy ${r.spot ?? r.time}: a CONNECT row with the client's user agent means the client sent CONNECT itself; the proxySource must name an explicit proxy`);
  }
}

// ── G67 ──────────────────────────────────────────────────────────────────────
export function checkR11Scope(c: PhishCase, k: PhishKey, report: Report): void {
  const hosts = k.scope?.hosts ?? [];
  if (!hosts.length) return;
  const ran = k.indicators.filter(i => i.type === "payload_ran");
  if (!ran.length) { report("G67", c.id, `hosts ${hosts.join(", ")} are in scope but no payload_ran indicator shows attack code running`); return; }
  const rows = c.tools.endpointEvents?.rows ?? [];
  for (const h of hosts) {
    const on = ran.some(i => i.spots.some(sp => rows.some(r => r.spot === sp && r.host.toUpperCase() === h.toUpperCase())));
    if (!on) report("G67", c.id, `host ${h} is in scope but no payload_ran spot is an endpoint row on it`);
  }
}

// ── G68 ──────────────────────────────────────────────────────────────────────
const HANDLE = /\b([a-z]\.[a-z][a-z-]+)(?:@([a-z0-9.-]+\.[a-z]{2,}))?/g;
export function checkR11Directory(c: PhishCase, report: Report): void {
  const t = c.tools;
  if (!t.people?.length) { report("G68", c.id, "no staff directory (tools.people): the reporter and every colleague named in the case need a role line"); return; }
  const own = (c.org.domain ?? "").toLowerCase();
  const seen = new Map<string, boolean>(); // handle -> seen bare or at our own domain
  const scan = (text?: string) => {
    if (!text) return;
    for (const m of text.toLowerCase().matchAll(HANDLE)) {
      const [, h, d] = m;
      if (/\.(exe|dll|js|css|png|zip|msi|lnk|pdf|html?|php|txt|xlsx|docx|json|log)$/.test(h)) continue;
      const ours = !d || (own && d.endsWith(own));
      seen.set(h, (seen.get(h) ?? false) || !!ours);
    }
  };
  scan(c.brief);
  t.proxyLogs?.forEach(r => scan(r.user)); t.signInLog?.rows.forEach(r => scan(r.user)); t.endpointEvents?.rows.forEach(r => scan(r.user));
  t.auditLogs?.forEach(l => l.rows.forEach(r => scan(r.user)));
  t.mailboxSearch?.rows.forEach(r => { scan(r.recipient); scan(r.sender); });
  t.businessRecords?.forEach(r => { scan(r.title); r.fields.forEach(f => { scan(f.k); scan(f.v); }); });
  const named = new Set(t.people.map(p => p.user.toLowerCase().split("@")[0]));
  for (const [h, ours] of seen) if (ours && !named.has(h)) report("G68", c.id, `${h} is named in the case but not in the staff directory (tools.people)`);
}

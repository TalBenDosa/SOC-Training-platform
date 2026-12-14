/**
 * Gate checks from the round-7 playtest fixes, waves K and L (2026-12-13). Called by validate-phishing.ts.
 * (G46, the light intermediate scope step, lives in validate-phishing.ts next to W2-5.)
 *
 *  G47  expert first step: every expert malicious key names `firstStep` (accepted first actions, each a
 *       required, not optional, action, and an explanation); no other key has one.
 *  G48  message trace and mail search show delivery only: no read state, no clicks in a mail search status.
 *  G49  a Defender alert id (da<ticks>_<n>) carries the .NET ticks of a time within a week before the report.
 *  G50  every tool shows local time: no tool zone is plain UTC (the raw records keep their own UTC stamps).
 *  G51  MailItemsAccessed Sync is audited per folder: a Sync record has no single Item object.
 *  G52  Okta user.session.start precedes the MFA verification of the same user in the same view.
 *  G53  an attacker's browser string (rows from 203.0.113.0/24) is not reused by another case.
 *  G54  expert artifacts hide no verdict in plain sight: no internationalised host shown in Unicode in the
 *       address bar, no base64 link parameter that decodes to another site, and (advanced and expert) no
 *       wp-content or wp-includes path in the address bar.
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { addressBarText, parseUrl, registrableDomain, REPORT_DATE } from "../src/lib/phishing/urlTools";

type Report = (code: string, id: string, msg: string) => void;
const TICKS_AT_EPOCH = 621355968000000000n;

/** Visible text of the artifact (links, buttons, inline text, SMS bubbles, address bar). */
function artifactText(c: PhishCase): string {
  return JSON.stringify(c.artifact.kind === "email" ? { ...c.artifact, rawHeaders: "" } : c.artifact);
}

export function checkWaveK(c: PhishCase, k: PhishKey, report: Report): void {
  // G47
  const expertAttack = c.level === "expert" && k.verdict === "malicious";
  if (expertAttack && !k.firstStep) report("G47", c.id, "expert malicious key without firstStep");
  if (!expertAttack && k.firstStep) report("G47", c.id, "firstStep is only for expert malicious keys");
  if (k.firstStep) {
    const req = new Set(k.actions.required.filter(s => typeof s === "string" || !s.optional).flatMap(s => (typeof s === "string" ? [s] : [s.action, ...(s.alt ?? [])])));
    if (!k.firstStep.actions.length) report("G47", c.id, "firstStep names no action");
    for (const a of k.firstStep.actions) if (!req.has(a)) report("G47", c.id, `firstStep action ${a} is not a required action`);
    if (k.firstStep.explain.length < 60) report("G47", c.id, "firstStep explanation is missing or too short");
  }
  // G48
  for (const r of c.tools.mailboxSearch?.rows ?? [])
    if (/\b(read|unread|clicked|opened)\b/i.test(r.status)) report("G48", c.id, `${r.spot ?? r.time}: mail search status "${r.status}" carries read or click state`);
  // G49
  const report0 = Date.parse(`${REPORT_DATE}T23:59:59Z`);
  for (const rec of c.tools.businessRecords ?? []) for (const f of rec.fields) for (const m of f.v.matchAll(/\bda(\d{18})_-?\d+/g)) {
    const ms = Number((BigInt(m[1]) - TICKS_AT_EPOCH) / 10000n);
    if (!(ms <= report0 && ms >= report0 - 8 * 86400000)) report("G49", c.id, `${rec.spot ?? rec.title}: alert id ${m[0]} decodes to ${new Date(ms).toISOString()}, not a time in the week of the report`);
  }
  // G50
  const zones: [string, string | undefined][] = [["proxy", c.tools.proxyTz], ["sign-in log", c.tools.signInLog?.tz], ["endpoint", c.tools.endpointEvents?.tz], ["mail search", c.tools.mailboxSearch?.tz], ...(c.tools.auditLogs ?? []).map(l => [`audit (${l.source.slice(0, 40)})`, l.tz] as [string, string])];
  for (const [where, tz] of zones) if (tz && /^\s*UTC\b/i.test(tz)) report("G50", c.id, `${where} rows are in "${tz}"; every tool shows the organisation's local time`);
  // G51
  for (const l of c.tools.auditLogs ?? []) for (const r of l.rows) if (/MailItemsAccessed/.test(r.event) && /"MailAccessType"[^}]*"Sync"/.test(r.raw) && /"Item"\s*:/.test(r.raw))
    report("G51", c.id, `${r.spot ?? r.time}: a MailItemsAccessed Sync record names a single Item; Sync is audited per folder`);
  // G52
  const okta: { time: string; user: string; ev: string }[] = [];
  for (const r of c.tools.signInLog?.rows ?? []) okta.push({ time: r.time, user: r.user, ev: `${r.eventType} ${r.details ?? ""}` });
  for (const l of c.tools.auditLogs ?? []) for (const r of l.rows) okta.push({ time: r.time, user: r.user ?? "", ev: r.event });
  for (const s of okta.filter(x => /user\.session\.start/.test(x.ev))) {
    const mfa = okta.filter(x => x.user === s.user && /user\.authentication\.auth_via_mfa/.test(x.ev) && x.time.slice(0, 13) === s.time.slice(0, 13));
    if (mfa.some(x => x.time <= s.time)) report("G52", c.id, `user.session.start for ${s.user} at ${s.time} is not before the MFA verification (${mfa.map(x => x.time).join(", ")}); Okta starts the session after the password`);
  }
  // G54
  if (c.level === "expert" && c.artifact.kind === "web") {
    const host = parseUrl(c.artifact.url)?.host ?? "";
    if (addressBarText(c.artifact.url).includes(host) === false && /xn--/.test(host)) report("G54", c.id, `the address bar shows ${host} in Unicode: a homoglyph read off the bar decides an expert case`);
  }
  if (c.level === "expert") {
    const text = artifactText(c);
    for (const m of text.matchAll(/https?:\/\/([a-z0-9.-]+)\/[^\s"]*?[?&](?:u|url|r|q|target|redirect)=([A-Za-z0-9+/_-]{16,}={0,2})/gi)) {
      let dec = "";
      try { dec = Buffer.from(m[2].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"); } catch { continue; }
      const h = /^https?:\/\/([a-z0-9.-]+)/i.exec(dec)?.[1];
      if (h && registrableDomain(h) !== registrableDomain(m[1])) report("G54", c.id, `a visible link carries base64 that decodes to ${h}, another site than ${m[1]}`);
    }
  }
  if ((c.level === "advanced" || c.level === "expert") && c.artifact.kind === "web" && /\/wp-(content|includes)\//i.test(c.artifact.url))
    report("G54", c.id, "the address bar shows a wp-content or wp-includes path, a compromised-site tell read off the bar");
}

/** G53: one attacker browser string per case. */
export function checkWaveKSet(cases: PhishCase[], report: Report): void {
  const seen = new Map<string, string>();
  for (const c of cases) {
    const uas = new Set<string>();
    for (const r of c.tools.proxyLogs ?? []) if (r.userAgent && (r.clientIp ?? "").startsWith("203.0.113.")) uas.add(r.userAgent);
    for (const r of c.tools.signInLog?.rows ?? []) if (r.userAgent && r.clientIp.startsWith("203.0.113.")) uas.add(r.userAgent);
    for (const ua of uas) {
      if (!/(Windows NT|X11; Linux|Macintosh)/.test(ua)) continue; // phones share stock strings for real
      const other = seen.get(ua);
      if (other && other !== c.id) report("G53", c.id, `attacker browser "${ua.slice(0, 90)}" is also used in ${other}; vary attacker builds`);
      else seen.set(ua, c.id);
    }
  }
}

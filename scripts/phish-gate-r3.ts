/**
 * Gate checks from playtest round 3 (2026-12-11). Called by validate-phishing.ts for every case.
 *
 *  G16b  tool text (sandbox notes, request notes, reputation notes, attachment sandbox lines) states a conclusion or an absence in prose ("loads nothing from", "no PDF is
 *        downloaded", "contacted every 60 s by samples run in sandboxes"). A tool shows what it saw;
 *        an absence is a field (Downloads: none), never the author's reading of it.
 *  G7b   proxy pivots: a 3xx row names its Location, a POST row its request size, every row the
 *        source host or client IP.
 *  G20   benign grading is one rule in every case: our stamp line is a spot; a passing stamp is an
 *        aligned_auth clear, a failing one sits in the auth-fail indicator; in a malicious case with
 *        aligned authentication every non-indicator DKIM-Signature spot is an aligned_auth clear;
 *        a sign-in row that shares a session with a keyed benign row is keyed too.
 *  G21   a compromised partner or contact (compromised_sender): notify_partner is required, and a
 *        block of that partner's real address is optional (never required).
 *  G22   WHOIS: a subdomain carries no registration fields; a registry is not a registrar; a WHOIS
 *        spot in a key belongs to a domain its text names.
 *  G23   header form: Return-Path is an angle-addr; Exchange Online Network-Message-Ids are the
 *        2026 time-ordered form (last group = the .NET tick count, 08df from about August 2026; G30 checks the exact time); Postfix long queue ids have the "z" separator
 *        after ten characters, no vowels, and encode the time of their Received line; a Google Group delivery carries the Groups headers.
 *  G24   the intermediate action list holds every action an intermediate key grades.
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { specAction } from "../src/lib/phishing/types";
import { clientCase } from "../src/lib/phishing/clientCase";
import { registrableDomain } from "../src/lib/phishing/urlTools";
import { INTERMEDIATE_ACTIONS } from "../src/lib/phishing/guidance";
import { queueIdSeconds } from "./phish-qid";

type Report = (code: string, id: string, msg: string) => void;

function fields(raw: string): { name: string; value: string }[] {
  const out: { name: string; value: string }[] = [];
  for (const l of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (l === "") break;
    if (/^[ \t]/.test(l) && out.length) { out[out.length - 1].value += " " + l.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(l);
    if (m) out.push({ name: m[1], value: m[2] });
  }
  return out;
}

/** Prose that concludes, or states an absence, inside tool output. Quoted text is skipped. */
export const G16B = [
  /\b(?:no|nothing|none|not any|never)\b[^.;]{0,60}?\b(?:downloaded|loaded|requested|submitted|rendered|contacted|fetched)\b/i,
  /\bloads? nothing\b/i, /\bno further (?:request|traffic|contact)/i, /\bat any point\b/i,
  /\b(?:samples?|DLLs?)\b[^.]{0,40}\bsandbox/i, /\bin sandboxes\b/i,
  /\bevery \d+\s?(?:s|sec|seconds?|min|minutes?)\b/i, /\bperiodic(?:ally)?\b/i,
  /\bscript user agents?\b/i, /\bcustomer networks\b/i,
  // R4: "no download", "no sign-in box" and the like are the author's reading; a field says "Downloads: none".
  /\bno (?:downloads?|sign-in (?:box|form)|login (?:box|form))\b/i,
];
const unquote = (x: string) => x.replace(/"[^"]*"/g, '""').replace(/'[^']*'/g, "''");

const AUTH_FAIL = ["spf_fail", "dkim_fail", "dmarc_fail"];
const hasType = (i: PhishKey["indicators"][number], t: string) => i.type === t || !!i.accept?.includes(t as never);

export function checkR3(c: PhishCase, k: PhishKey, report: Report) {
  const t = c.tools;
  const a = c.artifact;

  // ── G16b ──
  const prose: [string, string | undefined][] = [];
  for (const u of t.urls) { prose.push([`sandbox ${u.url} screenshot`, u.screenshotNote]); u.httpRequests?.forEach(r => prose.push([`sandbox ${u.url} request note`, r.note])); }
  for (const d of t.domains) d.reputation.forEach(r => prose.push([`${d.domain} reputation note (${r.engine})`, r.note]));
  for (const ip of t.ips ?? []) ip.reputation.forEach(r => prose.push([`${ip.ip} reputation note (${r.engine})`, r.note]));
  // R4: attachment sandbox lines are tool output too.
  if (a.kind === "email") for (const f of a.attachments ?? []) f.analysis.sandbox?.forEach((l, n) => prose.push([`attachment ${f.name} sandbox line ${n + 1}`, l]));
  for (const [where, txt] of prose) {
    if (!txt) continue;
    const m = G16B.map(re => unquote(txt).match(re)).find(Boolean);
    if (m) report("G16", c.id, `${where} states a conclusion ("${m[0]}"): "${txt.slice(0, 110)}"`);
  }

  // ── G7b ──
  for (const r of t.proxyLogs ?? []) {
    const row = `proxy row ${r.time} ${r.method} ${r.url.slice(0, 60)}`;
    if (r.status >= 300 && r.status < 400 && !r.location) report("G7", c.id, `${row}: a ${r.status} answer names its Location`);
    if (r.method === "POST" && r.requestBytes === undefined) report("G7", c.id, `${row}: a POST row shows its request size (requestBytes)`);
    if (!r.host && !r.clientIp) report("G7", c.id, `${row}: no source host or client IP`);
  }

  // ── G20 ──
  const indSpots = new Set(k.indicators.flatMap(i => i.spots));
  const clearOf = (sp: string, reason: string) => (k.clears ?? []).some(cl => cl.spots.includes(sp) && (cl.reason === reason || cl.accept?.includes(reason as never)));
  const decoy = (sp: string) => (k.decoys ?? []).some(d => d.spot === sp);
  if (a.kind === "email" && a.gateway?.stamp) {
    const shipped = clientCase(c).artifact;
    const stampSpot = shipped.kind === "email" ? shipped.headerSpots?.find(h => /^Authentication-Results$/i.test(h.header) && a.gateway!.stamp!.includes(h.match))?.spot : undefined;
    if (!stampSpot) report("G20", c.id, "our gateway's Authentication-Results line is not a spot (headerSpots, header Authentication-Results, a match inside the stamp)");
    else if (k.auth) {
      if (k.auth.dmarcResult === "pass" && !clearOf(stampSpot, "aligned_auth")) report("G20", c.id, `DMARC passes, but our stamp spot ${stampSpot} is not in an aligned_auth clear`);
      for (const ind of k.indicators) if (AUTH_FAIL.some(x => hasType(ind, x)) && !ind.spots.includes(stampSpot)) report("G20", c.id, `${ind.type} does not count on our stamp spot ${stampSpot}`);
      if (k.auth.dmarcResult !== "pass" && !indSpots.has(stampSpot) && !decoy(stampSpot) && !clearOf(stampSpot, "aligned_auth")) report("G20", c.id, `our stamp spot ${stampSpot} is neither an indicator, a decoy nor a clear`);
    }
    if (k.verdict === "malicious" && k.auth && (k.auth.dkimAligned || k.auth.spfAligned)) {
      for (const h of a.headerSpots ?? []) if (/^DKIM-Signature$/i.test(h.header) && !indSpots.has(h.spot) && !clearOf(h.spot, "aligned_auth"))
        report("G20", c.id, `authentication passes and aligns, but the DKIM-Signature spot ${h.spot} is not an aligned_auth clear (the same check earns the same bonus in every case)`);
    }
  }
  const keyedBenign = (sp?: string) => !!sp && (decoy(sp) || (k.clears ?? []).some(cl => cl.spots.includes(sp)));
  const rows = t.signInLog?.rows ?? [];
  for (const r of rows) {
    if (!r.sessionId || !keyedBenign(r.spot)) continue;
    for (const o of rows) if (o !== r && o.sessionId === r.sessionId && o.spot && !keyedBenign(o.spot) && !indSpots.has(o.spot))
      report("G20", c.id, `sign-in row ${o.spot} (${o.time} ${o.eventType}) shares session ${r.sessionId} with the keyed benign row ${r.spot} but is not keyed itself`);
  }

  // ── G21 ──
  if (k.indicators.some(i => i.type === "compromised_sender" && i.weight === "required")) {
    const np = k.actions.required.find(s => specAction(s) === "notify_partner");
    if (!np || (typeof np !== "string" && np.optional)) report("G21", c.id, "a compromised partner or contact sends this: notify_partner must be required");
    const from = a.kind === "email" ? a.fromAddress.toLowerCase() : "";
    for (const s of k.actions.required) if (typeof s !== "string" && s.action === "block_sender" && !s.optional && (s.targets ?? []).some(x => x.toLowerCase() === from))
      report("G21", c.id, `block_sender requires the partner's real address ${from}; a temporary block of it is optional (mark the spec optional)`);
  }

  // ── G22 ──
  for (const d of t.domains) {
    const apex = registrableDomain(d.domain) === d.domain.toLowerCase();
    if (!apex && (d.registered || d.registrar || d.registrant)) report("G22", c.id, `${d.domain} is a subdomain: WHOIS fields (created, registrar, registrant) belong to ${registrableDomain(d.domain)} only`);
    if (/\bregistry\b/i.test(d.registrar ?? "")) report("G22", c.id, `${d.domain}: "${d.registrar}" is a registry, not a registrar`);
  }
  const whoisIn = (spots: string[], text: string, what: string) => {
    for (const sp of spots) {
      const d = t.domains.find(x => x.spot === sp);
      if (!/^w\d+$/.test(sp)) continue;
      if (!d) { report("G22", c.id, `${what} points at WHOIS spot ${sp}, which no registered domain has`); continue; }
      if (!text.toLowerCase().includes(d.domain.toLowerCase())) report("G22", c.id, `${what} counts the WHOIS of ${d.domain} (${sp}) but its text never names that domain`);
    }
  };
  for (const i of k.indicators) whoisIn(i.spots, `${i.explain} ${i.proof ?? ""}`, `indicator ${i.type}`);
  for (const cl of k.clears ?? []) whoisIn(cl.spots, cl.explain, `clear ${cl.reason}`);

  // ── G23 ──
  const blocks: [string, string][] = [];
  if (a.kind === "email") blocks.push(["message", a.rawHeaders]);
  t.mailboxSearch?.messages?.forEach(m => blocks.push([`earlier message ${m.id}`, m.rawHeaders]));
  const exo = /exchange online/i.test(c.org.mailPlatform);
  const google = /google workspace/i.test(c.org.mailPlatform);
  const recvTime = (v: string) => { const d = /;\s*([^;]+)$/.exec(v)?.[1]; const t = d ? Date.parse(d.replace(/\s*\([^)]*\)\s*$/, "")) : NaN; return Number.isNaN(t) ? null : t / 1000; };
  for (const [where, raw] of blocks) {
    const fs = fields(raw);
    for (const f of fs.filter(x => /^Return-Path$/i.test(x.name))) if (!/^\s*<[^<>]*>\s*$/.test(f.value)) report("G23", c.id, `${where}: Return-Path "${f.value}" is not in angle brackets (RFC 5322 path = angle-addr; one form everywhere)`);
    if (exo) for (const f of fs.filter(x => /^X-MS-Exchange-Organization-Network-Message-Id$/i.test(x.name) || /^X-MS-Office365-Filtering-Correlation-Id$/i.test(x.name)))
      if (!/^\s*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-08d[ef][0-9a-f]{8}\s*$/i.test(f.value)) report("G23", c.id, `${where}: ${f.name} ${f.value.trim()} is not a December 2026 Exchange Online id (last group 08df..., the .NET tick count of late 2026)`);
    for (const f of fs.filter(x => /^Received$/i.test(x.name) && /\(Postfix\)/.test(x.value))) {
      const id = /\bid ([0-9A-Za-z]{12,})\b/.exec(f.value)?.[1];
      if (!id) continue;
      const sec = queueIdSeconds(id), at = recvTime(f.value);
      if (sec === null) report("G23", c.id, `${where}: Postfix long queue id ${id} is not six characters of seconds, four of microseconds, "z", then the inode (no vowels; scripts/phish-qid.ts)`);
      else if (at !== null && Math.abs(sec - at) > 300) report("G23", c.id, `${where}: Postfix queue id ${id} encodes ${new Date(sec * 1000).toISOString()}, but its Received line says ${new Date(at * 1000).toISOString()} (scripts/phish-qid.ts)`);
    }
    for (const f of fs.filter(x => /^X-Rspamd-Queue-Id$/i.test(x.name))) if (f.value.trim().length >= 12 && queueIdSeconds(f.value.trim()) === null) report("G23", c.id, `${where}: X-Rspamd-Queue-Id ${f.value.trim()} is not a Postfix long queue id`);
    if (google) {
      const to = fs.find(x => /^To$/i.test(x.name))?.value ?? "";
      if (/\b(all-staff|all|staff|everyone)@/i.test(to) && !fs.some(x => /^List-ID$/i.test(x.name))) report("G23", c.id, `${where}: delivered through the Google Group ${to.trim()} but carries no List-ID / Mailing-list / X-Original-Sender`);
    }
  }

  // ── G24 ──
  if (c.level === "intermediate") {
    const offered = new Set(INTERMEDIATE_ACTIONS.flatMap(g => g.actions));
    for (const x of [...k.actions.required.map(s => specAction(s)), ...k.actions.required.flatMap(s => (typeof s === "string" ? [] : s.alt ?? []))])
      if (!offered.has(x)) report("G24", c.id, `intermediate key grades ${x}, which the intermediate action list does not offer`);
  }
}

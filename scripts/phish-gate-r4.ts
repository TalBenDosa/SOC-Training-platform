/**
 * Gate checks from round 4 (Tal 2026-12-12, path A). Called by validate-phishing.ts for every case.
 *
 *  F1  a follow-up finding (`followUp`) exists only at advanced and expert, in a malicious key.
 *  F2  a follow-up is required and its type is from the Aftermath family.
 *  F3  every spot of a follow-up is a tool row (sign-in, endpoint, proxy, mail search, record).
 *  F4  every advanced and expert malicious key has at least one follow-up, and at least one other
 *      required indicator that is not a follow-up (the indicator part never empties).
 *  F5  values carry over: the user of an account_misused or credentials_submitted row is in
 *      scope.accounts, the host of a payload_ran endpoint row in scope.hosts.
 *  F6  time order: a follow-up row is never earlier than the earliest row of the same time zone
 *      that an ordinary indicator sits on (the click comes before what the attacker did with it).
 */
import type { IndicatorType, PhishCase, PhishKey } from "../src/lib/phishing/types";
import { INDICATOR_TYPES } from "../src/lib/phishing/types";
import { sameAccount } from "../src/lib/phishing/grade";
import { spotPlaces } from "../src/lib/phishing/levelRule";

type Report = (code: string, id: string, msg: string) => void;

const AFTERMATH = (Object.keys(INDICATOR_TYPES) as IndicatorType[]).filter(t => INDICATOR_TYPES[t].family === "Aftermath");

interface RowInfo { time: string; tz?: string; user?: string; host?: string; kind: string }

function rowIndex(c: PhishCase): Map<string, RowInfo> {
  const t = c.tools, m = new Map<string, RowInfo>();
  for (const r of t.proxyLogs ?? []) if (r.spot) m.set(r.spot, { time: r.time, tz: t.proxyTz, user: r.user, kind: "proxy" });
  for (const r of t.signInLog?.rows ?? []) if (r.spot) m.set(r.spot, { time: r.time, tz: t.signInLog!.tz, user: r.user, kind: "signin" });
  for (const r of t.endpointEvents?.rows ?? []) if (r.spot) m.set(r.spot, { time: r.time, tz: t.endpointEvents!.tz, user: r.user, host: r.host, kind: "endpoint" });
  for (const r of t.mailboxSearch?.rows ?? []) if (r.spot) m.set(r.spot, { time: r.time, tz: t.mailboxSearch!.tz, kind: "mail" });
  for (const l of t.auditLogs ?? []) for (const r of l.rows) if (r.spot) m.set(r.spot, { time: r.time, tz: l.tz, user: r.user, host: r.host, kind: "audit" });
  for (const r of t.businessRecords ?? []) if (r.spot) m.set(r.spot, { time: "", kind: "record" });
  return m;
}
const stamp = (s: string) => { const x = Date.parse(s.replace(" ", "T")); return Number.isNaN(x) ? null : x; };

export function checkR4(c: PhishCase, k: PhishKey, report: Report) {
  const deep = c.level === "advanced" || c.level === "expert";
  const fus = k.indicators.filter(i => i.followUp);
  for (const f of fus) {
    if (!deep || k.verdict !== "malicious") report("F1", c.id, `follow-up ${f.type} in a ${c.level} ${k.verdict} key (advanced and expert malicious only)`);
    if (f.weight !== "required") report("F2", c.id, `follow-up ${f.type} must be required`);
    if (!AFTERMATH.includes(f.type)) report("F2", c.id, `follow-up type ${f.type} is not from the Aftermath family (${AFTERMATH.join(", ")})`);
  }
  if (deep && k.verdict === "malicious") {
    if (!fus.length) report("F4", c.id, "advanced or expert malicious key without a follow-up finding (what the attacker did after the click)");
    if (!k.indicators.some(i => i.weight === "required" && !i.followUp)) report("F4", c.id, "every required indicator is a follow-up: the indicator part has nothing to find");
  }
  if (!fus.length) return;
  const places = spotPlaces(c);
  const rows = rowIndex(c);
  for (const f of fus) for (const sp of f.spots) if (places.get(sp) !== "row") report("F3", c.id, `follow-up ${f.type} counts on ${sp}, which is not a tool row`);

  // F5: values carry over into scope.
  const sc = k.scope;
  for (const f of fus) for (const sp of f.spots) {
    const r = rows.get(sp);
    if (!r || !sc) continue;
    if ((f.type === "account_misused" || f.type === "credentials_submitted") && r.user && (r.kind === "signin" || r.kind === "proxy") && !sc.accounts.some(a => sameAccount(a, r.user!)))
      report("F5", c.id, `follow-up ${f.type} row ${sp} is user ${r.user}, who is not in scope.accounts`);
    if (f.type === "payload_ran" && r.kind === "endpoint" && r.host && !sc.hosts.some(h => h.toLowerCase() === r.host!.toLowerCase()))
      report("F5", c.id, `follow-up payload_ran row ${sp} is on host ${r.host}, which is not in scope.hosts`);
  }

  // F6: the click before the follow-up, per time zone.
  const first = new Map<string, number>();
  for (const i of k.indicators) if (!i.followUp) for (const sp of i.spots) {
    const r = rows.get(sp); const at = r?.time ? stamp(r.time) : null;
    if (!r?.tz || at === null) continue;
    if (!first.has(r.tz) || at < first.get(r.tz)!) first.set(r.tz, at);
  }
  for (const f of fus) for (const sp of f.spots) {
    const r = rows.get(sp); const at = r?.time ? stamp(r.time) : null;
    if (!r?.tz || at === null || !first.has(r.tz)) continue;
    if (at < first.get(r.tz)!) report("F6", c.id, `follow-up ${f.type} row ${sp} (${r.time} ${r.tz}) is earlier than the first indicator row in that time zone`);
  }
}

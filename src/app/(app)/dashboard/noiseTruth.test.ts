/**
 * Benign noise must be benign in its own record (2026-11-29 dashboard review, wave 0: NOISE-003, NOISE-004,
 * NOISE-009, PRO-003, PRO-005, VAR-015). A noise row that carries an attack indicator by accident teaches the
 * trainee to close a real lead. Over the 45-shift matrix (five companies, three difficulties, seeds 1-3), no
 * noise row:
 *  - goes to a C2 framework's default port (Metasploit 4444, Cobalt Strike team server 50050, ...);
 *  - names an address that any story (or a company pool's attack row) uses as attacker infrastructure;
 *  - looks bad (medium or higher, a block, a decoy) on a workstation that is a story victim at that company;
 *  - carries authored text (description, fp explanation, IT answer) that names a clock time, a calendar date or
 *    a time of day: the feed re-stamps every row to the shift clock, so "at 03:15", "today's 13:30 to 18:00
 *    window" or "2026-05-10 only" contradicts the row it explains.
 * The same text rule runs over every company's whole solo noise pool, so a row the 45 shifts did not draw is
 * held to it too.
 */
import { describe, it, expect } from "vitest";
import type { TelemetryEvent } from "@/lib/sim/types";
import { BENIGN_EVENTS } from "./benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { companyFeedPool } from "./feedPool";
import { ATTACK_STORIES, storiesForCompany } from "./attackStories";
import { isAttackEvent } from "./groundTruth";
import { COMPANIES, DIFFICULTIES, playShift, type Shift } from "./feedShift.testkit";

/** Default listener / team-server / classic RAT ports. 443, 80, 8080 and 8443 are excluded: real traffic lives there. */
const C2_PORTS = new Set([4444, 4445, 1337, 31337, 50050, 6666, 6667, 12345, 54321]);

const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.)/;
/** Addresses the catalog uses for people and places in the world (R5): documentation ranges and the kept Tor exit. */
const WORLD = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)|^185\.220\.101\.45$/;
const OFFICE = new Set(Object.values(COMPANY_ASSETS).map(a => a.office?.ip).filter((x): x is string => !!x));
const IP_G = /(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d])/g;

/** The outside party of an attack row: the public source of an inbound row, else the public destination. The company's own egress is the victim's, never the attacker's. */
function attackerIps(e: TelemetryEvent): string[] {
  const out: string[] = [];
  const pub = (ip?: string) => !!ip && WORLD.test(ip) && !OFFICE.has(ip);
  if (pub(e.src_ip)) out.push(e.src_ip!);
  else if (e.dst_ip && pub(e.dst_ip) && (!e.src_ip || PRIVATE.test(e.src_ip) || OFFICE.has(e.src_ip))) out.push(e.dst_ip);
  return out;
}

const ATTACKER = new Map<string, string>();
for (const st of ATTACK_STORIES) for (const e of st.events) if (isAttackEvent(e)) for (const ip of attackerIps(e)) ATTACKER.set(ip, st.id);
for (const [co, evs] of Object.entries(COMPANY_EVENTS)) for (const e of evs) {
  const v = String(e.expected_verdict ?? "");
  if (v === "tp" || v === "escalate") for (const ip of attackerIps(e)) ATTACKER.set(ip, `${co} pool ${e.id}`);
}

const SERVERISH = /^(srv|svr|server|prod|db|web|app|sql|dc)[-_]|[-_](dc|fs|srv|sql|db|file|exch|app|web)[-_]?\d*$/i;
function isWorkstation(company: string, host: string): boolean {
  const a = COMPANY_ASSETS[company];
  if (a && (host === a.dc || host === a.fileServer || a.infra?.includes(host))) return false;
  return !SERVERISH.test(host);
}
/** A row that would make an analyst stop: medium or higher, a block, an IDS hit, or a decoy built to look like an attack. */
const looksBad = (e: TelemetryEvent) =>
  ["medium", "high", "critical"].includes(String(e.severity)) || /blocked|ids_/.test(e.event_type) ||
  (e.expected_verdict === "fp" && !!e.fp_explanation);
/** The row carries its own benign explanation (an fp explanation or a confirmed IT answer). */
const explained = (e: TelemetryEvent) => !!(e.fp_explanation || e.it_verify_result === "confirmed" || (e as { it_context?: { result?: string } }).it_context?.result === "confirmed");

/** Victim workstations of the solo stories a company is dealt, as authored. */
const AUTHORED_VICTIMS = new Map<string, Set<string>>(COMPANIES.map(c => [c, new Set(
  storiesForCompany(c, undefined, true).flatMap(st => st.events.filter(isAttackEvent).map(e => e.hostname)).filter((h): h is string => !!h && isWorkstation(c, h)),
)]));

/** A clock time, a calendar date, or a time of day. Durations ("8h 15m"), intervals ("180 minutes") and day counts are fine. */
const TIME_TEXT = /\b\d{1,2}:\d{2}\b|\b\d{4}-\d{2}-\d{2}\b|\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}\b|\b\d{1,2}\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b|\b\d{1,2}\s?(am|pm)\b|\b(tonight|overnight|midnight|nightly|late[- ]night|at night|after[- ]hours|out[- ]of[- ]hours|this morning|this evening|yesterday evening)\b/i;
function authoredText(e: TelemetryEvent): [string, string][] {
  const itc = (e as { it_context?: { message?: string } }).it_context?.message;
  return ([["description", e.description], ["fp_explanation", e.fp_explanation], ["it_verify_message", e.it_verify_message], ["it_context", itc]] as [string, string | undefined][])
    .filter((x): x is [string, string] => !!x[1]);
}
const baseId = (id: string) => id.replace(/_v\d+$/, "").replace(/_\d{10,}.*$/, "");

const SHIFTS: Shift[] = COMPANIES.flatMap(c => DIFFICULTIES.flatMap(d => [1, 2, 3].map(s => playShift(c, d, s))));

describe("benign noise carries no attack indicator (45-shift matrix)", () => {
  it("played 45 shifts with noise in each", () => {
    expect(SHIFTS).toHaveLength(45);
    for (const sh of SHIFTS) expect(sh.rows.filter(r => r.kind === "noise").length).toBeGreaterThan(10);
  });

  it("no noise row goes to a C2 default port", () => {
    const off: string[] = [];
    for (const sh of SHIFTS) for (const r of sh.rows) {
      if (r.kind !== "noise") continue;
      const e = r.event;
      const raw = (e.raw ?? {}) as Record<string, unknown>;
      const ports = [e.dst_port, raw["destination.port"], raw["pan.dport"], raw["data.dstport"]].map(Number).filter(Number.isFinite);
      if (ports.some(p => C2_PORTS.has(p))) off.push(`${sh.company}/${sh.difficulty}/${sh.seed} ${baseId(e.id)}: ${e.description}`);
    }
    expect([...new Set(off)]).toEqual([]);
  });

  it("no noise row names an address a story uses as attacker infrastructure", () => {
    const off: string[] = [];
    for (const sh of SHIFTS) {
      const shiftAttacker = new Set(sh.story.events.filter(isAttackEvent).flatMap(attackerIps));
      for (const r of sh.rows) {
        if (r.kind !== "noise") continue;
        for (const m of JSON.stringify(r.event).matchAll(IP_G)) {
          const ip = m[1];
          const who = ATTACKER.get(ip) ?? (shiftAttacker.has(ip) ? `this shift's ${sh.story.id}` : undefined);
          if (who) off.push(`${sh.company} ${baseId(r.event.id)}: ${ip} (attacker in ${who})`);
        }
      }
    }
    expect([...new Set(off)]).toEqual([]);
  });

  // A victim's ordinary day (their sign-ins, their Outlook, a ticketed change) is the look-alike a story needs, so
  // plain activity on a victim's desk is fine. What is not: an unexplained alarming row on any story victim's
  // workstation (it reads as part of an attack), or any alarming row, decoys included, on the desk of the attack
  // running in this very shift (the trainee cannot tell it from the incident).
  it("no noise row that looks bad sits on a story victim's workstation", () => {
    const off: string[] = [];
    for (const sh of SHIFTS) {
      const authored = AUTHORED_VICTIMS.get(sh.company)!;
      const live = new Set(sh.story.events.filter(isAttackEvent).map(e => e.hostname).filter((h): h is string => !!h && isWorkstation(sh.company, h)));
      for (const r of sh.rows) {
        if (r.kind !== "noise" || r.mirror) continue;
        const e = r.event;
        if (!e.hostname || !looksBad(e)) continue;
        if (live.has(e.hostname) || (authored.has(e.hostname) && !explained(e))) off.push(`${sh.company} ${baseId(e.id)} on ${e.hostname} (${e.severity}): ${e.description}`);
      }
    }
    expect([...new Set(off)]).toEqual([]);
  });

  it("no noise row's authored text names a clock time, a date or a time of day", () => {
    const off: string[] = [];
    for (const sh of SHIFTS) for (const r of sh.rows) {
      if (r.kind !== "noise" || r.mirror) continue;
      for (const [k, v] of authoredText(r.event)) { const m = TIME_TEXT.exec(v); if (m) off.push(`${sh.company} ${baseId(r.event.id)} ${k}: "${m[0]}"`); }
    }
    expect([...new Set(off)]).toEqual([]);
  });
});

describe("benign noise carries no attack indicator (whole solo pools)", () => {
  const SIM = { BENIGN_EVENTS, COMPANY_EVENTS };
  it("no pool row's authored text names a clock time, a date or a time of day", () => {
    const off: string[] = [];
    for (const c of COMPANIES) for (const e of companyFeedPool(SIM, c)) {
      for (const [k, v] of authoredText(e)) { const m = TIME_TEXT.exec(v); if (m) off.push(`${c} ${e.id} ${k}: "${m[0]}"`); }
    }
    expect(off).toEqual([]);
  });

  it("no pool row goes to a C2 default port or a story attacker's address", () => {
    const off: string[] = [];
    for (const c of COMPANIES) for (const e of companyFeedPool(SIM, c)) {
      if (e.dst_port && C2_PORTS.has(Number(e.dst_port))) off.push(`${c} ${e.id}: port ${e.dst_port}`);
      for (const m of JSON.stringify(e).matchAll(IP_G)) if (ATTACKER.has(m[1])) off.push(`${c} ${e.id}: ${m[1]} (${ATTACKER.get(m[1])})`);
    }
    expect([...new Set(off)]).toEqual([]);
  });

  it("no pool row forwards mail to a personal mailbox", () => {
    const PERSONAL = /@(gmail|outlook|hotmail|live|yahoo|icloud|proton(mail)?|tutanota|gmx)\.[a-z.]+/i;
    const off: string[] = [];
    for (const c of COMPANIES) for (const e of companyFeedPool(SIM, c)) {
      const t = JSON.stringify(e.raw ?? {});
      if (!/forward/i.test(t)) continue;
      const m = PERSONAL.exec(t.match(/(ForwardTo|ForwardingSmtpAddress|forwardTo|RedirectTo)[^,;]*/i)?.[0] ?? "");
      // A Security-owned canary or a detection test is ticketed and named for the test; a person's mail to their own consumer mailbox is not benign.
      if (m && !/canary|detection-test|DETECTION-TEST/i.test(t)) off.push(`${c} ${e.id}: ${m[0]}`);
    }
    expect(off).toEqual([]);
  });
});

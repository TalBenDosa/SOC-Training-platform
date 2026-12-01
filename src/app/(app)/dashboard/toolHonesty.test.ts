// Wave 0 of the 2026-11-29 dashboard review (TOOL-001/003/004/005/006/007, NOISE-002, PRO-003):
// the analyst's tools answer from what the trainee can see and what a real desk or feed would
// say, never from the story's answer key. Played over the solo engine's own shifts
// (feedShift.testkit: all five companies, three levels, seeds 1-3).
import { describe, expect, it } from "vitest";
import { playShift, nativeOf, COMPANIES, DIFFICULTIES, type Shift } from "./feedShift.testkit";
import { eventMatchesSearch, searchBlob, visibleMitreOptions, withMitreToken } from "./eventSearch";
import { mitreVisible } from "@/lib/sim/mitreVisible";
import { itVerifyAnswer, itVerifyApplies, anchorToRow } from "@/lib/sim/itVerify";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import { nativeRows } from "@/lib/logs/native/NativeLogContext";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import {
  buildIocTruth, domainIntel, extractIocs, iocDigest, ipIntel, isNativeIpCheckField, isPublicIp, ownedIpOf, saasServedBy,
} from "@/lib/edr/iocIntel";
import { intelReport, type IntelReport } from "@/lib/edr/intelReport";
import { knownGeoForIp } from "@/lib/geo/resolveGeo";
import type { TelemetryEvent } from "@/lib/sim/types";
import type { LiveEvent } from "./liveEventEnrich";

const SHIFTS: Shift[] = [];
for (const c of COMPANIES) for (const d of DIFFICULTIES) for (const s of [1, 2, 3]) SHIFTS.push(playShift(c, d, s));

/** Everything the trainee can read on a row: the shown description and console fields, the native record and its wire line. */
function visibleText(ev: LiveEvent, company: string): string {
  const nv = nativeOf({ kind: "noise", mirror: false, attack: false, event: ev }, company);
  const parts: string[] = [ev.displayDescription ?? "", ev.feed_source ?? ev.source ?? "", ev.hostname ?? "", ev.user_email ?? "",
    ev.user?.email ?? "", ev.user?.full_name ?? "", ev.src_ip ?? "", ev.dst_ip ?? "", ev.ruleId ?? "", ev.vendor ?? "", ev.event_type ?? ""];
  if (mitreVisible(ev)) parts.push(ev.mitre_technique ?? "", ev.mitre_tactic ?? "");
  if (nv) for (const l of [nv.log, ...(nv.related ?? [])]) { for (const [k, v] of nativeRows(l.record)) parts.push(k, v); if (l.rawLine) parts.push(l.rawLine); }
  else parts.push(JSON.stringify(ev.raw ?? {}));
  return parts.join(" ").toLowerCase();
}

describe("search and the MITRE filter read only what the row shows (TOOL-001, NOISE-002)", () => {
  it("a row's hidden ATT&CK tag is in no search blob, no `mitre:` match and no dropdown option", { timeout: 120_000 }, () => {
    const leaks: string[] = [];
    for (const sh of SHIFTS) {
      const events = sh.rows.map(r => r.event);
      const opts = new Set(visibleMitreOptions(events));
      const shownAnywhere = new Set(events.filter(mitreVisible).map(e => e.mitre_technique).filter(Boolean));
      for (const t of opts) if (!shownAnywhere.has(t)) leaks.push(`${sh.company}-${sh.difficulty}-${sh.seed} option ${t}`);
      for (const r of sh.rows) {
        const e = r.event;
        if (!e.mitre_technique || mitreVisible(e)) continue;
        const id = e.mitre_technique.toLowerCase();
        if (eventMatchesSearch(e, `mitre:${id}`) || eventMatchesSearch(e, `tactic:${(e.mitre_tactic ?? "x").toLowerCase()}`)) leaks.push(`${r.kind} mitre: ${id}`);
        if (searchBlob(e).includes(id) && !visibleText(e, sh.company).includes(id)) leaks.push(`${r.kind} free text ${id}`);
        if (eventMatchesSearch(e, withMitreToken("", e.mitre_technique))) leaks.push(`${r.kind} dropdown ${id}`);
      }
    }
    expect(leaks.slice(0, 20)).toEqual([]);
  });

  it("free text never matches a word only the authored description or a hidden field holds (story and noise alike)", { timeout: 120_000 }, () => {
    const probe = ["unsigned", "exfil", "beacon", "stolen", "attacker", "phish", "c2", "malicious", "compromised", "t1"];
    const leaks: Record<string, number> = {};
    let checked = 0;
    for (const sh of SHIFTS) {
      for (const r of sh.rows) {
        const e = r.event;
        const vis = visibleText(e, sh.company);
        const render = (ev: TelemetryEvent) => nativeOf({ kind: "noise", mirror: false, attack: false, event: ev as LiveEvent }, sh.company);
        const words = new Set([...probe, ...(e.description ?? "").toLowerCase().split(/[^a-z0-9._-]+/).filter(w => w.length >= 6)]);
        for (const w of words) {
          checked++;
          // With the page's native renderer (what the detail panel shows), and without it (the raw fallback).
          if (eventMatchesSearch(e, w, render) && !vis.includes(w)) leaks[`${r.kind} native "${w}"`] = (leaks[`${r.kind} native "${w}"`] ?? 0) + 1;
          if (eventMatchesSearch(e, w) && !vis.includes(w) && !JSON.stringify(e.raw ?? {}).toLowerCase().includes(w)) leaks[`${r.kind} raw "${w}"`] = (leaks[`${r.kind} raw "${w}"`] ?? 0) + 1;
        }
      }
    }
    expect(checked).toBeGreaterThan(10_000);
    expect(Object.entries(leaks).sort((a, b) => b[1] - a[1]).slice(0, 20)).toEqual([]);
  });

  it("the dropdown pick filters through the gated `mitre:` token", () => {
    const shown = { id: "a", source: "edr", event_type: "edr_alert", is_detection: true, mitre_technique: "T1059.001", raw: {}, displayDescription: "x" } as unknown as LiveEvent;
    const hidden = { id: "b", source: "edr", event_type: "process_create", mitre_technique: "T1059.001", raw: { "threat.technique.id": "T1059.001" }, displayDescription: "x" } as unknown as LiveEvent;
    expect(eventMatchesSearch(shown, withMitreToken("", "T1059.001"))).toBe(true);
    expect(eventMatchesSearch(hidden, withMitreToken("", "T1059.001"))).toBe(false);
    expect(eventMatchesSearch(hidden, "t1059")).toBe(false);
    expect(visibleMitreOptions([shown, hidden])).toEqual(["T1059.001"]);
    expect(visibleMitreOptions([hidden])).toEqual([]);
    expect(withMitreToken("powershell", "all")).toBe("powershell");
  });
});

// ─── Verify with IT ─────────────────────────────────────────────────────────────

const actorOf = (ev: TelemetryEvent) => {
  const s = String((ev.raw as Record<string, unknown> | undefined)?.["winlog.event_data.SubjectUserName"] ?? "").split("\\").pop() ?? "";
  return s && s !== "-" && !/\$$/.test(s) && !/^(system|local service|network service)$/i.test(s) ? s : (ev.user_email ?? "").split("@")[0];
};
const minOf = (hh: string, mm: string) => Number(hh) * 60 + Number(mm);
const ahead = (a: number, b: number) => (((b - a) % 1440) + 1440) % 1440;

/** Reasons an IT answer contradicts the row it answers (PRO-003). Independent of the generator's own rules. */
function contradictions(ev: TelemetryEvent, msg: string): string[] {
  const out: string[] = [];
  const ms = Date.parse(ev.ts ?? "");
  if (!Number.isFinite(ms)) return out;
  const day = new Date(ms).toISOString().slice(0, 10);
  const row = new Date(ms).getUTCHours() * 60 + new Date(ms).getUTCMinutes();
  for (const d of msg.match(/\b20\d\d-[01]\d-[0-3]\d\b/g) ?? []) if (d !== day) out.push(`date ${d} vs row ${day}`);
  let rest = msg;
  for (const m of msg.matchAll(/(?<![\d:.])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])(?:\s*UTC)?\s*(?:to|until|and|-|–)\s*([01]?\d|2[0-3]):([0-5]\d)(?![\d:])/gi)) {
    const s = minOf(m[1], m[2]), e = minOf(m[3], m[4]);
    if (ahead(s, row) > (ahead(s, e) || 60)) out.push(`window ${m[0]} does not hold the row (${new Date(ms).toISOString().slice(11, 16)})`);
    rest = rest.replace(m[0], " ");
  }
  for (const m of rest.matchAll(/(?<![\d:.])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])/g)) {
    const t = minOf(m[1], m[2]);
    const before = rest.slice(Math.max(0, (m.index ?? 0) - 28), m.index);
    const end = /\b(until|till|revoked|removed|removal|expires?|ends?|closes?|by|before|scheduled)\b[^.:\d]{0,12}$/i.test(before);
    if (end ? !(ahead(row, t) > 0 && ahead(row, t) <= 720) : ahead(t, row) > 180) out.push(`${end ? "end" : "start"} time ${m[0]} vs row ${new Date(ms).toISOString().slice(11, 16)}`);
  }
  const actor = actorOf(ev).toLowerCase();
  for (const m of msg.matchAll(/\b(?:performed|carried out|actioned|executed|done|completed)\s+by\s+(\S+)/gi)) {
    if (actor && !m[1].toLowerCase().startsWith(actor)) out.push(`performer "${m[1]}" vs actor ${actor}`);
  }
  return out;
}

describe("Verify with IT (TOOL-003, TOOL-004, PRO-003)", () => {
  const story: { sh: Shift; ev: LiveEvent; attack: boolean; authored: boolean }[] = [];
  const noise: { sh: Shift; ev: LiveEvent }[] = [];
  for (const sh of SHIFTS) for (const r of sh.rows) {
    if (!itVerifyApplies(r.event)) continue;
    if (r.kind === "story") story.push({ sh, ev: r.event, attack: r.attack, authored: !!(r.event.it_context || r.event.it_verify_message) });
    else noise.push({ sh, ev: r.event });
  }

  it("an attack step never hears 'routine' or a ticket, unless the story authored IT's answer", () => {
    const wrong: string[] = [];
    let asked = 0;
    for (const s of story) {
      if (!s.attack || s.authored) continue;
      asked++;
      const a = itVerifyAnswer(s.ev);
      if (!a || a.result !== "unverified" || /routine|standard pre-approved|IT found (?:INC|CHG|RITM)|IT confirms/i.test(a.message)) {
        wrong.push(`${s.sh.company}-${s.sh.difficulty}-${s.sh.seed} ${s.sh.story.id} ${s.ev.event_type}: ${a?.result} ${a?.message}`);
      }
    }
    expect(asked).toBeGreaterThan(10);
    expect(wrong).toEqual([]);
  });

  it("no answer contradicts the row it answers: date, window, clock time, who did it", () => {
    const bad: string[] = [];
    for (const { sh, ev } of [...story, ...noise]) {
      const a = itVerifyAnswer(ev);
      if (!a) continue;
      for (const c of contradictions(ev, a.message)) bad.push(`${sh.company}-${sh.difficulty}-${sh.seed} ${ev.event_type}: ${c} :: ${a.message.slice(0, 160)}`);
    }
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });

  it("the desk is not an oracle: routine admin work mostly has a ticket, some has none yet, and 'no answer' is said on both sides", () => {
    const answers = noise.map(n => itVerifyAnswer(n.ev)).filter((a): a is NonNullable<typeof a> => !!a);
    const authoredNoise = noise.filter(n => n.ev.it_context || n.ev.it_verify_message || n.ev.fp_explanation).length;
    const confirmed = answers.filter(a => a.result === "confirmed").length;
    expect(answers.length).toBeGreaterThan(100);
    // Authored decoys keep their authored "confirmed"; the generated rest vary.
    expect(confirmed / answers.length).toBeGreaterThan(0.6);
    expect(confirmed).toBeLessThan(answers.length - Math.max(5, Math.floor((answers.length - authoredNoise) * 0.05)));
    const noReply = /left a message for .* and have had no answer yet/;
    expect(answers.some(a => noReply.test(a.message))).toBe(true);
    const storyNoReply = story.filter(s => s.attack && !s.authored).map(s => itVerifyAnswer(s.ev)!).filter(a => noReply.test(a.message)).length;
    expect(storyNoReply).toBeGreaterThan(0);
  });

  it("the same row always gets the same answer", () => {
    for (const { ev } of noise.slice(0, 50)) expect(itVerifyAnswer(ev)).toEqual(itVerifyAnswer(ev));
  });

  it("the team route (answer key passed) keeps the plain ground-truth result", () => {
    const ev = { id: "x1", ts: "2026-11-09T22:05:41Z", source: "ad", event_type: "group_modify", user_email: "it.admin@nexacorp.com", hostname: "SRV-NXC-DC01", raw: {} } as unknown as TelemetryEvent;
    for (let i = 0; i < 40; i++) {
      const e = { ...ev, id: `x${i}` };
      expect(itVerifyAnswer(e, "benign")?.result).toBe("confirmed");
      expect(itVerifyAnswer(e, "tp")?.result).toBe("unverified");
    }
  });

  it("a solo story step with no ATT&CK tag is still an attack step (rogue-admin 4724)", () => {
    const ev = {
      id: "atk_rga4_1762729200000_0", ts: "2026-11-09T22:31:00Z", source: "ad", event_type: "account_modify", hostname: "DC-GL-FRA01",
      user_email: "l.kowalski@globallogis.de", description: "l.kowalski reset the password of s.katz",
      raw: { "winlog.event_data.SubjectUserName": "l.kowalski", "winlog.event_data.TargetUserName": "s.katz" },
    } as unknown as TelemetryEvent;
    const a = itVerifyAnswer(ev)!;
    expect(a.result).toBe("unverified");
    expect(a.message).not.toMatch(/routine/i);
  });

  it("re-anchors an authored answer to its row", () => {
    const ev = { id: "b_itv_03_x", ts: "2026-11-29T22:05:41Z", source: "ad", event_type: "privilege_escalation", user_email: "svc-reporting@nexacorp.com", raw: {} } as unknown as TelemetryEvent;
    const out = anchorToRow("IT confirmed: change CHG-00731 grants it during today's 13:30 to 18:00 maintenance window, opened on 2026-05-09.", ev);
    expect(out).not.toContain("13:30 to 18:00");
    expect(out).toContain("2026-11-29");
    expect(contradictions(ev, out)).toEqual([]);
    const reset = { id: "b_itv_01_x", ts: "2026-11-29T22:31:00Z", source: "ad", event_type: "account_modify", user_email: "it.admin@nexacorp.com",
      raw: { "winlog.event_data.SubjectUserName": "it.admin", "winlog.event_data.TargetUserName": "j.chen" } } as unknown as TelemetryEvent;
    const r = anchorToRow("IT confirmed: Ticket INC-20483 raised by j.chen at 09:40 - 'Forgot password, locked out'. Password reset performed by tier-1 agent Dave H. This is authorised helpdesk activity.", reset);
    expect(r).toContain("performed by it.admin.");
    expect(r).not.toContain("09:40");
    expect(contradictions(reset, r)).toEqual([]);
    // already consistent: untouched
    const ok = "Window 21:30 to 23:30 UTC, raised at 21:50.";
    expect(anchorToRow(ok, ev)).toBe(ok);
  });
});

// ─── Threat intel ───────────────────────────────────────────────────────────────

describe("threat intel (TOOL-005, TOOL-006, TOOL-007)", () => {
  const OFFICES = Object.entries(COMPANY_ASSETS).filter(([, a]) => a.office?.ip).map(([id, a]) => [id, a.office!.ip] as const);

  it("each company's own egress is owned, never malicious, on every row of every shift", { timeout: 120_000 }, () => {
    expect(OFFICES.length).toBeGreaterThanOrEqual(5);
    const bad: string[] = [];
    let seen = 0;
    for (const sh of SHIFTS) {
      const truth = storyIocTruth(sh.story.events);
      for (const r of sh.rows) {
        const nv = nativeOf(r, sh.company);
        const values = new Set<string>([r.event.src_ip ?? "", r.event.dst_ip ?? ""]);
        if (nv) for (const [, v] of nativeRows(nv.log.record)) values.add(v);
        for (const v of values) {
          if (!ownedIpOf(v)) continue;
          seen++;
          const i = ipIntel(v, { event: r.event, truth });
          if (i.verdict !== "clean" || !i.owned || i.abusive) bad.push(`${sh.company} ${r.kind} ${v} -> ${i.verdict}`);
        }
      }
      for (const [, ip] of OFFICES) {
        const t = truth?.entries[iocDigest("ip", ip)];
        if (t && (t.v === "malicious" || t.v === "suspicious")) bad.push(`${sh.company} truth ${ip} -> ${t.v}`);
      }
    }
    expect(seen).toBeGreaterThan(50);
    expect([...new Set(bad)]).toEqual([]);
  });

  it("buildIocTruth does not convict the egress on an attack row, but still the attacker's address", () => {
    const ev = { id: "e1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "network_connection", severity: "high", expected_verdict: "tp",
      incident_id: "inc:x:1", src_ip: "192.0.2.150", dst_ip: "203.0.113.80", mitre_technique: "T1041", raw: {} } as unknown as TelemetryEvent;
    const truth = buildIocTruth({ events: [ev] });
    expect(truth.entries[iocDigest("ip", "192.0.2.150")]?.v).toBe("clean");
    expect(truth.entries[iocDigest("ip", "203.0.113.80")]?.v).toBe("malicious");
  });

  it("no role label from the story's ATT&CK mapping; fresh infrastructure is flagged by few engines", () => {
    const ev = { id: "e2", ts: "2026-11-09T10:00:00Z", source: "dns", event_type: "dns_query", severity: "high", expected_verdict: "tp", incident_id: "inc:x:1",
      mitre_technique: "T1071.004", dns: { query: "go-shiptrack-updates-net.xyz" }, raw: { "domain.registration_age_days": 3 } } as unknown as TelemetryEvent;
    const truth = buildIocTruth({ events: [ev] });
    const d = domainIntel("go-shiptrack-updates-net.xyz", { event: ev, truth });
    expect(d.detectionCount).toBeLessThanOrEqual(6);
    expect(d.ageDays).toBe(3);
    expect(d.reputation!.firstSeen >= d.creationDate!).toBe(true);
    const older = { ...ev, id: "e3", dns: { query: "telemetry-sync-api.com" }, raw: { "domain.registration_age_days": 25 } } as unknown as TelemetryEvent;
    const d2 = domainIntel("telemetry-sync-api.com", { event: older, truth: buildIocTruth({ events: [older] }) });
    expect(["malicious", "unknown"]).toContain(d2.verdict);
    for (const x of [d, d2]) {
      for (const label of [...x.categories, ...x.tags]) expect(label).not.toMatch(/command|c2|tunnel|exfil|phish/i);
      for (const v of x.reputation!.vendors) expect(v.category).not.toBe("phishing");
    }
  });

  it("'no reputation data' is not the attack's word alone: quiet benign domains read it too", { timeout: 120_000 }, () => {
    let storyUnknown = 0, noiseUnknown = 0;
    for (const sh of SHIFTS) {
      const truth = storyIocTruth(sh.story.events);
      for (const r of sh.rows) for (const i of extractIocs(r.event)) {
        if (i.type !== "domain") continue;
        if (domainIntel(i.value, { event: r.event, truth }).verdict !== "unknown") continue;
        if (r.kind === "story") storyUnknown++; else noiseUnknown++;
      }
    }
    expect(noiseUnknown).toBeGreaterThan(0);
    expect(storyUnknown + noiseUnknown).toBeGreaterThan(0);
  });

  it("a version string is not an address", () => {
    expect(isPublicIp("25.1.3.334")).toBe(false);
    expect(isPublicIp("256.1.1.1")).toBe(false);
    expect(isPublicIp("203.0.113.80")).toBe(true);
    expect(isNativeIpCheckField("agentVersion", "1.31.2.4")).toBe(false);
    expect(isNativeIpCheckField("meta_query_pack_version", "1.31.2.4")).toBe(false);
    expect(isNativeIpCheckField("source.ip", "198.51.100.7")).toBe(true);
  });
});

// ─── Multi-engine reputation (2026-12-01, Tal's live training: "almost nothing back, no score") ──────────────

describe("threat intel reads like a real lookup: a vendor score, an abuse record that agrees, relations", () => {
  type Look = { sh: Shift; r: Shift["rows"][number]; type: "ip" | "domain" | "hash"; value: string; rep: IntelReport };
  const looks: Look[] = [];
  for (const sh of SHIFTS) {
    const truth = storyIocTruth(sh.story.events);
    const related = sh.rows.map(r => r.event);
    const seen = new Set<string>();
    for (const r of sh.rows) for (const i of extractIocs(r.event)) {
      const k = `${r.kind}:${r.attack}:${i.type}:${i.value}`;
      if (seen.has(k)) continue;
      seen.add(k);
      if (i.type === "ip" && !isPublicIp(i.value)) continue;
      looks.push({ sh, r, type: i.type, value: i.value, rep: intelReport(i.type, i.value, { event: r.event, truth, related }) });
    }
  }
  const attack = looks.filter(l => l.r.kind === "story" && l.r.attack && l.rep.scope === "public");
  const flags = (l: Look) => (l.rep.reputation?.malicious ?? 0) + (l.rep.reputation?.suspicious ?? 0);
  const MAJOR_IP = /\((Cloudflare|GitHub|Fastly|AWS|AWS S3|GCP)\)|^(Redmond|Seattle)$/;
  const SAAS = /(^|\.)(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|windowsupdate\.com|azure\.com|google\.com|googleapis\.com|gstatic\.com|apple\.com|icloud\.com|github\.com|githubusercontent\.com|amazonaws\.com|cloudfront\.net|okta\.com|zoom\.us|slack\.com|salesforce\.com|dropbox\.com|akamaihd\.net)$/;

  it("every attack IOC lookup returns reputation data, never an empty card", () => {
    expect(attack.length).toBeGreaterThan(150);
    const empty: string[] = [];
    for (const l of attack) {
      const rep = l.rep.reputation;
      if (!rep || rep.total < 70 || !rep.firstSeen || !rep.lastAnalysis || rep.vendors.length < 6) empty.push(`${l.sh.company} ${l.type} ${l.value}`);
      if (l.type === "ip" && !(l.rep.ip?.asn && l.rep.ip.isp && l.rep.ip.usageType && l.rep.ip.network && l.rep.ip.country)) empty.push(`${l.value} network`);
      if (l.type === "domain" && !(l.rep.domain?.registrar && l.rep.domain.creationDate && l.rep.domain.whois && l.rep.domain.tls)) empty.push(`${l.value} whois`);
    }
    expect(empty.slice(0, 20)).toEqual([]);
  });

  it("most attacker addresses and domains are flagged by at least one engine; 'nothing at all' is rare", () => {
    const net = attack.filter(l => l.type !== "hash" && !(l.type === "domain" && SAAS.test(l.value)) && !(l.type === "ip" && MAJOR_IP.test(knownGeoForIp(l.value)?.city ?? "")));
    const flagged = net.filter(l => (l.rep.reputation?.malicious ?? 0) >= 1).length;
    const nothing = net.filter(l => flags(l) === 0 && (l.rep.ip?.abuse.totalReports ?? 0) === 0).length;
    expect(net.length).toBeGreaterThan(100);
    expect(flagged / net.length).toBeGreaterThan(0.75);
    expect(nothing / net.length).toBeLessThan(0.12);
    // Not a perfect oracle: fresh infrastructure is flagged by few engines, known bad by more.
    const counts = net.map(l => l.rep.reputation!.malicious);
    expect(counts.some(c => c >= 1 && c <= 6)).toBe(true);
    expect(counts.some(c => c >= 8)).toBe(true);
    expect(Math.max(...counts)).toBeLessThanOrEqual(25);
  });

  it("the company's own egress is never flagged and has no scan; benign SaaS reads 0 / 94 with a good community score", () => {
    const bad: string[] = [];
    let owned = 0, saas = 0;
    for (const l of looks) {
      if (l.type === "ip" && ownedIpOf(l.value)) {
        owned++;
        if (l.rep.scope !== "owned" || l.rep.reputation || (l.rep.ip?.abuse.totalReports ?? 0) > 0) bad.push(`owned ${l.value}`);
      }
      const isSaas = (l.type === "domain" && SAAS.test(l.value)) || (l.type === "ip" && l.r.kind === "noise" && MAJOR_IP.test(knownGeoForIp(l.value)?.city ?? ""));
      if (isSaas && l.rep.scope === "public" && !(l.r.kind === "story" && l.r.attack)) {
        saas++;
        if (flags(l) !== 0 || l.rep.reputation!.communityScore <= 0) bad.push(`saas ${l.value} ${flags(l)} ${l.rep.reputation!.communityScore}`);
      }
    }
    for (const v of ["login.microsoftonline.com", "github.com", "zoom.us"]) {
      const r = intelReport("domain", v);
      if (r.reputation!.malicious + r.reputation!.suspicious !== 0) bad.push(`saas ${v}`);
    }
    expect(owned).toBeGreaterThan(20);
    expect(saas).toBeGreaterThan(5);
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });

  it("a small share of ordinary benign addresses carries a noisy flag or two (so a low count is not the attack's word)", () => {
    const benign = looks.filter(l => l.r.kind === "noise" && l.type !== "hash" && l.rep.scope === "public");
    const fp = benign.filter(l => flags(l) > 0 && flags(l) <= 2);
    expect(benign.length).toBeGreaterThan(200);
    expect(fp.length).toBeGreaterThan(0);
    expect(fp.length / benign.length).toBeLessThan(0.15);
    // More than two flags on a noise address: known bad on the internet (a scanner, a blocked prober), with an
    // abuse record to match, never a bare count (PRO-102).
    for (const l of benign.filter(x => flags(x) > 2 && x.type === "ip")) {
      expect(l.rep.ip!.abuse.score, l.value).toBeGreaterThanOrEqual(50);
      expect(l.rep.ip!.abuse.categories.length, l.value).toBeGreaterThan(0);
    }
  });

  it("a well-known service's address reads as that service, clean, even on the attack's rows (PRO-101)", () => {
    const bad: string[] = [];
    let n = 0;
    for (const l of looks) {
      if (l.type !== "ip" || !saasServedBy(l.r.event, l.value)) continue;
      n++;
      if (flags(l) !== 0 || l.rep.ip!.abuse.totalReports !== 0) bad.push(`${l.sh.company} ${l.r.kind} ${l.value} flagged`);
      if (!/GitHub|Microsoft|Google|Apple|Amazon|Zoom|Salesforce|Dropbox|Akamai/.test(l.rep.ip!.isp ?? "")) bad.push(`${l.value} owner ${l.rep.ip!.isp}`);
    }
    expect(n).toBeGreaterThan(10);
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });

  it("the scan and the abuse record agree", () => {
    const bad: string[] = [];
    for (const l of looks) {
      if (l.type !== "ip" || !l.rep.reputation) continue;
      const rep = l.rep.reputation, a = l.rep.ip!.abuse;
      const f = rep.malicious + rep.suspicious;
      if (f === 0 && (a.score > 0 || a.totalReports > 0)) bad.push(`${l.value}: 0 flags, ${a.score}% / ${a.totalReports}`);
      if (a.score >= 50 && rep.malicious < 5) bad.push(`${l.value}: ${a.score}% with ${rep.malicious} flags`);
      if (rep.malicious >= 8 && a.score < 50) bad.push(`${l.value}: ${rep.malicious} flags with ${a.score}%`);
      if (rep.malicious + rep.suspicious + rep.harmless + rep.undetected !== rep.total) bad.push(`${l.value}: counts`);
    }
    expect(bad.slice(0, 20)).toEqual([]);
  });

  it("same lookup, same answer", () => {
    for (const l of attack.slice(0, 120)) {
      const truth = storyIocTruth(l.sh.story.events);
      const again = intelReport(l.type, l.value, { event: l.r.event, truth, related: l.sh.rows.map(r => r.event) });
      expect(again).toEqual(l.rep);
    }
  });

  it("no story text, ATT&CK id or verdict field in any report", () => {
    const leaks: string[] = [];
    for (const l of looks) {
      if (l.r.kind !== "story") continue;
      const text = JSON.stringify(l.rep);
      if (/"(verdict|role|source|byAssociation|confidenceLabel)"/.test(text)) leaks.push(`${l.value} field`);
      if (text.includes(l.sh.story.id) || text.includes(l.sh.story.title)) leaks.push(`${l.value} names the story`);
      for (const m of l.sh.story.mitre) if (text.includes(`"${m}`) || text.includes(` ${m}`)) leaks.push(`${l.value} ${m}`);
      const desc = (l.r.event.description ?? "").trim();
      if (desc.length > 40 && text.includes(desc.slice(0, 40))) leaks.push(`${l.value} description`);
    }
    expect([...new Set(leaks)].slice(0, 20)).toEqual([]);
  });
});

// Round 9, net-c2-beacon (c2-beacon.ts): one Team Training and one single-player variant, both registered; every row renders
// natively and validates on every company the story lists; the look-alike polls in the same record shape as the beacon; the
// pivots (C2 host, C2 address, beacon process) carry one value from row to row; the two variants share no person, outside
// address, domain or file; documentation addresses only and the platform's writing rules.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { techniqueById } from "@/lib/mitre/attack";
import { storyCategory } from "@/lib/team/storyCategory";
import type { TelemetryEvent } from "@/lib/sim/types";
import { NET_C2_BEACON_STORIES } from "./c2-beacon";

type R = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const TEAM = "net-c2-beacon-proxy-api-poll", SOLO = "net-c2-beacon-direct-tls-sni";
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const def = (id: string) => NET_C2_BEACON_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${id}-${c}` });
const view = (e: TelemetryEvent, c: string) => nativeView(applyStack(e, c, stackFor(c)), c, stackFor(c));
const ips = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !/^10\.|^192\.168\.|^172\./.test(x)));
const domains = (evs: TelemetryEvent[]) => new Set((JSON.stringify(evs).match(/[a-z0-9.-]+\.example\b/g) ?? []));

describe("Round 9: net-c2-beacon", () => {
  it("one single-player and one Team Training variant, registered, in the Malware & endpoint category", () => {
    expect(NET_C2_BEACON_STORIES.map(s => s.mode).sort()).toEqual(["solo", "team"]);
    for (const s of NET_C2_BEACON_STORIES) {
      const cat = story(s.id);
      expect(cat, s.id).toBeTruthy();
      expect(cat.family).toBe("net-c2-beacon");
      expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
      expect(s.complexity).toBe("core");
      expect(storyCategory(s.id)).toBe("endpoint");
    }
  });

  for (const s of NET_C2_BEACON_STORIES) for (const c of s.companies) {
    it(`${s.id} renders natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const bad: string[] = [];
      let native = 0;
      for (const e of out.events) {
        const v = view(e, c);
        if (!v) { bad.push(`${e.id}: no native record`); continue; }
        native++;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(native).toBe(out.events.length);
    });
  }

  it("the two variants share no person, outside address, domain or file", () => {
    const a = def(TEAM).events, b = def(SOLO).events;
    const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
    const users = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.user_email).filter(Boolean));
    const files = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.process?.path).filter(p => p && !/\\Windows\\/i.test(p)));
    expect(both(users(a), users(b))).toEqual([]);
    expect(both(ips(a), ips(b))).toEqual([]);
    expect(both(domains(a), domains(b))).toEqual([]);
    expect(both(files(a), files(b))).toEqual([]);
  });

  it("every story has a look-alike, one incident, documentation addresses and the writing rules", () => {
    const em = String.fromCharCode(0x2014);
    for (const s of NET_C2_BEACON_STORIES) {
      expect(s.events.some(e => e.expected_verdict === "fp" && e.fp_explanation), s.id).toBe(true);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(new Set(s.events.map(e => e.id)).size, s.id).toBe(s.events.length);
      expect(s.events.length, s.id).toBeLessThanOrEqual(30);
      expect(JSON.stringify(s).includes(em), s.id).toBe(false);
      for (const ip of ips(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
      for (const e of s.events) {
        expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
        expect(e.description, e.id).not.toMatch(/\b\d{1,2}:\d{2}\b/);
        // The engine re-times the story: no description states the gap to another row.
        expect(e.description, e.id).not.toMatch(/\b(seconds|minutes?) (after|before|later)\b/i);
        if (e.mitre_technique) expect(!!techniqueById(e.mitre_technique), `${e.id} ${e.mitre_technique}`).toBe(true);
        if (e.expected_verdict === "fp") expect(e.mitre_technique, e.id).toBeUndefined();
      }
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious|pwn|beacon|implant|\bc2\b/i);
    }
  });

  it("team: the look-alike poll and the beacon are one ZIA record shape; the C2 host, address and process carry one value", () => {
    const c = "quantumbank";
    const out = render(TEAM, c).events;
    const zia = out.map(e => ({ e, v: view(e, c)! })).filter(x => x.v.log.sourceId === "zscaler_zia");
    const rec = (x: { v: { log: { record: unknown } } }) => (x.v.log.record as R).event as R;
    const attack = zia.filter(x => x.e.expected_verdict !== "fp"), twin = zia.filter(x => x.e.expected_verdict === "fp");
    expect(twin.length).toBeGreaterThanOrEqual(3);
    expect(attack.length).toBeGreaterThanOrEqual(15);
    const keys = (r: R) => Object.keys(r).sort();
    for (const t of twin) expect(keys(rec(t))).toEqual(keys(rec(attack[0])));
    // One C2 host, one address: the DNS answer, the endpoint's connection and every proxy transaction.
    const hosts = new Set(attack.map(x => rec(x).hostname)), servers = new Set(attack.map(x => rec(x).serverip));
    expect(hosts.size).toBe(1);
    expect(servers.size).toBe(1);
    const dns = out.find(e => e.id === "ncb-01")!, conn = out.find(e => e.id === "ncb-02")!;
    const dnsRec = view(dns, c)!.log.record as R, connRec = view(conn, c)!.log.record as R;
    expect(dnsRec.DomainName).toBe([...hosts][0]);
    expect(dnsRec.IP4Records).toBe(`${[...servers][0]};`);
    expect(connRec.RemoteAddressIP4).toBe([...servers][0]);
    // The beacon process: its start row, its network rows and the parent of every discovery command are one process.
    const start = view(out.find(e => e.id === "ncb-00")!, c)!.log.record as R;
    expect(dnsRec.ContextProcessId).toBe(start.TargetProcessId);
    expect(connRec.ContextProcessId).toBe(start.TargetProcessId);
    for (const id of ["ncb-12", "ncb-13", "ncb-14", "ncb-15", "ncb-16"]) expect((view(out.find(e => e.id === id)!, c)!.log.record as R).ParentProcessId, id).toBe(start.TargetProcessId);
    const alert = view(out.find(e => e.id === "ncb-21")!, c)!.log.record as R;
    expect(alert.local_process_id).toBe(start.RawProcessId);
    expect(Number(alert.process_start_time)).toBe(Math.floor(Number(start.ProcessStartTime)));
    // One user agent on every check-in; the tasking is the one large response; uploads only after it.
    expect(new Set(attack.map(x => rec(x).useragent)).size).toBe(1);
    const big = attack.filter(x => Number(rec(x).responsesize) > 10_000).map(x => x.e.id);
    expect(big).toEqual(["ncb-11"]);
    const posts = attack.filter(x => rec(x).requestmethod === "POST").map(x => x.e.id);
    expect(posts).toEqual(["ncb-17", "ncb-22"]);
    // The look-alike polls at an exact period; the beacon does not.
    const t = (ids: string[]) => ids.map(id => Date.parse(def(TEAM).events.find(e => e.id === id)!.ts));
    const [b1, b2] = t(["ncb-b02", "ncb-b04"]);
    expect(b2 - b1).toBe(300_000);
    const gaps = t(["ncb-03", "ncb-04", "ncb-05", "ncb-06", "ncb-07", "ncb-08", "ncb-09", "ncb-10"]).map((x, i, a) => (i ? x - a[i - 1] : 0)).slice(1);
    expect(new Set(gaps).size).toBeGreaterThan(4);
    for (const g of gaps) expect(g >= 50_000 && g <= 70_000, String(g)).toBe(true);
  });

  for (const c of def(SOLO).companies) {
    it(`solo on ${c}: the firewall sessions carry the authored sizes; the DNS answer, the socket and every session name one address`, () => {
      const out = render(SOLO, c).events;
      const fw = out.filter(e => e.source === "firewall" && e.expected_verdict !== "fp");
      const c2 = new Set(fw.map(e => e.dst_ip));
      expect(c2.size).toBe(1);
      const ip = [...c2][0]!;
      expect(out.find(e => e.id === "ncd-02")!.dns?.response).toBe(ip);
      expect(out.find(e => e.id === "ncd-04")!.dst_ip).toBe(ip);
      const sent = (id: string) => {
        const r = view(out.find(e => e.id === id)!, c)!.log.record as R;
        return Number(r.bytes_sent ?? r.InitiatorBytes);
      };
      expect(sent("ncd-05")).toBe(1438);
      expect(sent("ncd-17")).toBe(38_912_004);
      // The look-alike: same firewall record shape, an exact 240-second period.
      const kb = out.filter(e => e.source === "firewall" && e.expected_verdict === "fp");
      expect(kb.length).toBe(3);
      const k = (e: TelemetryEvent) => Object.keys(view(e, c)!.log.record as R).sort();
      expect(k(kb[0])).toEqual(k(fw[0]));
      const kt = kb.map(e => Date.parse(def(SOLO).events.find(x => x.id === e.id)!.ts));
      expect([kt[1] - kt[0], kt[2] - kt[1]]).toEqual([240_000, 240_000]);
    });
  }

  it("each variant has exactly one product detection, after the rows it describes", () => {
    for (const [id, alert, after] of [[TEAM, "ncb-21", "ncb-16"], [SOLO, "ncd-16a", "ncd-16"]] as const) {
      const ev = def(id).events;
      const det = ev.filter(e => e.is_detection || e.event_type === "edr_alert");
      expect(det.map(e => e.id)).toEqual([alert]);
      expect(Date.parse(det[0].ts)).toBeGreaterThan(Date.parse(ev.find(e => e.id === after)!.ts));
    }
  });
});

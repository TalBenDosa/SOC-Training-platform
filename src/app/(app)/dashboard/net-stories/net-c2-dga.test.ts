// Round 9, network C2: the DGA family (net-c2-dga.ts). One single-player and one Team Training variant, registered,
// rendered natively and validly on every company each lists, offered to a named organization on the default stack,
// played whole in a pinned timeline, provable (the alert's counts are the rows' counts, the answered address is the
// address the sessions go to), and sharing nothing between the two variants.
import { vi, describe, expect, it } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { buildTeamTimeline, teamStoryFilter, teamStoryPool } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { DEFAULT_ENV } from "@/lib/team/environment";
import { storyCategory } from "@/lib/team/storyCategory";
import type { TelemetryEvent } from "@/lib/sim/types";
import { NET_C2_DGA_STORIES } from "./net-c2-dga";

const FAMILY = "net-c2-dga";
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${id}-${c}` });
const isFp = (e: TelemetryEvent) => e.expected_verdict === "fp" || !!e.is_baseline;
const attack = (evs: TelemetryEvent[]) => evs.filter(e => !isFp(e));
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const outside = (evs: TelemetryEvent[]) => new Set(attack(evs).flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !isPrivate(x)));
const people = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.user_email, ...(JSON.stringify(e.raw ?? {}).match(/[a-z][a-z.-]*@nexacorp\.com/g) ?? [])]).filter((x): x is string => !!x));
const domains = (evs: TelemetryEvent[]) => new Set(attack(evs).map(e => e.dns?.query).filter((x): x is string => !!x));
const custom = (e: TelemetryEvent, k: string) => (e.raw ?? {})[`ExtendedProperties.${k}`];
const team = NET_C2_DGA_STORIES.find(s => s.mode === "team")!;
const solo = NET_C2_DGA_STORIES.find(s => s.mode === "solo")!;

describe("Round 9 network C2: DGA family", () => {
  it("one single-player and one Team Training variant, registered under one family with one incident each", () => {
    expect(NET_C2_DGA_STORIES.map(s => s.mode).sort()).toEqual(["solo", "team"]);
    for (const s of NET_C2_DGA_STORIES) {
      const cat = story(s.id);
      expect(cat, s.id).toBeTruthy();
      expect(cat.family).toBe(FAMILY);
      expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
      expect(cat.complexity).toBe(s.complexity);
      expect(storyCategory(s.id), s.id).toBe("endpoint");
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(cat.mitre).toEqual(expect.arrayContaining(["T1568.002", "T1071.001"]));
    }
  });

  const MIN: Record<string, Record<string, number>> = {
    [team.id]: { dns: 16, sentinel_alert: 1, firewall: 2, edr: 2 },
    [solo.id]: { sysmon: 14, sentinel_alert: 1, firewall: 1 },
  };
  const DNS = new Set(["windows_dns", "infoblox"]), FW = new Set(["paloalto", "checkpoint", "cisco_ftd", "fortigate"]), EDR = new Set(["mde", "sentinelone", "crowdstrike"]);
  const bucket = (src: string) => DNS.has(src) ? "dns" : FW.has(src) ? "firewall" : EDR.has(src) ? "edr" : src;
  for (const s of NET_C2_DGA_STORIES) for (const c of s.companies) {
    it(`${s.id} renders every row natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [];
      const seen: Record<string, number> = {};
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { bad.push(`${e.id}: no native view`); continue; }
        seen[bucket(v.log.sourceId)] = (seen[bucket(v.log.sourceId)] ?? 0) + 1;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      for (const [k, min] of Object.entries(MIN[s.id])) expect(seen[k] ?? 0, `${s.id} ${c} ${k}`).toBeGreaterThanOrEqual(min);
    });
  }

  it("a named organization on the default environment is offered the team variant at medium, never the single-player twin", () => {
    const pool = (d: "easy" | "medium" | "hard") => teamStoryPool(TENANT_TEMPLATE, d, DEFAULT_ENV, {}).filter(teamStoryFilter(TENANT_TEMPLATE, {}, DEFAULT_ENV)).map(s => s.id);
    const medium = pool("medium");
    expect(medium).toContain(team.id);
    expect(medium).not.toContain(solo.id);
  }, 240_000);

  it("a pinned team variant plays out whole in a named organization's timeline, natively and validly", () => {
    const stack = stackFor(TENANT_TEMPLATE);
    const tl = buildTeamTimeline(TENANT_TEMPLATE, "medium", `r9-pin-${team.id}`, team.id, undefined, {}, null, DEFAULT_ENV);
    const mine = new Set(team.events.map(x => x.id));
    const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
    expect(rows.length).toBe(team.events.length);
    for (const ev of rows) {
      const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
      expect(v, ev.id).toBeTruthy();
      expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
    }
  }, 240_000);

  it("the alert counts what the rows show, and the answered address is the address the sessions go to", () => {
    for (const s of NET_C2_DGA_STORIES) {
      const failed = s.events.filter(e => !isFp(e) && e.dns?.rcode === "NXDOMAIN");
      const alert = s.events.find(e => e.source === "siem")!;
      const listed = custom(alert, "DNSQueries") as string[];
      expect(listed, s.id).toEqual(failed.map(e => e.dns!.query));
      const count = custom(alert, "NXDOMAINCount") ?? custom(alert, "DNSQueryCount");
      const threshold = Number(custom(alert, "NXDOMAINthreshold") ?? custom(alert, "DNSQueryThreshold"));
      expect(Number(count), s.id).toBe(failed.length);
      expect(failed.length, s.id).toBeGreaterThan(threshold);
      // every failed lookup and the alert name the same client
      const client = alert.src_ip;
      for (const e of failed) expect(e.src_ip, e.id).toBe(client);
      expect(String(alert.raw?.DisplayName)).toContain(`'${client}'`);
      // the one answer is the destination of every later C2 session
      const answer = s.events.find(e => !isFp(e) && e.dns?.rcode === "NOERROR")!;
      const sessions = s.events.filter(e => !isFp(e) && e.event_type === "net_connection");
      expect(sessions.length, s.id).toBeGreaterThanOrEqual(2);
      for (const e of sessions) {
        expect(e.dst_ip, e.id).toBe(answer.dns!.response);
        expect(Date.parse(e.ts), e.id).toBeGreaterThan(Date.parse(answer.ts));
      }
      // the alert comes after the last failed lookup it reports
      expect(Date.parse(alert.ts)).toBeGreaterThan(Math.max(...failed.map(e => Date.parse(e.ts))));
    }
  });

  it("the two variants share no person, no outside address and no domain", () => {
    const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
    expect(both(people(team.events), people(solo.events))).toEqual([]);
    expect(both(outside(team.events), outside(solo.events))).toEqual([]);
    expect(both(domains(team.events), domains(solo.events))).toEqual([]);
  });

  it("no long dash, no telling names, documentation addresses only, rows in time order, a look-alike and a description on every row", () => {
    for (const s of NET_C2_DGA_STORIES) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious/i);
      for (const ip of outside(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
      expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
      for (const e of s.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
      const ts = s.events.map(e => Date.parse(e.ts));
      expect([...ts].sort((x, y) => x - y), `${s.id} time order`).toEqual(ts);
    }
  });

  it("one severity per record kind on both sides: a failed lookup and a look-alike lookup carry the same level", () => {
    for (const s of NET_C2_DGA_STORIES) {
      const lookups = s.events.filter(e => e.event_type === "dns_query" && e.source !== "siem");
      const atk = new Set(lookups.filter(e => !isFp(e)).map(e => e.severity)), fp = new Set(lookups.filter(isFp).map(e => e.severity));
      expect([...atk], s.id).toEqual([...fp]);
    }
  });
});

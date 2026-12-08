// Round 9, family net-c2-tunnel (net-c2-tunnel.ts): a Team Training variant and a single-player twin of protocol
// tunneling for remote access, told through defender telemetry only.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { buildTeamTimeline, teamStoryFilter, teamStoryPool } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory } from "@/lib/team/storyCategory";
import { DEFAULT_ENV } from "@/lib/team/environment";
import { TECHNIQUES } from "@/lib/mitre/attack";
import type { TelemetryEvent } from "@/lib/sim/types";
import { NET_C2_TUNNEL_STORIES } from "./net-c2-tunnel";

const FAMILY = "net-c2-tunnel";
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${id}-${c}` });
const attack = (evs: TelemetryEvent[]) => evs.filter(e => !e.is_baseline && e.expected_verdict !== "fp");
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^127\./.test(ip);
const outside = (evs: TelemetryEvent[]) => new Set(attack(evs).flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !isPrivate(x)));
// The tunnel provider's documented edge (Cloudflare, "Tunnel with firewall": region1 198.41.192.x, region2 198.41.200.x).
const PROVIDER_EDGE = /^198\.41\.(192|200)\./;
const people = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.user_email).filter((x): x is string => !!x && x.includes("@")));
const hosts = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.hostname).filter((x): x is string => !!x));
const team = NET_C2_TUNNEL_STORIES.find(s => s.mode === "team")!;
const solo = NET_C2_TUNNEL_STORIES.find(s => s.mode === "solo")!;

describe("Round 9: net-c2-tunnel", () => {
  it("one single-player and one Team Training variant, registered, one incident each, endpoint/exploit categories", () => {
    expect(NET_C2_TUNNEL_STORIES.map(s => s.mode).sort()).toEqual(["solo", "team"]);
    for (const s of NET_C2_TUNNEL_STORIES) {
      const cat = story(s.id);
      expect(cat, s.id).toBeTruthy();
      expect(cat.family).toBe(FAMILY);
      expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
      expect(storyCategory(s.id), s.id).not.toBe("other");
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
    }
    expect(team.complexity).toBe("advanced");
  });

  for (const s of NET_C2_TUNNEL_STORIES) for (const c of s.companies) {
    it(`${s.id} renders natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [];
      let native = 0;
      for (const e of out.events) {
        if (!e.event_type) bad.push(`${e.id}: no event_type`);
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { bad.push(`${e.id}: no native view`); continue; }
        native++;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(native).toBe(out.events.length);
      // Nothing of another company leaks into this one.
      const text = JSON.stringify(out.events);
      for (const other of ["nexacorp", "medcore", "rocketstack", "globallogis", "quantumbank"].filter(o => o !== c)) expect(text.toLowerCase(), `${s.id} on ${c}: ${other}`).not.toContain(other);
    });
  }

  it("a named organization is offered the team variant at hard with the default environment; the solo twin is never offered", () => {
    const offered = (d: "easy" | "medium" | "hard") => teamStoryPool(TENANT_TEMPLATE, d, DEFAULT_ENV, {}).filter(teamStoryFilter(TENANT_TEMPLATE, {}, DEFAULT_ENV)).map(s => s.id);
    expect(offered("hard")).toContain(team.id);
    for (const d of ["easy", "medium", "hard"] as const) expect(offered(d)).not.toContain(solo.id);
  }, 240_000);

  it("the pinned team variant plays out whole in a named organization's timeline, natively", () => {
    const tl = buildTeamTimeline(TENANT_TEMPLATE, "hard", `r9-pin-${team.id}`, team.id, undefined, {}, null, DEFAULT_ENV);
    const mine = new Set(team.events.map(x => x.id));
    const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
    expect(rows.length).toBe(team.events.length);
    const stack = stackFor(TENANT_TEMPLATE);
    for (const ev of rows) {
      const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
      expect(v, ev.id).toBeTruthy();
      expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
    }
  }, 240_000);

  it("the two variants share no person, no outside address and no host", () => {
    const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
    expect(both(people(team.events), people(solo.events))).toEqual([]);
    expect(both(outside(team.events), outside(solo.events))).toEqual([]);
    expect(both(hosts(team.events), hosts(solo.events))).toEqual([]);
  });

  it("defender-side only: a process row's command line is its bare image, and no row carries tool arguments or tokens", () => {
    for (const s of NET_C2_TUNNEL_STORIES) for (const e of s.events) {
      if (e.process?.cmdline) expect(e.process.cmdline.replace(/"/g, ""), e.id).toBe(e.process.path);
      expect(JSON.stringify(e), e.id).not.toMatch(/--[a-z]|token|\s-[A-Za-z]{1,3}\s/i);
    }
  });

  it("the look-alike shares the attack's shape: same provider, port and record kinds", () => {
    const kinds = (evs: TelemetryEvent[]) => new Set(evs.map(e => `${e.source}:${e.event_type}`));
    for (const s of NET_C2_TUNNEL_STORIES) {
      const look = s.events.filter(e => e.expected_verdict === "fp");
      expect(look.length, s.id).toBeGreaterThanOrEqual(3);
      expect(look.every(e => !!e.fp_explanation), s.id).toBe(true);
      const attackKinds = kinds(attack(s.events));
      const shared = [...kinds(look)].filter(k => attackKinds.has(k));
      expect(shared.length, s.id).toBeGreaterThanOrEqual(3);
    }
    // Team: both connectors talk to the provider edge on 7844, from two images: the approved name and the renamed one.
    const edge = team.events.filter(e => e.dst_port === 7844);
    expect(new Set(edge.map(e => e.expected_verdict === "fp")).size).toBe(2);
    const images = new Set(edge.map(e => e.process?.name).filter(Boolean));
    expect(images.size).toBe(2);
  });

  it("pivots appear on two rows or more: loopback logons, the key fingerprint, the tunnel endpoints", () => {
    expect(team.events.filter(e => e.src_ip === "127.0.0.1").length).toBeGreaterThanOrEqual(2);
    const fp = (e: TelemetryEvent) => String(e.raw?.["sshd.key_fingerprint"] ?? "");
    const attackFp = fp(solo.events.find(e => e.id === "nst11")!);
    expect(attack(solo.events).filter(e => fp(e) === attackFp).length).toBeGreaterThanOrEqual(3);
    for (const ip of outside(solo.events)) if (ip !== attack(solo.events).find(e => e.id === "nst10")!.src_ip) expect(solo.events.filter(e => e.dst_ip === ip).length, ip).toBeGreaterThanOrEqual(2);
  });

  it("content rules: no long dash, no telling names, documentation or provider addresses, rows in time order, cited techniques in the library", () => {
    const known = new Set(TECHNIQUES.map(t => t.id));
    for (const s of NET_C2_TUNNEL_STORIES) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious/i);
      for (const ip of outside(s.events)) expect(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./.test(ip) || PROVIDER_EDGE.test(ip), `${s.id} ${ip}`).toBe(true);
      for (const e of s.events) {
        expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
        if (e.mitre_technique) expect(known.has(e.mitre_technique), `${e.id} ${e.mitre_technique}`).toBe(true);
      }
      const ts = s.events.map(e => Date.parse(e.ts));
      expect(ts, s.id).toEqual([...ts].sort((a, b) => a - b));
    }
  });
});

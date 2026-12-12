// Engine wave C (2026-12-12), VAR-004: the permanent gate of the attacker-artifact variation (artifactVariation.ts).
//  G12a variety: over seeds, the attacker's file hashes, lure / payload names, user agents and generated domains of
//       every story that has them change; the same seed renders the same story.
//  G12b one value per artifact per render: no authored value survives anywhere in the fed story (rows, raw records,
//       descriptions), the new one is there; every encoded command decodes to this render's values; the threat-intel
//       truth and the EDR console built from the render hold the new value and never the old one.
//  G12c world values stay: a real-sample hash, a signed binary's hash, a named tool and an OS image name are never
//       varied, and Team Training renders (artifacts: false) are untouched.
import { describe, it, expect } from "vitest";
import type { TelemetryEvent } from "@/lib/sim/types";

const { soloCandidates, buildBuiltInStory } = await import("./soloShift");
const { ATTACK_STORIES, instantiateStory } = await import("@/app/(app)/dashboard/attackStories");
const { companyFeedPool, feedCompanyProfile } = await import("@/app/(app)/dashboard/feedPool");
const { BENIGN_EVENTS } = await import("@/app/(app)/dashboard/benignEvents");
const { COMPANY_EVENTS } = await import("@/lib/sim/companyProfiles");
const { hashSeed, mulberry32 } = await import("@/lib/team/variety");
const { buildIocTruth, iocDigest } = await import("@/lib/edr/iocIntel");
const { buildInvestigationFromStory } = await import("@/lib/edr/fromLiveStory");
const { lookupHash } = await import("@/lib/sim/hashDatabase");
const { osImagePath } = await import("@/lib/logs/native/sources/_proc-identity");
const { enrichEvent } = await import("@/app/(app)/dashboard/liveEventEnrich");
const { toWire } = await import("./feedWire");

type RenderVariation = import("@/app/(app)/dashboard/attackStories").RenderVariation;
const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const LEVELS = ["easy", "medium", "hard"] as const;
const SIM = { BENIGN_EVENTS, COMPANY_EVENTS };
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The maps of a render, through the exact arguments buildBuiltInStory passes. */
function variationOf(c: string, id: string, seed: string): RenderVariation {
  let v: RenderVariation | undefined;
  const story = ATTACK_STORIES.find(s => s.id === id)!;
  instantiateStory(story, companyFeedPool(SIM, c), feedCompanyProfile(c).architecture?.edr, c, mulberry32(hashSeed(`${c}:${id}:${seed}:instance`)), { seed, onVariation: x => { v = x; } });
  return v!;
}
const ids = (c: string) => [...new Set(LEVELS.flatMap(d => soloCandidates(c, d).map(s => s.id)))];
/** Whole-token presence (a hash inside a longer hex run or a name inside a longer name does not count). */
const has = (text: string, v: string, kind: "hash" | "name" | "plain"): boolean => {
  if (kind === "plain") v = JSON.stringify(v).slice(1, -1);
  // An agent counts whole: one that is the head of a longer agent (Chrome's inside Edge's) is not shown by it.
  const re = kind === "hash" ? new RegExp(`(?<![A-Fa-f0-9])${esc(v)}(?![A-Fa-f0-9])`, "i")
    : kind === "name" ? new RegExp(`(?<![A-Za-z0-9_\\-])${esc(v)}(?![A-Za-z0-9_])`, "i") : new RegExp(`${esc(v)}(?! ?[A-Za-z]+/)`);
  return re.test(text);
};
function decodedCommands(events: TelemetryEvent[]): string[] {
  const out: string[] = [];
  for (const m of JSON.stringify(events).matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)) {
    if (/^[A-Fa-f0-9]+$/.test(m[0])) continue;
    const t = Buffer.from(m[0], "base64").toString("utf16le");
    if (/^[\x20-\x7e\r\n\t]{8,}$/.test(t)) out.push(t);
  }
  return out;
}

describe("G12: attacker artifacts vary per render, one value per artifact (VAR-004)", () => {
  it("G12a+b: every company's stories, two seeds: no authored artifact survives; rows, commands, intel and the EDR console agree", () => {
    const bad: string[] = [];
    const count = { hashes: 0, names: 0, uas: 0, dga: 0, blobs: 0, intel: 0, console: 0 };
    const moved: Record<"hashes" | "names" | "uas" | "dga", [number, number]> = { hashes: [0, 0], names: [0, 0], uas: [0, 0], dga: [0, 0] };
    for (const c of COMPANIES) for (const id of ids(c)) {
      const vs = ["1", "2"].map(seed => variationOf(c, id, seed));
      vs.forEach((v, i) => {
        const seed = String(i + 1);
        const events = buildBuiltInStory(c, id, seed).events;
        // The fed rows and what the browser receives for them (the wire row with its native record).
        const wire = events.map((e, n) => toWire({ key: `k${n}`, event: enrichEvent(e, n) } as never, c, 0));
        const text = JSON.stringify(events) + JSON.stringify(wire);
        const tag = `${c}/${id}#${seed}`;
        const pairs: [string, string, "hash" | "name" | "plain", keyof typeof count][] = [
          ...Object.entries(v.hashes).map(([a, b]) => [a, b, "hash", "hashes"] as [string, string, "hash", "hashes"]),
          ...Object.entries(v.names).map(([a, b]) => [a, b, "name", "names"] as [string, string, "name", "names"]),
          ...Object.entries(v.uas).map(([a, b]) => [a, b, "plain", "uas"] as [string, string, "plain", "uas"]),
          ...Object.entries(v.dga).map(([a, b]) => [a, b, "name", "dga"] as [string, string, "name", "dga"]),
        ];
        for (const [from, to, kind, k] of pairs) {
          count[k]++;
          if (has(text, from, kind)) bad.push(`${tag} ${k}: authored ${from.slice(0, 70)} still shown`);
          if (!has(text, to, kind)) bad.push(`${tag} ${k}: drawn ${to.slice(0, 70)} not shown`);
        }
        // A lure's number (Invoice_84421: 84421) is gone from every string, the mail subject and the URL path included.
        for (const from of Object.keys(v.names)) for (const d of from.match(/\d{5,}/g) ?? []) {
          if (/^(19|20)\d\d$/.test(d)) continue;
          if (new RegExp(`(?<!\\d)${d}(?!\\d)`).test(text)) bad.push(`${tag} lure number ${d} of ${from} still shown`);
        }
        // Every encoded command speaks this render: no authored address, domain, name or hash inside it.
        const olds = [...Object.keys(v.ips), ...Object.keys(v.domains), ...Object.keys(v.names), ...Object.keys(v.dga), ...Object.keys(v.hashes)];
        for (const cmd of decodedCommands(events)) {
          count.blobs++;
          for (const o of olds) if (has(cmd, o, /^[a-f0-9]{32,64}$/.test(o) ? "hash" : "name")) bad.push(`${tag} encoded command still says ${o}: ${cmd.slice(0, 90)}`);
        }
        // The intel truth and the EDR console are built from the render: the new hash, never the old.
        const truth = buildIocTruth({ events });
        for (const [from, to] of Object.entries(v.hashes)) {
          if (from.length !== 64) continue;
          if (truth.entries[iocDigest("hash", from)]) bad.push(`${tag} intel still knows ${from.slice(0, 12)}`);
          if (truth.entries[iocDigest("hash", to)]) count.intel++;
        }
        const inv = buildInvestigationFromStory({ id: `${id}-${seed}`, title: id, events, iocTruth: truth });
        if (inv) {
          const ct = JSON.stringify(inv);
          for (const [from, to, kind] of pairs) {
            if (has(ct, from, kind)) bad.push(`${tag} EDR console still shows ${from.slice(0, 60)}`);
            if (has(ct, to, kind)) count.console++;
          }
        }
      });
      for (const k of Object.keys(moved) as (keyof typeof moved)[]) {
        const a: Record<string, string> = vs[0][k], b: Record<string, string> = vs[1][k];
        for (const key of Object.keys(a)) if (key in b) { moved[k][1]++; if (a[key] !== b[key]) moved[k][0]++; }
      }
    }
    expect(bad.slice(0, 30)).toEqual([]);
    // Every kind is exercised by the catalog.
    expect(count.hashes).toBeGreaterThan(400);
    expect(count.names).toBeGreaterThan(150);
    expect(count.uas).toBeGreaterThan(150);
    expect(count.dga).toBeGreaterThan(10);
    expect(count.blobs).toBeGreaterThan(40);
    expect(count.intel).toBeGreaterThan(100);
    expect(count.console).toBeGreaterThan(300);
    // Two seeds draw different values: every hash, nearly every name / agent / generated domain.
    expect(moved.hashes[0]).toBe(moved.hashes[1]);
    for (const k of ["names", "uas", "dga"] as const) expect(moved[k][0] / Math.max(1, moved[k][1]), k).toBeGreaterThan(0.75);
  }, 900_000);

  it("G12a: the same seed renders the same story, whatever was rendered before", () => {
    for (const c of ["nexacorp", "medcore"]) for (const id of ids(c).slice(0, 25)) {
      const a = JSON.stringify(buildBuiltInStory(c, id, "s7").events);
      buildBuiltInStory(c, id, "s8");
      expect(JSON.stringify(buildBuiltInStory(c, id, "s7").events), `${c}/${id}`).toBe(a);
    }
  }, 300_000);

  it("G12c: world values stay; Team Training renders are untouched", () => {
    for (const c of COMPANIES) for (const id of ids(c)) {
      const v = variationOf(c, id, "1");
      for (const h of Object.keys(v.hashes)) expect(lookupHash(h), `${c}/${id} real sample ${h} varied`).toBeNull();
      for (const n of Object.keys(v.names)) {
        expect(osImagePath(n), `${c}/${id} OS image ${n} renamed`).toBeUndefined();
        expect(/^(mimikatz|rclone|psexec|rubeus|inveigh|sharphound|adfind)\b/i.test(n), `${c}/${id} tool ${n} renamed`).toBe(false);
      }
    }
    // Team: the same story rendered with artifacts off keeps every authored hash and user agent.
    const c = "nexacorp", id = "iso-container-smuggling";
    const story = ATTACK_STORIES.find(s => s.id === id)!;
    const v = variationOf(c, id, "1");
    const team = JSON.stringify(instantiateStory(story, companyFeedPool(SIM, c), feedCompanyProfile(c).architecture?.edr, c, mulberry32(hashSeed(`${c}:${id}:1:instance`)), { seed: "1", artifacts: false }).events);
    expect(Object.keys(v.hashes).length).toBeGreaterThan(0);
    for (const h of Object.keys(v.hashes)) expect(team.toLowerCase().includes(h), `team render lost ${h}`).toBe(true);
  }, 300_000);
});

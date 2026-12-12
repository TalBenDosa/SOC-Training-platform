import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory, familyOf } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { storyThemes } from "@/lib/team/storyCategory";
import { SOLO_POOLS_STORIES } from "./index";
import type { TelemetryEvent } from "@/lib/sim/types";

const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) =>
  instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `pools-${id}-${c}` }).events;
const raw = (e: TelemetryEvent, k: string) => String((e.raw ?? {})[k] ?? "");
const DOC = /^(192\.0\.2|198\.51\.100|203\.0\.113)\./;
const isPrivate = (ip?: string) => !!ip && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
const attackRows = (id: string) => SOLO_POOLS_STORIES.find(s => s.id === id)!.events.filter(e => e.expected_verdict !== "fp");

describe("solo pools round", () => {
  it("every story is registered as solo, never teamOnly, with a category", () => {
    expect(SOLO_POOLS_STORIES.length).toBe(17);
    for (const s of SOLO_POOLS_STORIES) {
      expect(s.mode, s.id).toBe("solo");
      const reg = story(s.id);
      expect(reg, s.id).toBeTruthy();
      expect(!!reg.teamOnly, s.id).toBe(false);
      expect(storyThemes(s.id)[0], s.id).not.toBe("other");
    }
  });

  it("every row renders natively with no validateNative violations on every listed company", { timeout: 240_000 }, () => {
    for (const s of SOLO_POOLS_STORIES) for (const c of s.companies) {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [];
      let native = 0;
      for (const e of out) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { bad.push(`${e.id} no native (${e.vendor})`); continue; }
        native++;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad, `${s.id} @ ${c}`).toEqual([]);
      expect(native, `${s.id} @ ${c} native count`).toBe(out.length);
    }
  });

  it("each story has a benign look-alike, one incident id, ordered times, sane descriptions and no telling names", () => {
    for (const s of SOLO_POOLS_STORIES) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|malicious/i);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
      for (const e of s.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
      const ts = s.events.map(e => Date.parse(e.ts));
      expect([...ts].sort((a, b) => a - b), s.id).toEqual(ts);
    }
  });

  it("outside addresses are documentation addresses and internal ones are private", () => {
    for (const s of SOLO_POOLS_STORIES) for (const e of s.events) {
      for (const ip of [e.src_ip, e.dst_ip]) if (ip) expect(DOC.test(ip) || isPrivate(ip), `${s.id} ${e.id} ${ip}`).toBe(true);
    }
  });

  it("only the inbox-rule pair and the spray pair share a family, each on disjoint companies; impossible-travel and impossible-travel-basic are one family", () => {
    const fams = SOLO_POOLS_STORIES.map(s => familyOf(story(s.id)));
    expect(new Set(fams).size).toBe(fams.length - 2);
    for (const fam of ["inbox-rule-after-foreign-signin", "password-spray-one-hit"]) {
      const pair = SOLO_POOLS_STORIES.filter(s => s.family === fam);
      expect(pair.length).toBe(2);
      expect(pair[0].companies.some(c => pair[1].companies.includes(c))).toBe(false);
    }
    expect(familyOf(story("impossible-travel"))).toBe(familyOf(story("impossible-travel-basic")));
  });

  it("AWS: a key or session is used only after it exists, and the outside rows share one address per story", () => {
    const leaver = attackRows("cloud-aws-leaver-key-still-active").filter(e => e.vendor === "AWS CloudTrail");
    expect(new Set(leaver.map(e => e.src_ip)).size).toBe(1);
    expect(new Set(leaver.map(e => raw(e, "aws.cloudtrail.userIdentity.accessKeyId"))).size).toBe(1);
    const env = SOLO_POOLS_STORIES.find(s => s.id === "web-env-file-aws-key")!.events;
    const got = env.find(e => e.source === "web_server" && e.network?.status === 200)!;
    const firstUse = env.find(e => e.vendor === "AWS CloudTrail" && e.src_ip === got.src_ip)!;
    expect(Date.parse(got.ts)).toBeLessThan(Date.parse(firstUse.ts));
    const root = attackRows("cloud-aws-root-console-takeover");
    const login = root.find(e => raw(e, "aws.cloudtrail.eventName") === "ConsoleLogin")!;
    expect(raw(login, "aws.cloudtrail.additionalEventData.MFAUsed")).toBe("No");
    for (const e of root.filter(r => /ChangePassword|EnableMFADevice/.test(raw(r, "aws.cloudtrail.eventName")))) {
      expect(e.src_ip).toBe(login.src_ip);
      expect(raw(e, "aws.cloudtrail.userIdentity.sessionContext.attributes.creationDate")).toBe(login.ts.replace(/\.\d{3}Z$/, "Z"));
    }
    const rds = attackRows("cloud-aws-rds-snapshot-shared-out");
    const share = rds.find(e => raw(e, "aws.cloudtrail.eventName") === "ModifyDBSnapshotAttribute")!;
    const snap = rds.find(e => raw(e, "aws.cloudtrail.eventName") === "CreateDBSnapshot")!;
    expect(raw(share, "aws.cloudtrail.requestParameters.dBSnapshotIdentifier")).toBe(raw(snap, "aws.cloudtrail.requestParameters.dBSnapshotIdentifier"));
    expect(Date.parse(snap.ts)).toBeLessThan(Date.parse(share.ts));
  });

  it("identity: the spray hits many accounts from one address, and the AiTM session id moves to a second address", () => {
    for (const id of ["entra-password-spray-smart-lockout", "okta-password-spray-one-hit"]) {
      const spray = attackRows(id).filter(e => e.source !== "siem");
      expect(new Set(spray.map(e => e.src_ip)).size).toBe(1);
      expect(new Set(spray.map(e => e.user_email)).size).toBeGreaterThanOrEqual(8);
    }
    const aitm = attackRows("okta-aitm-client-payment-redirect").filter(e => e.vendor === "Okta");
    const sessions = new Set(aitm.map(e => raw(e, "okta.authenticationContext.externalSessionId")));
    expect(sessions.size).toBe(1);
    expect(new Set(aitm.map(e => e.src_ip)).size).toBe(2);
  });

  it("the rendered root console session carries the ConsoleLogin time as its creation date", () => {
    for (const c of ["rocketstack", "quantumbank"]) {
      const out = render("cloud-aws-root-console-takeover", c);
      const stack = stackFor(c);
      const rec = (id: string) => nativeView(applyStack(out.find(e => e.id === id)!, c, stack), c, stack)!.log.record as Record<string, any>;
      const login = rec("rct02"), change = rec("rct03");
      expect(change.userIdentity.type).toBe("Root");
      expect(change.userIdentity.sessionContext.attributes.creationDate).toBe(login.eventTime);
      expect(change.sessionCredentialFromConsole).toBe("true");
    }
  });
});

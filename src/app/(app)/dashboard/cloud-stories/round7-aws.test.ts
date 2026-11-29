// Cloud round 7, AWS (round7-aws.ts): every row renders natively and validates on every company the story lists, the
// family has one single-player and one Team Training variant that share no person, outside address or resource, the
// pivots an analyst follows carry one value from the row that mints them to the rows that use them, and the stories
// keep to documentation addresses and the platform's writing rules.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { techniqueById } from "@/lib/mitre/attack";
import type { TelemetryEvent } from "@/lib/sim/types";
import { CLOUD_R7_AWS_STORIES } from "./round7-aws";

type R = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const FAMILIES = ["cloud-aws-iam-privesc"];
const TEAM = "cloud-aws-iam-privesc-passrole-instance", SOLO = "cloud-aws-iam-privesc-policy-version";
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r7-${id}-${c}` });
const ips = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !/^10\.|^192\.168\.|^172\./.test(x)));
/** The story's CloudTrail records as the trainee reads them, in story order. */
const trail = (id: string, c: string): R[] => render(id, c).events.flatMap(e => {
  const v = nativeView(applyStack(e, c, stackFor(c)), c, stackFor(c));
  return v?.log.sourceId === "aws_cloudtrail" ? [v.log.record as R] : [];
});
const guardDuty = (id: string, c: string): R[] => render(id, c).events.flatMap(e => {
  const v = nativeView(applyStack(e, c, stackFor(c)), c, stackFor(c));
  return v?.log.sourceId === "aws_guardduty" ? [((v.log.record as R).detail ?? v.log.record) as R] : [];
});

describe("Cloud round 7: AWS families", () => {
  it("each family has one single-player and one Team Training variant, registered in the catalog", () => {
    for (const fam of FAMILIES) {
      const v = CLOUD_R7_AWS_STORIES.filter(s => s.family === fam);
      expect(v.map(s => s.mode).sort(), fam).toEqual(["solo", "team"]);
      for (const s of v) {
        const cat = story(s.id);
        expect(cat, s.id).toBeTruthy();
        expect(cat.family).toBe(fam);
        expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
      }
    }
  });

  for (const s of CLOUD_R7_AWS_STORIES) for (const c of s.companies) {
    it(`${s.id} renders natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [];
      let native = 0;
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) continue;
        native++;
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(native / out.events.length).toBeGreaterThan(0.85);
    });
  }

  it("CloudTrail rows render as CloudTrail records with their event source and caller", () => {
    for (const s of CLOUD_R7_AWS_STORIES) {
      const out = render(s.id, "rocketstack");
      for (const e of out.events.filter(x => x.vendor === "AWS CloudTrail")) {
        const v = nativeView(e, "rocketstack", stackFor("rocketstack"));
        const rec = v?.log.record as R;
        expect(v?.log.sourceId, `${s.id} ${e.id}`).toBe("aws_cloudtrail");
        expect(rec.eventSource, `${s.id} ${e.id}`).toBe((e.raw ?? {})["aws.cloudtrail.eventSource"]);
        // A call an AWS service makes carries the service's name where a caller's address would be, and no address.
        if (rec.userIdentity.type === "AWSService") {
          expect(e.src_ip, `${s.id} ${e.id}`).toBeUndefined();
          expect(rec.sourceIPAddress, `${s.id} ${e.id}`).toBe(rec.userIdentity.invokedBy);
          expect(rec.userAgent, `${s.id} ${e.id}`).toBe(rec.userIdentity.invokedBy);
          expect(rec.tlsDetails, `${s.id} ${e.id}`).toBeUndefined();
        } else expect(rec.sourceIPAddress, `${s.id} ${e.id}`).toBe(e.src_ip);
        // errorCode only on a failed call, and a failed call returns nothing.
        if (rec.errorCode) expect(rec.responseElements, `${s.id} ${e.id}`).toBeNull();
      }
    }
  });

  it("the two variants of a family share no person, outside address or resource name", () => {
    for (const fam of FAMILIES) {
      const [a, b] = CLOUD_R7_AWS_STORIES.filter(s => s.family === fam);
      const users = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.user_email).filter(Boolean));
      const actors = (evs: TelemetryEvent[]) => new Set(evs.map(e => (e.raw ?? {})["aws.cloudtrail.userIdentity.arn"]).filter(Boolean));
      const named = (evs: TelemetryEvent[]) => new Set((JSON.stringify(evs).match(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bi-[0-9a-f]{17}\b|\bCHG\d{7}\b|(?:user|role|policy|instance-profile)\/[\w.-]+/g) ?? []).filter(x => !x.startsWith("policy/AdministratorAccess")));
      const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
      expect(both(users(a.events), users(b.events)), fam).toEqual([]);
      expect(both(ips(a.events), ips(b.events)), fam).toEqual([]);
      expect(both(actors(a.events), actors(b.events)), fam).toEqual([]);
      expect(both(named(a.events), named(b.events)), fam).toEqual([]);
    }
  });

  it("every story has a benign look-alike, an incident, documentation addresses and no em dash", () => {
    const em = String.fromCharCode(0x2014);
    for (const s of CLOUD_R7_AWS_STORIES) {
      expect(s.events.some(e => e.expected_verdict === "fp" && e.fp_explanation), s.id).toBe(true);
      expect(s.events.length, s.id).toBeGreaterThanOrEqual(10);
      expect(s.events.length, s.id).toBeLessThanOrEqual(18);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(new Set(s.events.map(e => e.id)).size, s.id).toBe(s.events.length);
      expect(JSON.stringify(s).includes(em), s.id).toBe(false);
      for (const ip of ips(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
      for (const e of s.events) {
        expect(e.incident_id, e.id).toBeTruthy();
        expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
        // No clock time in a description: the engine re-times the story, the text would not follow.
        expect(e.description, e.id).not.toMatch(/\b\d{1,2}:\d{2}\b/);
        if (e.mitre_technique) expect(!!techniqueById(e.mitre_technique), `${e.id} ${e.mitre_technique}`).toBe(true);
        if (e.expected_verdict === "fp") expect(e.mitre_technique, e.id).toBeUndefined();
      }
      for (const k of JSON.stringify(s).match(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g) ?? []) expect(k.endsWith("EXAMPLE"), `${s.id} ${k}`).toBe(true);
      // No telling name on a resource, a session or a user.
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious|pwn/i);
    }
  });

  it("the look-alike and the attack row of one operation have the same field shape", () => {
    const keys = (r: R, p = ""): string[] => Object.entries(r).flatMap(([k, v]) => v && typeof v === "object" ? keys(v as R, `${p}${k}.`) : [`${p}${k}`]);
    const pairs: [string, string][] = [[TEAM, "RunInstances"], [TEAM, "AssumeRole"], [SOLO, "CreatePolicyVersion"]];
    for (const [id, op] of pairs) {
      const rows = trail(id, "rocketstack").filter(r => r.eventName === op);
      expect(rows.length, `${id} ${op}`).toBe(2);
      const [x, y] = rows.map(r => new Set(keys({ requestParameters: r.requestParameters, responseElements: r.responseElements })));
      expect([...x].sort(), `${id} ${op} request and response`).toEqual([...y].sort());
      const [all1, all2] = rows.map(r => keys(r).length);
      expect(Math.abs(all1 - all2) / Math.max(all1, all2), `${id} ${op} whole record`).toBeLessThanOrEqual(0.3);
    }
  });

  for (const c of ["rocketstack", "globallogis", "quantumbank"]) {
    it(`team story on ${c}: the passed role, the instance and every minted key carry one value from row to row`, () => {
      const ct = trail(TEAM, c);
      const acct = ct[0].recipientAccountId;
      expect(new Set(ct.map(r => r.recipientAccountId)).size).toBe(1);
      const launches = ct.filter(r => r.eventName === "RunInstances");
      const assumes = ct.filter(r => r.eventName === "AssumeRole");
      expect(launches.map(r => r.userIdentity.accessKeyId)).toEqual([launches[0].userIdentity.accessKeyId, launches[0].userIdentity.accessKeyId]);
      launches.forEach((run, i) => {
        const item = run.responseElements.instancesSet.items[0];
        const profile = String(item.iamInstanceProfile.arn);
        expect(profile).toMatch(new RegExp(`^arn:aws:iam::${acct}:instance-profile/[\\w-]+$`));
        const role = profile.split("/").pop()!;
        // EC2 assumes the profile's role for exactly that instance, after the launch.
        const sts = assumes[i];
        expect(sts.userIdentity).toEqual({ type: "AWSService", invokedBy: "ec2.amazonaws.com" });
        expect(sts.requestParameters).toEqual({ roleArn: `arn:aws:iam::${acct}:role/${role}`, roleSessionName: item.instanceId });
        expect(Date.parse(sts.eventTime)).toBeGreaterThanOrEqual(Date.parse(run.eventTime));
        // The key that AssumeRole returned is the key the instance's session signs with, from then on.
        const key = sts.responseElements.credentials.accessKeyId;
        const used = ct.filter(r => r.userIdentity.accessKeyId === key);
        expect(used.length, `${role} session rows`).toBeGreaterThanOrEqual(1);
        for (const r of used) {
          expect(r.userIdentity.arn).toBe(`arn:aws:sts::${acct}:assumed-role/${role}/${item.instanceId}`);
          expect(r.userIdentity.sessionContext.sessionIssuer.arn).toBe(`arn:aws:iam::${acct}:role/${role}`);
          expect(r.userIdentity.sessionContext.ec2RoleDelivery).toBe("2.0");
          // The session exists from the moment EC2 assumed the role, never before the instance did.
          expect(r.userIdentity.sessionContext.attributes.creationDate).toBe(sts.eventTime);
          expect(Date.parse(r.eventTime)).toBeGreaterThan(Date.parse(sts.eventTime));
        }
      });
      // The instance's session grants the policy to the user that launched the instance; that user then ends the instance.
      const attach = ct.find(r => r.eventName === "AttachUserPolicy")!;
      const odd = launches[1];
      expect(attach.requestParameters).toEqual({ userName: odd.userIdentity.userName, policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" });
      expect(attach.userIdentity.arn.endsWith(`/${odd.responseElements.instancesSet.items[0].instanceId}`)).toBe(true);
      const term = ct.find(r => r.eventName === "TerminateInstances")!;
      expect(term.requestParameters.instancesSet.items[0].instanceId).toBe(odd.responseElements.instancesSet.items[0].instanceId);
      expect(term.userIdentity.accessKeyId).toBe(odd.userIdentity.accessKeyId);
      // The refused call comes before the grant, the call that needs the grant after it.
      const denied = ct.find(r => r.errorCode)!;
      const mint = ct.find(r => r.eventName === "CreateAccessKey")!;
      expect(denied.userIdentity.accessKeyId).toBe(mint.userIdentity.accessKeyId);
      expect(Date.parse(denied.eventTime)).toBeLessThan(Date.parse(attach.eventTime));
      expect(Date.parse(mint.eventTime)).toBeGreaterThan(Date.parse(attach.eventTime));
      const last = ct[ct.length - 1];
      expect(last.userIdentity.accessKeyId).toBe(mint.responseElements.accessKey.accessKeyId);
      expect(last.userIdentity.userName).toBe(mint.requestParameters.userName);
      // Each GuardDuty finding names a key, an address and an API the trail shows together in one row.
      const gds = guardDuty(TEAM, c);
      expect(gds.map(g => g.type)).toEqual(["Discovery:IAMUser/AnomalousBehavior", "PrivilegeEscalation:IAMUser/AnomalousBehavior"]);
      for (const g of gds) {
        const api = g.service.action.awsApiCallAction;
        const row = ct.find(r => r.eventName === api.api && r.userIdentity.accessKeyId === g.resource.accessKeyDetails.accessKeyId && r.sourceIPAddress === api.remoteIpDetails.ipAddressV4);
        expect(row, g.type).toBeTruthy();
        expect(Date.parse(g.createdAt)).toBeGreaterThan(Date.parse(row!.eventTime));
      }
    });
  }

  it("solo story: the policy version the key publishes is the default, and the user it then creates gets the key that is used last", () => {
    const ct = trail(SOLO, "rocketstack");
    const versions = ct.filter(r => r.eventName === "CreatePolicyVersion");
    expect(versions.map(r => r.responseElements.policyVersion)).toEqual([{ versionId: "v3", isDefaultVersion: true }, { versionId: "v4", isDefaultVersion: true }]);
    expect(versions.map(r => r.requestParameters.setAsDefault)).toEqual([true, true]);
    expect(new Set(versions.map(r => r.requestParameters.policyArn)).size).toBe(1);
    for (const v of versions) expect(() => JSON.parse(v.requestParameters.policyDocument)).not.toThrow();
    const [, wide] = versions;
    expect(JSON.parse(wide.requestParameters.policyDocument).Statement).toEqual([{ Effect: "Allow", Action: "*", Resource: "*" }]);
    const creates = ct.filter(r => r.eventName === "CreateUser");
    expect(creates.map(r => r.errorCode ?? null)).toEqual(["AccessDenied", null]);
    expect(Date.parse(creates[0].eventTime)).toBeLessThan(Date.parse(wide.eventTime));
    expect(Date.parse(creates[1].eventTime)).toBeGreaterThan(Date.parse(wide.eventTime));
    for (const r of [...creates, wide]) expect(r.userIdentity.accessKeyId).toBe(wide.userIdentity.accessKeyId);
    const mint = ct.find(r => r.eventName === "CreateAccessKey")!;
    expect(mint.requestParameters.userName).toBe(creates[1].requestParameters.userName);
    const last = ct[ct.length - 1];
    expect(last.userIdentity.accessKeyId).toBe(mint.responseElements.accessKey.accessKeyId);
    expect(last.userIdentity.userName).toBe(mint.requestParameters.userName);
    const [g] = guardDuty(SOLO, "rocketstack");
    expect(g.type).toBe("PrivilegeEscalation:IAMUser/AnomalousBehavior");
    expect(g.service.action.awsApiCallAction.api).toBe("CreatePolicyVersion");
    expect(g.resource.accessKeyDetails.accessKeyId).toBe(wide.userIdentity.accessKeyId);
  });
});

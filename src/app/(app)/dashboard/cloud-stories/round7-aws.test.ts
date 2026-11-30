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
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { isNonHumanAccount } from "@/lib/sim/nonHuman";
import type { TelemetryEvent } from "@/lib/sim/types";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { CLOUD_R7_AWS_STORIES } from "./round7-aws";

type R = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const FAMILIES = ["cloud-aws-iam-privesc", "cloud-aws-s3-public-exposure", "cloud-aws-trail-tamper", "cloud-aws-ec2-foothold"];
/** The authored office egress: both variants of a family may show the company's own office. */
const OFFICE = "192.0.2.150";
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
      const named = (evs: TelemetryEvent[]) => new Set((JSON.stringify(evs).match(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bi-[0-9a-f]{17}\b|\bCHG\d{7}\b|(?:user|role|policy|instance-profile)\/[\w.-]+/g) ?? []).filter(x => !x.startsWith("policy/AdministratorAccess") && x !== "role/aws-reserved"));
      const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
      expect(both(users(a.events), users(b.events)), fam).toEqual([]);
      expect(both(ips(a.events), ips(b.events)).filter(ip => ip !== OFFICE), fam).toEqual([]);
      expect(both(actors(a.events), actors(b.events)), fam).toEqual([]);
      expect(both(named(a.events), named(b.events)), fam).toEqual([]);
    }
  });

  it("every story has a benign look-alike, an incident, documentation addresses and no em dash", () => {
    const em = String.fromCharCode(0x2014);
    for (const s of CLOUD_R7_AWS_STORIES) {
      expect(s.events.some(e => e.expected_verdict === "fp" && e.fp_explanation), s.id).toBe(true);
      expect(s.events.length, s.id).toBeGreaterThanOrEqual(10);
      // The pass-role team story is the long one of the round: 16 look-alike rows (a whole image bake under its change, a
      // pipeline run under a second change that makes a key, attaches a managed policy and reads a secret, the key seen at
      // the office with the firewall's record of that moment) and 21 attack rows. QA 2026-11-30 added the second change,
      // the policy attachment, the two secret calls and the firewall record.
      expect(s.events.length, s.id).toBeLessThanOrEqual(s.id === TEAM ? 37 : 18);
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
      // No telling name on a resource, a session or a user (a GuardDuty finding type is the vendor's own enum and stays verbatim).
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor(?!:ec2)|exfil(?!tration:)|malicious|pwn/i);
    }
  });

  it("every operation that has a look-alike row and an attack row: one field shape and one severity", () => {
    const keys = (r: R, p = ""): string[] => Object.entries(r).flatMap(([k, v]) => v && typeof v === "object" && !(Array.isArray(v) && v.every(x => typeof x !== "object")) ? keys(v as R, `${p}${k}.`) : [`${p}${k}`]);
    // At least these pairs exist: an operation dropped from one side would otherwise pass unseen.
    const must: [string, string][] = [[TEAM, "RunInstances"], [TEAM, "AssumeRole"], [TEAM, "TerminateInstances"], [TEAM, "CreateAccessKey"], [TEAM, "GetRole"], [TEAM, "ListInstanceProfiles"],
      [TEAM, "AttachUserPolicy"], [TEAM, "ListSecrets"], [TEAM, "GetSecretValue"], [TEAM, "GetCallerIdentity"], [SOLO, "CreatePolicyVersion"],
      ["cloud-aws-s3-public-exposure-bucket-policy", "DeleteBucketPublicAccessBlock"], ["cloud-aws-s3-public-exposure-bucket-policy", "PutBucketPolicy"], ["cloud-aws-s3-public-exposure-bucket-policy", "GetObject"],
      ["cloud-aws-s3-public-exposure-acl", "PutBucketAcl"], ["cloud-aws-trail-tamper-selectors-stop", "PutEventSelectors"],
      ["cloud-aws-trail-tamper-delete", "DeleteTrail"], ["cloud-aws-ec2-foothold-run-command", "SendCommand"], ["cloud-aws-ec2-foothold-run-command", "GetSecretValue"],
      ["cloud-aws-ec2-foothold-instance-connect", "SendSSHPublicKey"]];
    const seen = new Set<string>();
    for (const s of CLOUD_R7_AWS_STORIES) {
      const out = render(s.id, "rocketstack").events.filter(e => e.vendor === "AWS CloudTrail");
      const recs = out.map(e => ({ e, r: nativeView(applyStack(e, "rocketstack", stackFor("rocketstack")), "rocketstack", stackFor("rocketstack"))!.log.record as R }));
      const side = (fp: boolean) => recs.filter(x => (x.e.expected_verdict === "fp") === fp);
      for (const op of new Set(side(false).map(x => x.r.eventName as string))) {
        const attack = side(false).filter(x => x.r.eventName === op), twin = side(true).filter(x => x.r.eventName === op);
        if (!twin.length) continue;
        seen.add(`${s.id} ${op}`);
        // One call, one severity, whoever makes it.
        expect([...new Set(attack.map(x => x.e.severity))].sort(), `${s.id} ${op} severity`).toEqual([...new Set(twin.map(x => x.e.severity))].sort());
        for (const x of attack) for (const y of twin) {
          // A refused call returns nothing and carries its error: it is compared with the answered call of the same pair only by severity.
          if (x.r.errorCode || y.r.errorCode) continue;
          // A list that is empty on one side (the data resources a selector names) has no members to compare.
          const shape = (r: R) => [...new Set(keys({ requestParameters: r.requestParameters, responseElements: r.responseElements }).filter(k => !k.includes("dataResources")))].sort();
          expect(shape(x.r), `${s.id} ${op} request and response`).toEqual(shape(y.r));
          const [n1, n2] = [keys(x.r).length, keys(y.r).length];
          expect(Math.abs(n1 - n2) / Math.max(n1, n2), `${s.id} ${op} whole record`).toBeLessThanOrEqual(0.3);
        }
      }
    }
    for (const [id, op] of must) expect(seen.has(`${id} ${op}`), `${id} ${op} has both sides`).toBe(true);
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
        // The profile the caller passed is in the request, and it is the one the instance came up with. User data is never recorded.
        expect(run.requestParameters.iamInstanceProfile).toEqual({ arn: profile });
        expect(run.requestParameters.userData).toBe("<sensitiveDataRemoved>");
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
      const attaches = ct.filter(r => r.eventName === "AttachUserPolicy");
      const attach = attaches.find(r => r.requestParameters.policyArn === "arn:aws:iam::aws:policy/AdministratorAccess")!;
      // The grant has a look-alike: the pipeline's role, from the same address, attaches a read-only AWS managed policy to
      // the user whose key it has just made, earlier, under a change request that names both.
      const granted = attaches.find(r => r !== attach)!;
      expect(attaches).toHaveLength(2);
      expect(granted.sourceIPAddress).toBe(attach.sourceIPAddress);
      expect(granted.userIdentity.type).toBe("AssumedRole");
      expect(granted.requestParameters.policyArn).toMatch(/^arn:aws:iam::aws:policy\/[A-Za-z0-9]+ReadOnly$/);
      expect(Date.parse(granted.eventTime)).toBeLessThan(Date.parse(attach.eventTime));
      const odd = launches[1];
      expect(attach.requestParameters).toEqual({ userName: odd.userIdentity.userName, policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" });
      expect(attach.userIdentity.arn.endsWith(`/${odd.responseElements.instancesSet.items[0].instanceId}`)).toBe(true);
      const term = ct.filter(r => r.eventName === "TerminateInstances")[1];
      expect(term.requestParameters.instancesSet.items[0].instanceId).toBe(odd.responseElements.instancesSet.items[0].instanceId);
      expect(term.userIdentity.accessKeyId).toBe(odd.userIdentity.accessKeyId);
      // The refused call comes before the grant, the call that needs the grant after it.
      const denied = ct.find(r => r.errorCode)!;
      const mint = ct.filter(r => r.eventName === "CreateAccessKey")[1];
      expect(denied.errorMessage).toBe(`User: ${denied.userIdentity.arn} is not authorized to perform: iam:${denied.eventName} because no identity-based policy allows the iam:${denied.eventName} action`);
      // The instance's session reaches IAM through the VPC's NAT address: the address earlier rows of the VPC's own workloads show,
      // the bake instance among them. No private address is printed inside a response.
      const nat = attach.sourceIPAddress;
      const before = ct.filter(r => r.sourceIPAddress === nat && Date.parse(r.eventTime) < Date.parse(odd.eventTime));
      expect(before.length).toBeGreaterThanOrEqual(3);
      expect(before.some(r => r.userIdentity.arn.endsWith(`/${launches[0].responseElements.instancesSet.items[0].instanceId}`))).toBe(true);
      expect(nat).toMatch(/^198\.51\.100\./);
      expect(JSON.stringify(ct.map(r => r.responseElements))).not.toMatch(/privateIpAddress/);
      // A key made in a look-alike row is used by a later row too.
      const rotated = ct.filter(r => r.eventName === "CreateAccessKey")[0];
      expect(granted.requestParameters.userName).toBe(rotated.requestParameters.userName);
      expect(granted.userIdentity.accessKeyId).toBe(rotated.userIdentity.accessKeyId);
      expect(ct.some(r => r.userIdentity.accessKeyId === rotated.responseElements.accessKey.accessKeyId && r.userIdentity.userName === rotated.requestParameters.userName)).toBe(true);
      expect(denied.userIdentity.accessKeyId).toBe(mint.userIdentity.accessKeyId);
      expect(Date.parse(denied.eventTime)).toBeLessThan(Date.parse(attach.eventTime));
      expect(Date.parse(mint.eventTime)).toBeGreaterThan(Date.parse(attach.eventTime));
      const last = ct[ct.length - 1];
      expect(last.userIdentity.accessKeyId).toBe(mint.responseElements.accessKey.accessKeyId);
      expect(last.userIdentity.userName).toBe(mint.requestParameters.userName);
      // Each GuardDuty finding names a key, an address and an API the trail shows together in one row.
      const gds = guardDuty(TEAM, c);
      expect(gds.map(g => g.type)).toEqual(["Discovery:IAMUser/AnomalousBehavior", "PrivilegeEscalation:IAMUser/AnomalousBehavior", "Persistence:IAMUser/AnomalousBehavior"]);
      expect(gds[2].service.action.awsApiCallAction.api).toBe("CreateAccessKey");
      expect(gds[2].severity).toBe(5);
      for (const g of gds) {
        const api = g.service.action.awsApiCallAction;
        const row = ct.find(r => r.eventName === api.api && r.userIdentity.accessKeyId === g.resource.accessKeyDetails.accessKeyId && r.sourceIPAddress === api.remoteIpDetails.ipAddressV4);
        expect(row, g.type).toBeTruthy();
        expect(Date.parse(g.createdAt)).toBeGreaterThan(Date.parse(row!.eventTime));
        // The finding names the principal as the trail does (the session, not only the role), dates the activity at the call,
        // and is created later. It places the caller's address and repeats the call's user agent.
        expect(g.resource.accessKeyDetails.principalId).toBe(row!.userIdentity.principalId);
        expect(Date.parse(g.service.eventFirstSeen)).toBe(Date.parse(row!.eventTime));
        expect(g.service.eventLastSeen).toBe(g.service.eventFirstSeen);
        expect(g.updatedAt).toBe(g.createdAt);
        expect(api.userAgent).toBe(row!.userAgent);
        expect(api.remoteIpDetails.country.countryName).toBeTruthy();
        expect(api.remoteIpDetails.organization.asnOrg).toBeTruthy();
        expect(g.service).not.toHaveProperty("evidence");
      }
      // The second finding is created after the instance is ended, and its caller address is Amazon's (the NAT gateway).
      expect(Date.parse(gds[1].createdAt)).toBeGreaterThan(Date.parse(term.eventTime));
      expect(gds[1].service.action.awsApiCallAction.remoteIpDetails.organization.asnOrg).toBe("AMAZON-02");
      // QA 2026-11-29. The intruder's address is placed abroad on a hosting network, never on the head office's country
      // and carrier, and the two findings about it agree.
      const outside = [gds[0], gds[2]].map(g => g.service.action.awsApiCallAction.remoteIpDetails);
      const hq = { rocketstack: "Israel", globallogis: "Germany", quantumbank: "Switzerland" }[c];
      for (const d of outside) expect(d.country.countryName, "intruder's place").not.toBe(hq);
      expect(outside[1]).toEqual(outside[0]);
      expect(outside[0].organization.asnOrg).not.toBe("AMAZON-02");
      // The bake registers its image from the builder instance before it ends it.
      const image = ct.find(r => r.eventName === "CreateImage")!;
      const bakeId = launches[0].responseElements.instancesSet.items[0].instanceId;
      expect(image.requestParameters.instanceId).toBe(bakeId);
      expect(image.responseElements.imageId).toMatch(/^ami-[0-9a-f]{17}$/);
      expect(Date.parse(image.eventTime)).toBeGreaterThan(Date.parse(launches[0].eventTime));
      expect(Date.parse(image.eventTime)).toBeLessThan(Date.parse(ct.filter(r => r.eventName === "TerminateInstances")[0].eventTime));
      // The launched instance's session speaks from a private address first, and only then reaches IAM through the NAT address.
      const session = ct.filter(r => r.userIdentity.accessKeyId === attach.userIdentity.accessKeyId);
      expect(session.map(r => r.eventName)).toEqual(["GetCallerIdentity", "AttachUserPolicy"]);
      expect(session[0].sourceIPAddress).toMatch(/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/);
      // The key asks what is attached to its own user: refused before the grant, answered after it.
      const asks = ct.filter(r => r.eventName === "ListAttachedUserPolicies");
      expect(asks.map(r => r.errorCode ?? "ok")).toEqual(["AccessDenied", "ok"]);
      expect(Date.parse(asks[0].eventTime)).toBeLessThan(Date.parse(attach.eventTime));
      expect(Date.parse(asks[1].eventTime)).toBeGreaterThan(Date.parse(attach.eventTime));
      // What the planted key does: it lists the secrets and reads two, all from one address that no earlier row shows.
      const planted = ct.filter(r => r.userIdentity.accessKeyId === mint.responseElements.accessKey.accessKeyId);
      expect(planted.map(r => r.eventName)).toEqual(["GetCallerIdentity", "ListSecrets", "GetSecretValue", "GetSecretValue"]);
      expect(new Set(planted.map(r => r.sourceIPAddress)).size).toBe(1);
      expect(new Set(planted.slice(2).map(r => r.requestParameters.secretId)).size).toBe(2);
      // The build key is seen once outside the build runner before the intruder has it: from the company's office.
      const first = ct.find(r => r.sourceIPAddress === launches[1].sourceIPAddress)!;
      const early = ct.filter(r => r.userIdentity.accessKeyId === launches[0].userIdentity.accessKeyId && Date.parse(r.eventTime) < Date.parse(first.eventTime)
        && !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(r.sourceIPAddress));
      expect(early.map(r => r.eventName)).toEqual(["GetCallerIdentity"]);
      // The secret the sync job reads under its own key is one of the two the planted key reads later.
      const benignRead = ct.find(r => r.eventName === "GetSecretValue" && r.userIdentity.accessKeyId === rotated.responseElements.accessKey.accessKeyId)!;
      expect(planted.slice(2).map(r => r.requestParameters.secretId)).toContain(benignRead.requestParameters.secretId);
      expect(Date.parse(benignRead.eventTime)).toBeLessThan(Date.parse(first.eventTime));
      // One call, one severity, whoever makes it; and a workload's rows name the workload.
      const out = render(TEAM, c).events;
      // The office use of the build key has one more record: the office firewall's, a moment earlier, naming a desk and
      // its user, to the STS endpoint of the Region the CloudTrail record of the call is in.
      const fw = out.filter(e => e.source === "firewall");
      expect(fw).toHaveLength(1);
      const hint = early[0];
      const fwView = nativeView(applyStack(fw[0], c, stackFor(c)), c, stackFor(c))!;
      expect(validateNative(fwView.log, NATIVE_SOURCES[fwView.log.sourceId]!.schema)).toEqual([]);
      expect(JSON.stringify(fwView.log.record)).toContain(hint.tlsDetails.clientProvidedHostHeader);
      expect(hint.tlsDetails.clientProvidedHostHeader).toBe(`sts.${hint.awsRegion}.amazonaws.com`);
      expect(fw[0].hostname).toBeTruthy();
      expect(fw[0].src_ip).toMatch(/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/);
      expect(Date.parse(hint.eventTime) - Date.parse(fw[0].ts)).toBeGreaterThanOrEqual(0);
      expect(Date.parse(hint.eventTime) - Date.parse(fw[0].ts)).toBeLessThan(10_000);
      // The desk's user is the engineer who raised both changes, and no ticket says which address the build VPC leaves from.
      const tickets = out.filter(e => e.vendor === "ServiceNow ITSM");
      expect(tickets).toHaveLength(2);
      for (const t of tickets) {
        expect(String((t.raw ?? {})["servicenow.requested_by"])).toBe(fw[0].user_email);
        expect(JSON.stringify(t.raw)).not.toContain(nat);
        expect(JSON.stringify(t.raw)).not.toMatch(/NAT|Elastic IP/);
      }
      expect(new Set(out.filter(e => (e.raw ?? {})["aws.cloudtrail.eventName"] === "GetCallerIdentity").map(e => e.severity)).size).toBe(1);
      for (const e of out) if ((e.raw ?? {})["aws.cloudtrail.userIdentity.type"] === "IAMUser") expect(e.user_email, e.id).toMatch(/^[a-z-]+@/);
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

  const AWS = ["rocketstack", "globallogis", "quantumbank"];
  const HOME: Record<string, string> = { rocketstack: "us-east-1", globallogis: "eu-central-1", quantumbank: "eu-central-2" };
  const GLOBAL = new Set(["iam.amazonaws.com"]);

  it("every record is in the company's home region, IAM in us-east-1, and GuardDuty findings in the home region", () => {
    for (const s of CLOUD_R7_AWS_STORIES) for (const c of AWS) {
      for (const r of trail(s.id, c)) expect(r.awsRegion, `${s.id} ${c} ${r.eventName}`).toBe(GLOBAL.has(r.eventSource) ? "us-east-1" : HOME[c]);
      for (const g of guardDuty(s.id, c)) expect(g.region, `${s.id} ${c} ${g.type}`).toBe(HOME[c]);
    }
  });

  for (const c of AWS) {
    it(`S3 exposure on ${c}: the bucket that is opened is the bucket that is read, without credentials, after the policy`, () => {
      for (const [id, grant] of [["cloud-aws-s3-public-exposure-bucket-policy", "PutBucketPolicy"], ["cloud-aws-s3-public-exposure-acl", "PutBucketAcl"]] as const) {
        const ct = trail(id, c);
        const opened = ct.filter(r => r.eventName === grant).pop()!;
        const unblocked = ct.filter(r => r.eventName === "DeleteBucketPublicAccessBlock").pop()!;
        const bucket = opened.requestParameters.bucketName;
        expect(unblocked.requestParameters).toMatchObject({ bucketName: bucket, publicAccessBlock: "" });
        expect(unblocked.userIdentity.accessKeyId).toBe(opened.userIdentity.accessKeyId);
        expect(Date.parse(unblocked.eventTime)).toBeLessThan(Date.parse(opened.eventTime));
        if (grant === "PutBucketPolicy") {
          expect(opened.requestParameters.policy).toBe("");
          expect(opened.requestParameters.bucketPolicy.Statement[0]).toMatchObject({ Effect: "Allow", Principal: "*" });
          expect(opened.requestParameters.bucketPolicy.Statement[0].Resource).toContain(`arn:aws:s3:::${bucket}/*`);
        } else expect(opened.requestParameters).toMatchObject({ acl: "", "x-amz-acl": "public-read" });
        // Reads from outside: data events, no credentials, the opened bucket, after it was opened.
        const reads = ct.filter(r => r.eventCategory === "Data" && r.requestParameters.bucketName === bucket);
        if (grant === "PutBucketPolicy") expect(ct.filter(r => r.eventCategory === "Data" && r.requestParameters.bucketName !== bucket).map(r => r.eventName)).toEqual(["GetObject"]);
        expect(reads.length, id).toBeGreaterThanOrEqual(4);
        for (const r of reads) {
          expect(r.managementEvent).toBe(false);
          expect(r.userIdentity.accountId).toBe("anonymous");
          expect(r.userIdentity.accessKeyId).toBeUndefined();
          // An unsigned request carries no signature metadata.
          expect(r.additionalEventData?.SignatureVersion).toBeUndefined();
          expect(r.additionalEventData?.AuthenticationMethod).toBeUndefined();
          expect(r.requestParameters.bucketName).toBe(bucket);
          expect(Date.parse(r.eventTime)).toBeGreaterThan(Date.parse(opened.eventTime));
          expect(r.sourceIPAddress).not.toBe(opened.sourceIPAddress);
        }
        expect(reads.filter(r => r.eventName === "GetObject").every(r => r.additionalEventData.bytesTransferredOut > 0)).toBe(true);
        // Both findings name the bucket and the key that changed it.
        const gds = guardDuty(id, c);
        expect(gds.map(g => g.type)).toEqual(["Policy:S3/BucketBlockPublicAccessDisabled", "Policy:S3/BucketAnonymousAccessGranted"]);
        for (const g of gds) {
          expect(g.resource.resourceType).toBe("S3Bucket");
          expect(g.resource.s3BucketDetails[0].name).toBe(bucket);
          expect(g.resource.accessKeyDetails.accessKeyId).toBe(opened.userIdentity.accessKeyId);
        }
        expect(gds.map(g => g.severity)).toEqual([2, 8]);
      }
    });

    it(`trail tampering on ${c}: the tampering call is the trail's last record, and only GuardDuty speaks after it`, () => {
      for (const [id, last] of [["cloud-aws-trail-tamper-selectors-stop", "StopLogging"], ["cloud-aws-trail-tamper-delete", "DeleteTrail"]] as const) {
        const ct = trail(id, c);
        const end = ct[ct.length - 1];
        expect(end.eventName, id).toBe(last);
        expect(end.eventSource).toBe("cloudtrail.amazonaws.com");
        const gds = guardDuty(id, c);
        expect(gds[0].type).toBe("Stealth:IAMUser/CloudTrailLoggingDisabled");
        expect(gds[0].service.action.awsApiCallAction.api).toBe(last);
        expect(gds.length, id).toBeGreaterThanOrEqual(2);
        for (const g of gds) {
          expect(Date.parse(g.createdAt)).toBeGreaterThan(Date.parse(end.eventTime));
          expect(g.resource.accessKeyDetails.accessKeyId).toBe(end.userIdentity.accessKeyId);
        }
      }
      // The team variant: the selectors are narrowed first; a read call is in the trail before, none after.
      const ct = trail("cloud-aws-trail-tamper-selectors-stop", c);
      const puts = ct.filter(r => r.eventName === "PutEventSelectors");
      expect(puts.map(r => r.requestParameters.eventSelectors[0].readWriteType)).toEqual(["All", "WriteOnly"]);
      expect(puts.map(r => r.requestParameters.eventSelectors[0].includeManagementEvents)).toEqual([true, true]);
      expect(puts[1].requestParameters.eventSelectors[0].dataResources).toEqual([]);
      expect(puts[1].responseElements.eventSelectors).toEqual(puts[1].requestParameters.eventSelectors);
      const after = ct.filter(r => Date.parse(r.eventTime) > Date.parse(puts[1].eventTime));
      expect(after.map(r => r.eventName)).toEqual(["StopLogging"]);
      expect(after.every(r => r.readOnly === false)).toBe(true);
      expect(new Set(ct.filter(r => r.requestParameters?.trailName || r.requestParameters?.name).map(r => r.requestParameters.trailName ?? r.requestParameters.name)).size).toBe(1);
    });

    it(`EC2 foothold on ${c}: the instance that is reached is the instance whose role session then reads secrets`, () => {
      {
        const ct = trail("cloud-aws-ec2-foothold-run-command", c);
        const [patch, shell] = ct.filter(r => r.eventName === "SendCommand");
        expect(patch.requestParameters.documentName).toBe("AWS-RunPatchBaseline");
        expect(shell.requestParameters).toMatchObject({ documentName: "AWS-RunShellScript", parameters: "HIDDEN_DUE_TO_SECURITY_REASONS" });
        const [target] = shell.requestParameters.instanceIds;
        expect(shell.requestParameters.instanceIds).toHaveLength(1);
        expect(patch.requestParameters.instanceIds).toContain(target);
        const poll = ct.find(r => r.eventName === "GetCommandInvocation")!;
        expect(poll.requestParameters).toEqual({ commandId: shell.responseElements.command.commandId, instanceId: target });
        const ofInstance = ct.filter(r => r.userIdentity.type === "AssumedRole" && String(r.userIdentity.arn).endsWith(`/${target}`));
        // Before the command the instance's role reads one secret, with the application's SDK: the look-alike.
        const usual = ofInstance.filter(r => Date.parse(r.eventTime) < Date.parse(shell.eventTime));
        expect(usual.map(r => r.eventName)).toEqual(["GetSecretValue"]);
        expect(usual[0].userAgent).toMatch(/^Boto3\//);
        const session = ofInstance.filter(r => !usual.includes(r));
        expect(session.filter(r => r.eventName === "GetSecretValue").map(r => r.requestParameters.secretId)).toContain(usual[0].requestParameters.secretId);
        expect(session.length).toBeGreaterThanOrEqual(3);
        for (const r of session) {
          expect(r.userIdentity.accessKeyId).not.toBe(usual[0].userIdentity.accessKeyId);
          expect(Date.parse(r.eventTime)).toBeGreaterThan(Date.parse(shell.eventTime));
          expect(r.userIdentity.sessionContext.ec2RoleDelivery).toBe("2.0");
          expect(r.sourceIPAddress).not.toBe(shell.sourceIPAddress);
        }
        expect(new Set(session.map(r => r.userIdentity.accessKeyId)).size).toBe(1);
        const gds = guardDuty("cloud-aws-ec2-foothold-run-command", c);
        expect(gds.map(g => g.type)).toEqual(["Backdoor:EC2/C&CActivity.B", "CredentialAccess:IAMUser/AnomalousBehavior"]);
        expect(gds[0].resource.instanceDetails.instanceId).toBe(target);
        expect(gds[0].service.action.networkConnectionAction.remotePortDetails.port).toBe(443);
        expect(gds[1].resource.accessKeyDetails.accessKeyId).toBe(session[0].userIdentity.accessKeyId);
      }
      {
        const ct = trail("cloud-aws-ec2-foothold-instance-connect", c);
        const [own, pushed] = ct.filter(r => r.eventName === "SendSSHPublicKey");
        expect(own.requestParameters.instanceId).toBe(pushed.requestParameters.instanceId);
        expect(own.requestParameters.sSHPublicKey).not.toBe(pushed.requestParameters.sSHPublicKey);
        expect(pushed.responseElements).toMatchObject({ success: true });
        const open = ct.find(r => r.eventName === "AuthorizeSecurityGroupIngress")!;
        expect(open.requestParameters.ipPermissions.items[0]).toMatchObject({ fromPort: 22, toPort: 22, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] } });
        expect(open.userIdentity.accessKeyId).toBe(pushed.userIdentity.accessKeyId);
        expect(Date.parse(open.eventTime)).toBeLessThan(Date.parse(pushed.eventTime));
        const session = ct.filter(r => r.userIdentity.type === "AssumedRole" && String(r.userIdentity.arn).endsWith(`/${pushed.requestParameters.instanceId}`));
        expect(session.length).toBeGreaterThanOrEqual(3);
        for (const r of session) expect(Date.parse(r.eventTime)).toBeGreaterThan(Date.parse(pushed.eventTime));
      }
    });
  }

  it("team feed: one ServiceNow row per change, a change request, and it is part of the look-alike", () => {
    for (const s of CLOUD_R7_AWS_STORIES.filter(x => x.mode === "team")) {
      const diff = s.complexity === "foundation" ? "easy" : s.complexity === "core" ? "medium" : "hard";
      const tl = buildTeamTimeline("rocketstack", diff, `r7-tickets-${s.id}`, s.id);
      const own = s.events.filter(e => e.vendor === "ServiceNow ITSM");
      // The pass-role story has two approved changes (the bake, the key rotation); every other story has one.
      expect(own.length, s.id).toBe(s.id === TEAM ? 2 : 1);
      for (const t of own) {
        const number = String((t.raw ?? {})["servicenow.number"]);
        const rows = tl.filter(e => String(((e.body as R).raw ?? {})["servicenow.number"]) === number);
        expect(rows.map(e => ((e.body as R).raw ?? {})["servicenow.table"]), `${s.id} ${number}`).toEqual(["change_request"]);
        expect(t.expected_verdict, s.id).toBe("fp");
      }
      // No look-alike explanation cites a change number: the feed would turn it into a second ticket row.
      for (const e of s.events) expect(e.fp_explanation ?? "", e.id).not.toMatch(/\bCHG\d+/);
    }
  }, 300_000);
  it("team feed: the office session and the call it carried are one moment, on a laptop with one owner", () => {
    for (const c of CLOUD_R7_AWS_STORIES.find(x => x.id === TEAM)!.companies) for (const seed of ["r7-leak-a", "r7-leak-b", "r7-leak-c"]) {
      const feed = buildTeamTimeline(c, "hard", seed, TEAM).filter(e => e.channel === "feed");
      const at = (id: string) => feed.findIndex(e => String((e.answer as R)?.original_id ?? "").replace(/__\d+$/, "") === id);
      const s = at("r7pa36"), k = at("r7pa24");
      const session = feed[s].body as R, call = feed[k].body as R;
      // Adjacent, the session first, and the call within seconds of it (the feed's own gap is about ten).
      expect(k, `${c} ${seed}`).toBe(s + 1);
      const gap = Date.parse(call.ts) - Date.parse(session.ts);
      expect(gap > 0 && gap <= 3_000, `${c} ${seed}: ${gap} ms`).toBe(true);
      // What ties them: the endpoint the session went to is the host header of the call, and the times agree inside the records.
      const record = nativeView(call as TelemetryEvent, c, stackFor(c))!.log.record as R;
      expect(record.tlsDetails.clientProvidedHostHeader, `${c} ${seed}`).toBe(session.network.domain);
      expect(Date.parse(record.eventTime), `${c} ${seed}`).toBe(Math.floor(Date.parse(call.ts) / 1000) * 1000);
      // The laptop is the IT seat's own, and nobody else is on it in this shift; its owner is at no colleague's desk.
      const seat = COMPANY_ASSETS[c].seats!.it![0], owner = `${seat.user}@${COMPANY_ASSETS[c].domain}`;
      expect([session.hostname, session.user_email], `${c} ${seed}`).toEqual([seat.host, owner]);
      const people = new Map<string, Set<string>>();
      for (const e of feed) {
        const b = e.body as R;
        if (b.hostname && b.user_email && !isNonHumanAccount(b.user_email)) (people.get(b.hostname) ?? people.set(b.hostname, new Set()).get(b.hostname)!).add(b.user_email);
      }
      expect([...(people.get(seat.host) ?? [])], `${c} ${seed}`).toEqual([owner]);
      const elsewhere = [...people].filter(([h, u]) => h !== seat.host && u.has(owner) && !/^(SRV|DC|prod)/i.test(h)).map(([h]) => h);
      expect(elsewhere, `${c} ${seed}: ${owner} is also at`).toEqual([]);
    }
  }, 600_000);

  it("the key rotation's change covers what the new key is then seen doing", () => {
    const events = story(TEAM).events;
    const plan = String(events.find(e => e.id === "r7pa32")!.raw!["servicenow.description"]);
    const twins = events.filter(e => ["r7pa20", "r7pa33", "r7pa34"].includes(e.id));
    expect(twins.map(e => e.raw!["aws.cloudtrail.eventName"])).toEqual(["GetCallerIdentity", "ListSecrets", "GetSecretValue"]);
    // The user, where it runs, and the secret the read names, in the planner's own words.
    expect(plan).toContain(String(twins[0].raw!["aws.cloudtrail.userIdentity.userName"]));
    expect(plan).toContain("on the build runner with the new key");
    expect(plan).toContain(String(twins[2].raw!["aws.cloudtrail.requestParameters.secretId"]));
    // A plan, not a verdict.
    expect(plan).not.toMatch(/benign|legitimate|expected|normal|safe|not an? (attack|incident)|false positive/i);
  });
});

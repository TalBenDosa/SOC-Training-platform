import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { SOLO_R8_CLOUD_AI } from "./cloud-ai";
import type { TelemetryEvent } from "@/lib/sim/types";

const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) =>
  instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r8ca-${id}-${c}` }).events;
const raw = (e: TelemetryEvent, k: string) => String((e.raw ?? {})[k] ?? "");
const DOC = /^(192\.0\.2|198\.51\.100|203\.0\.113)\./;
const isPrivate = (ip?: string) => !!ip && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);

describe("solo round 8 cloud + AI", () => {
  it("both stories are registered as solo (never teamOnly) under their fixed ids", () => {
    expect(SOLO_R8_CLOUD_AI.map(s => s.id).sort()).toEqual(["ai-helpdesk-agent-tap-reset", "cloud-aws-console-guess-admin"]);
    for (const s of SOLO_R8_CLOUD_AI) {
      expect(s.mode).toBe("solo");
      expect(s.complexity).toBe("advanced");
      const reg = story(s.id);
      expect(reg, s.id).toBeTruthy();
      expect(!!reg.teamOnly, s.id).toBe(false);
    }
  });

  it("every row renders natively with no validateNative violations on every listed company", () => {
    for (const s of SOLO_R8_CLOUD_AI) for (const c of s.companies) {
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

  it("each story has a benign look-alike and a documented incident id, with sane descriptions and no telling names", () => {
    for (const s of SOLO_R8_CLOUD_AI) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|malicious/i);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
      for (const e of s.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
      const ts = s.events.map(e => Date.parse(e.ts));
      expect([...ts].sort((a, b) => a - b), s.id).toEqual(ts);
    }
  });

  // ── cloud-aws-console-guess-admin invariants ──
  it("AWS: console login failures precede the success from the same address, MFAUsed No throughout", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "cloud-aws-console-guess-admin")!.events;
    const logins = evs.filter(e => raw(e, "aws.cloudtrail.eventName") === "ConsoleLogin" && e.expected_verdict !== "fp" && !e.is_baseline);
    const fails = logins.filter(e => raw(e, "event.outcome") === "failure");
    const success = logins.filter(e => raw(e, "event.outcome") !== "failure");
    expect(fails.length).toBeGreaterThanOrEqual(3);
    expect(success.length).toBe(1);
    const addr = new Set(logins.map(e => e.src_ip));
    expect(addr.size, "all attack console logins from one address").toBe(1);
    expect(Math.max(...fails.map(e => Date.parse(e.ts)))).toBeLessThan(Date.parse(success[0].ts));
    for (const e of logins) expect(raw(e, "aws.cloudtrail.additionalEventData.MFAUsed")).toBe("No");
  });

  it("AWS: privilege escalation (AttachUserPolicy AdministratorAccess) precedes the backdoor user, and the minted key is used after it is created", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "cloud-aws-console-guess-admin")!.events;
    const name = (e: TelemetryEvent) => raw(e, "aws.cloudtrail.eventName");
    const privesc = evs.find(e => name(e) === "AttachUserPolicy" && raw(e, "aws.cloudtrail.requestParameters.policyArn").endsWith("AdministratorAccess"))!;
    const createUser = evs.find(e => name(e) === "CreateUser" && e.expected_verdict !== "fp")!;
    expect(Date.parse(privesc.ts)).toBeLessThan(Date.parse(createUser.ts));
    // the key minted in the attacker's own CreateAccessKey is the one later rows carry
    const mint = evs.find(e => name(e) === "CreateAccessKey" && raw(e, "aws.cloudtrail.requestParameters.userName") === "reporting-legacy")!;
    const minted = raw(mint, "aws.cloudtrail.responseElements.accessKey.accessKeyId");
    expect(minted).toMatch(/^AKIA[A-Z0-9]{9}EXAMPLE$/);
    const users = evs.filter(e => raw(e, "aws.cloudtrail.userIdentity.accessKeyId") === minted);
    expect(users.length, "minted key used by later rows").toBeGreaterThanOrEqual(1);
    for (const e of users) expect(Date.parse(e.ts)).toBeGreaterThan(Date.parse(mint.ts));
  });

  it("AWS: the benign look-alikes are marked fp (a Terraform CreateUser and an MFA console login)", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "cloud-aws-console-guess-admin")!.events;
    const fpCreateUser = evs.find(e => raw(e, "aws.cloudtrail.eventName") === "CreateUser" && e.expected_verdict === "fp");
    const fpMfaLogin = evs.find(e => raw(e, "aws.cloudtrail.eventName") === "ConsoleLogin" && raw(e, "aws.cloudtrail.additionalEventData.MFAUsed") === "Yes" && e.expected_verdict === "fp");
    expect(fpCreateUser, "benign Terraform CreateUser").toBeTruthy();
    expect(fpMfaLogin, "benign MFA console login").toBeTruthy();
  });

  // ── ai-helpdesk-agent-tap-reset invariants ──
  it("AI: the agent's service principal issues the TAP before the admin signs in with it from the outside address", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "ai-helpdesk-agent-tap-reset")!.events;
    const op = (e: TelemetryEvent) => raw(e, "azure.auditlogs.operationName");
    const tapByAgent = evs.find(e => op(e) === "Admin registered security info"
      && raw(e, "azure.auditlogs.properties.initiatedBy.app.displayName") === "svc-helpdesk-agent"
      && e.expected_verdict !== "fp")!;
    expect(tapByAgent, "agent-issued TAP").toBeTruthy();
    expect(raw(tapByAgent, "azure.auditlogs.properties.resultReason")).toMatch(/temporary access pass/i);
    // the admin's TAP sign-in: a Temporary Access Pass authentication step, from the attacker address
    const tapSignIn = evs.find(e => raw(e, "azure.signinlogs.category") === "SignInLogs" && e.expected_verdict !== "fp"
      && JSON.stringify((e.raw ?? {})["azure.signinlogs.properties.authenticationDetails"] ?? "").includes("Temporary Access Pass"))!;
    expect(tapSignIn, "admin TAP sign-in").toBeTruthy();
    const atk = tapSignIn.src_ip;
    expect(atk && !isPrivate(atk) && DOC.test(atk)).toBe(true);
    expect(Date.parse(tapByAgent.ts)).toBeLessThan(Date.parse(tapSignIn.ts));
    expect(tapByAgent.src_ip, "an app-issued TAP has no caller address").toBeFalsy();
  });

  it("AI: the admin adds an application credential after the TAP sign-in, and that credential key is reused by a service-principal sign-in", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "ai-helpdesk-agent-tap-reset")!.events;
    const credAdd = evs.find(e => raw(e, "azure.auditlogs.operationName") === "Add service principal credentials" && e.expected_verdict !== "fp")!;
    const spSignIn = evs.find(e => raw(e, "azure.signinlogs.category") === "ServicePrincipalSignInLogs")!;
    expect(credAdd && spSignIn).toBeTruthy();
    const keyId = /KeyIdentifier=([0-9a-f-]{36})/i.exec(raw(credAdd, "data.office365.ModifiedProperties"))?.[1];
    expect(keyId, "credential key id in the audit").toBeTruthy();
    expect(raw(spSignIn, "azure.signinlogs.service_principal_credential_key_id")).toBe(keyId);
    expect(Date.parse(credAdd.ts)).toBeLessThan(Date.parse(spSignIn.ts));
  });

  it("AI: the benign look-alikes are marked fp (an approved onboarding TAP by the agent and a human admin's TAP)", () => {
    const evs = SOLO_R8_CLOUD_AI.find(s => s.id === "ai-helpdesk-agent-tap-reset")!.events;
    const op = (e: TelemetryEvent) => raw(e, "azure.auditlogs.operationName");
    const fpAgentTap = evs.find(e => op(e) === "Admin registered security info" && raw(e, "azure.auditlogs.properties.initiatedBy.app.displayName") === "svc-helpdesk-agent" && e.expected_verdict === "fp");
    const fpHumanTap = evs.find(e => op(e) === "Admin registered security info" && raw(e, "azure.auditlogs.properties.initiatedBy.user.userPrincipalName") && e.expected_verdict === "fp");
    expect(fpAgentTap, "benign onboarding TAP by the agent").toBeTruthy();
    expect(fpHumanTap, "benign human-issued TAP").toBeTruthy();
  });

  it("outside addresses are documentation ranges only, on both stories, for every listed company", () => {
    for (const s of SOLO_R8_CLOUD_AI) for (const c of s.companies) {
      for (const e of render(s.id, c)) {
        for (const ip of [e.src_ip, e.dst_ip]) if (ip && !isPrivate(ip) && !/amazonaws\.com$/.test(ip)) expect(DOC.test(ip), `${s.id}@${c} ${e.id} ${ip}`).toBe(true);
      }
    }
  });
});

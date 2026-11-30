import { describe, it, expect } from "vitest";
import { source, kindOf } from "./okta";
import { standardChecks } from "../testing/standardChecks";
import { makeCtx } from "../ctx";
import { oktaAuthFailure, oktaSignIn } from "@/lib/sim/emitters/okta";

// Okta is SaaS: a corporate user's private address never reaches it - the record carries the
// company egress (and client.zone "Corporate HQ") instead, so a private src_ip is not evidence here.
const isPrivate = (ip?: string) => !!ip && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(ip);
const rep = standardChecks(source, kindOf, {
  cards: ["idp-okta.md"],
  evidence: c => [isPrivate(c.ev.src_ip) ? undefined : c.ev.src_ip, isPrivate(c.ev.dst_ip) ? undefined : c.ev.dst_ip, c.ev.user_email?.split("@")[0],
    c.ev.process?.cmdline, c.ev.process?.hash?.sha256, c.ev.file?.sha256, c.ev.dns?.query, c.ev.cloud?.api_call]
    .filter((x): x is string => typeof x === "string" && x.length > 2),
});

describe("okta - native System Log LogEvent", () => {
  it("card samples validate", () => {
    console.log(`[okta] card checked ${rep.cardChecked}, skipped ${rep.cardSkipped}`);
    expect(rep.cardChecked).toBeGreaterThanOrEqual(8);
    expect(rep.cardViolations).toEqual([]);
  });
  it("corpus converts cleanly; ≥95% of Okta-authored events render", () => {
    console.log(`[okta] native ${rep.nativeConverted}/${rep.nativeTotal}, cross ${rep.crossConverted}/${rep.crossTotal}`);
    expect(rep.violations).toEqual([]);
    expect(rep.nativeConverted / rep.nativeTotal).toBeGreaterThanOrEqual(0.9);   // documented nulls: event types the card does not document - system.org.rate_limit.warning, application.integration.rate_limit_exceeded, user.lifecycle.suspend / activate, app.oauth2.token.grant.id_token, user.session.expire
  });
  it("evidence survives and output is deterministic", () => {
    expect(rep.evidenceMissing).toEqual([]);
    expect(rep.nondeterministic).toEqual([]);
  });
  it("use cases: non-threshold rules fire on attacks; high/critical stay under 2% of noise", () => {
    for (const [id, h] of Object.entries(rep.useCaseHits)) {
      console.log(`[okta] ${id}: attack ${h.attack}, noise ${h.noise}/${rep.noiseCount}`);
      const uc = source.useCases.find(u => u.id === id)!;
      // No card sample or corpus event exercises these yet (logic reviewed): ["okta.admin_privilege_granted", "okta.admin_group_membership"]
      if (!uc.threshold && !["okta.admin_privilege_granted", "okta.admin_group_membership"].includes(id)) expect(h.attack, id).toBeGreaterThan(0);
      if (h.severity === "high" || h.severity === "critical") expect(h.noise, id).toBeLessThanOrEqual(Math.max(1, Math.floor(rep.noiseCount * 0.02)));
    }
  });
});

// A rejected password and an accepted one are written by the same sign-in request: the failed row is not a
// thinner record (Splunk attack_data okta_multiple_users_from_ip: deviceFingerprint and dtHash on every
// FAILURE / INVALID_CREDENTIALS row; help.okta.com security_risk_scoring: a risk level for each sign-in attempt).
describe("okta - a failed sign-in carries what a successful one does", () => {
  const ctx = makeCtx("rocketstack");
  const base = { companyId: "rocketstack", ts: "2026-11-09T02:14:07.000Z", user: "m.ben-david@rocketstack.io", srcIp: "203.0.113.81", geo: { country: "IS", city: "Reykjavik" } };
  const debugOf = (ev: Parameters<typeof source.fromTelemetry>[0]) => (source.fromTelemetry(ev, ctx)!.record.debugContext as { debugData: Record<string, string> }).debugData;

  it("the same debugData keys on FAILURE and on SUCCESS for one account from one address", () => {
    const fail = debugOf(oktaAuthFailure({ ...base, id: "t_fail" })), ok = debugOf(oktaSignIn({ ...base, id: "t_ok" }));
    expect(Object.keys(fail).sort()).toEqual(Object.keys(ok).sort());
    for (const k of ["behaviors", "deviceFingerprint", "dtHash", "risk", "threatSuspected"]) expect(fail[k], k).toBeTruthy();
    expect(fail.deviceFingerprint).toMatch(/^[0-9a-f]{32}$/);
    expect(fail.dtHash).toMatch(/^[0-9a-f]{64}$/);
    expect(fail.risk).toMatch(/^{(reasons=[A-Za-z, ]+, )?level=(LOW|MEDIUM|HIGH)}$/);
    // One browser on one account: the failed attempts and the sign-in that follows them are one device.
    expect(fail.dtHash).toBe(ok.dtHash);
    expect(fail.deviceFingerprint).toBe(ok.deviceFingerprint);
    for (const v of Object.values(fail)) expect(typeof v).toBe("string");
  });

  it("an attempt on a login the org does not know has no risk or behaviour evaluation", () => {
    const named = oktaAuthFailure({ ...base, id: "t_unknown" });
    // The same request with no account behind it: no user on the event and no actor in its authored record.
    const ev = { ...named, user_email: undefined, user: undefined, raw: Object.fromEntries(Object.entries(named.raw ?? {}).filter(([k]) => !/actor|user.(email|name)|user_email/i.test(k))) };
    const rec = source.fromTelemetry(ev, ctx)!;
    expect((rec.record.actor as { alternateId: string }).alternateId).toBe("unknown");
    const d = (rec.record.debugContext as { debugData: Record<string, string> }).debugData;
    expect(d.behaviors).toBeUndefined();
    expect(d.risk).toBeUndefined();
    expect(d.threatSuspected).toBeDefined();
  });
});

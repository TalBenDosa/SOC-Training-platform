/**
 * R7 playtest (2026-12-13), waves K and L: expert give-aways moved behind the tools, the split bank
 * action and the new actions, the light intermediate scope step, the expert first step, the spam and
 * ARC lines, and delivery-only message traces.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { PHISH_CASES } from "./cases";
import { clientCase } from "./clientCase";
import { scopeOptionsAt } from "./collect";
import { FIRST_SHARE, gradePhish, GRADING_RULES, type PhishSubmission } from "./grade";
import { ARC_LINE, INTERMEDIATE_ACTIONS } from "./guidance";
import { RESPONSE_ACTIONS, specAction, type PhishKey } from "./types";
import { addressBarText } from "./urlTools";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;
const required = (id: string) => keys.get(id)!.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction);

describe("wave K: the visible line no longer decides the expert attacks", () => {
  it("sso-session-page shows an ASCII host in the address bar, shaped like its genuine twin", () => {
    const a = caseOf("sso-session-page").artifact;
    expect(a.kind).toBe("web");
    if (a.kind !== "web") return;
    expect(addressBarText(a.url)).not.toMatch(/[^\x20-\x7e]/);
    expect(a.url).not.toMatch(/xn--/);
  });
  it("voicemail-notification comes from a provider look-alike, not an unrelated mailbox", () => {
    const a = caseOf("voicemail-notification").artifact;
    if (a.kind !== "email") throw new Error("email");
    expect(a.fromAddress).toMatch(/rufvera/);
    expect(a.fromAddress).not.toMatch(/felsrain/);
  });
  it("corporate-card-alert-text no longer shows the payee-code text in the thread", () => {
    const a = caseOf("corporate-card-alert-text").artifact;
    if (a.kind !== "sms") throw new Error("sms");
    const today = a.messages.filter(m => m.time.startsWith("Today"));
    expect(today.length).toBe(1);
    expect(JSON.stringify(today)).not.toMatch(/code|payee/i);
  });
  it("delivery-update-thread moved to advanced; contest-vote-text to beginner", () => {
    expect(caseOf("delivery-update-thread").level).toBe("advanced");
    expect(caseOf("contest-vote-text").level).toBe("beginner");
  });
  it("shared-file-viewer has no wp-content path in the address bar", () => {
    const a = caseOf("shared-file-viewer").artifact;
    if (a.kind !== "web") throw new Error("web");
    expect(a.url).not.toMatch(/wp-content/);
  });
});

describe("actions", () => {
  it("the bank action is split: trusted browsers versus the card", () => {
    expect(RESPONSE_ACTIONS.bank_revoke_access.label).toMatch(/trusted browsers/);
    expect(RESPONSE_ACTIONS.bank_revoke_access.label).not.toMatch(/card/);
    expect(RESPONSE_ACTIONS.bank_cancel_card.label).toMatch(/card/);
    expect(required("corporate-card-alert-text")).toContain("bank_revoke_access");
    expect(keys.get("corporate-card-alert-text")!.actions.wrong).toContain("bank_cancel_card");
    expect(required("delivery-update-thread")).toContain("bank_cancel_card");
  });
  it("the new steps are required where the case needs them", () => {
    expect(required("corporate-card-alert-text")).toEqual(expect.arrayContaining(["rotate_browser_secrets", "fix_alert_gap"]));
    expect(required("voicemail-notification")).toEqual(expect.arrayContaining(["revoke_device_token", "reimage_device"]));
    expect(required("card-payment-check-text")).toContain("approve_bank_check");
    expect(required("membership-renewal-hold")).toContain("deny_release_all");
    expect(required("booking-card-page")).toContain("warn_recipients");
  });
  it("overlapping actions say when to use each, and notify_partner has its new label", () => {
    for (const a of ["verify_out_of_band", "warn_impersonated", "report_brand", "notify_partner"] as const) expect(RESPONSE_ACTIONS[a].does).toMatch(/Use it/);
    expect(RESPONSE_ACTIONS.notify_partner.label).toBe("Notify the partner organisation or account");
  });
  it("the intermediate list offers the new close-and-tell actions", () => {
    const all = INTERMEDIATE_ACTIONS.flatMap(g => g.actions);
    expect(all).toEqual(expect.arrayContaining(["warn_recipients", "deny_release_all"]));
  });
});

describe("light scope step at intermediate", () => {
  it("offers accounts only, and only when the rows name accounts", () => {
    for (const c of PHISH_CASES.filter(x => x.level === "intermediate")) {
      const o = scopeOptionsAt(clientCase(c));
      expect(o.recipients).toEqual([]);
      expect(o.hosts).toEqual([]);
      expect(!!keys.get(c.id)!.scope, c.id).toBe(o.accounts.length > 0);
    }
  });
  it("authenticator-reregistration scores finding the two victims", () => {
    const k = keys.get("authenticator-reregistration")!;
    const base: PhishSubmission = { verdict: "malicious", flags: [], actions: [] };
    const hit = gradePhish(k, { ...base, scope: { accounts: ["n.peeters@azmeerhoven.be", "s.wouters@azmeerhoven.be"] } }, "intermediate");
    const miss = gradePhish(k, { ...base, scope: { accounts: [] } }, "intermediate");
    expect(hit.max.scope).toBeGreaterThan(0);
    expect(hit.parts.scope).toBe(hit.max.scope);
    expect(miss.parts.scope).toBe(0);
  });
});

describe("expert first step", () => {
  it("every expert malicious key names accepted first steps among its required actions", () => {
    for (const c of PHISH_CASES.filter(x => x.level === "expert")) {
      const k = keys.get(c.id)!;
      expect(!!k.firstStep, c.id).toBe(k.verdict === "malicious");
    }
  });
  it("a right first step adds a fifth of the action points; a wrong one adds nothing", () => {
    const k = keys.get("voicemail-notification")!;
    const acts = k.actions.required.map(s => (typeof s === "string" ? s : { action: s.action, targets: s.targets ?? [] }));
    const sub: PhishSubmission = { verdict: "malicious", flags: [], actions: acts };
    const right = gradePhish(k, { ...sub, first: "isolate_host" }, "expert");
    const wrong = gradePhish(k, { ...sub, first: "purge_mailboxes" }, "expert");
    expect(right.firstStep?.right).toBe(true);
    expect(wrong.firstStep?.right).toBe(false);
    expect(right.parts.actions - wrong.parts.actions).toBeCloseTo(right.max.actions * FIRST_SHARE, 0);
    expect(right.parts.actions).toBe(right.max.actions);
  });
  it("a first step not among the chosen actions earns nothing", () => {
    const k = keys.get("voicemail-notification")!;
    const r = gradePhish(k, { verdict: "malicious", flags: [], actions: ["purge_mailboxes"], first: "isolate_host" }, "expert");
    expect(r.firstStep?.right).toBe(false);
    expect(r.firstStep?.chosen).toBeNull();
  });
});

describe("teaching lines", () => {
  it("the Decide panel says what proves spam, where web compromised-account labels go, and the first step", () => {
    const all = GRADING_RULES.join(" ");
    expect(all).toMatch(/What proves spam/);
    expect(all).toMatch(/In a web case, the partner or platform account that carried the lure/);
    expect(all).toMatch(/from an account the attacker opened/);
    expect(all).toMatch(/which of your actions comes first/);
  });
  it("the ARC line names our gateway's Authentication-Results as the one to read", () => {
    expect(ARC_LINE).toMatch(/our gateway's Authentication-Results/);
  });
  it("message traces count delivery only", () => {
    for (const c of PHISH_CASES) expect(Object.keys(c.tools.messageTrace ?? {}).filter(x => x === "clicked" || x === "replied"), c.id).toEqual([]);
  });
});

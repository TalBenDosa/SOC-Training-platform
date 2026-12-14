/**
 * R4 playtest wave B: the plain grading rules say what the grader does, and the new labels,
 * the explained-failure reason and the phone actions are wired through keys and grader.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { gradePhish, GRADING_RULES, SCOPE_KINDS, type PhishSubmission } from "./grade";
import { PHISH_GLOSSARY, BEGINNER_ACTIONS, INTERMEDIATE_ACTIONS } from "./guidance";
import { PHISH_CASES } from "./cases";
import { actionOffered, CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, type PhishKey, type ResponseAction } from "./types";

const k: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r", skills: ["x"],
  indicators: [
    { spots: ["from"], type: "lookalike_domain", weight: "required", explain: "x".repeat(40) },
    { spots: ["row1"], type: "user_clicked", weight: "bonus", explain: "x".repeat(40) },
  ],
  decoys: [{ spot: "banner", explain: "normal banner" }],
  clears: [{ spots: ["old"], reason: "known_thread", explain: "x".repeat(40) }],
  actions: { required: ["block_url"], wrong: ["release_message"] },
};
const legit: PhishKey = { ...k, verdict: "legitimate", indicators: [], decoys: [], clears: [{ spots: ["h1"], reason: "aligned_auth", accept: ["explained_auth_failure"], explain: "x".repeat(40) }], actions: { required: ["notify_user"], wrong: ["purge_mailboxes"] } };
const sub = (s: Partial<PhishSubmission>): PhishSubmission => ({ verdict: "malicious", flags: [], actions: ["block_url"], ...s });

describe("GRADING_RULES say what the grader does", () => {
  it("rule 1: a right verdict without evidence earns half", () => {
    expect(GRADING_RULES[0]).toMatch(/half/);
    const none = gradePhish(k, sub({}), "beginner");
    const cited = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }] }), "beginner");
    expect(none.parts.verdict).toBe(cited.parts.verdict / 2);
    const l0 = gradePhish(legit, { verdict: "legitimate", flags: [], actions: ["notify_user"] }, "beginner");
    const l1 = gradePhish(legit, { verdict: "legitimate", flags: [], actions: ["notify_user"], clears: [{ spot: "h1", reason: "aligned_auth" }] }, "beginner");
    expect(l0.parts.verdict).toBe(l1.parts.verdict / 2);
  });
  it("rule 2: one right benign mark is enough; in an attack case each adds a point, at most 2", () => {
    const one = gradePhish(legit, { verdict: "legitimate", flags: [], actions: ["notify_user"], clears: [{ spot: "h1", reason: "aligned_auth" }] }, "beginner");
    expect(one.score).toBe(100);
    const flags = [{ spot: "from", type: "lookalike_domain" as const }];
    const a = gradePhish(k, sub({ flags }), "beginner").clearBonus;
    const b = gradePhish(k, sub({ flags, clears: [{ spot: "old", reason: "known_thread" }, { spot: "banner", reason: "real_infrastructure" }] }), "beginner").clearBonus;
    expect(a).toBe(0);
    expect(b).toBe(2);
  });
  it("rule 3: wrong marks cost 3, 5 and 5", () => {
    expect(GRADING_RULES[2]).toMatch(/costs 3.*5.*costs 5/);
    const base = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }] }), "beginner").indicatorMath.penalty;
    const benign = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "x", type: "urgency" }] }), "beginner").indicatorMath.penalty;
    const decoy = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "banner", type: "urgency" }] }), "beginner").indicatorMath.penalty;
    const cleared = gradePhish(k, sub({ flags: [], clears: [{ spot: "from", reason: "brand_owned_domain" }] }), "beginner").indicatorMath.penalty;
    expect([benign - base, decoy - base, cleared]).toEqual([3, 5, 5]);
  });
  it("rule 4: a wrong action costs 5", () => {
    const ok = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }] }), "intermediate");
    const bad = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }], actions: ["block_url", "release_message"] }), "intermediate");
    expect(ok.parts.actions - bad.parts.actions).toBe(5);
  });
  it("scope help states the account and host rules", () => {
    const acc = SCOPE_KINDS.find(s => s.key === "accounts")!.help, host = SCOPE_KINDS.find(s => s.key === "hosts")!.help;
    expect(acc).toMatch(/password, code or token/);
    expect(acc).toMatch(/alone does not count/);
    // Wave O: one scope rule; a saved file that never started is not in scope (any file, not only a document).
    expect(host).toMatch(/saved and never started does not put the device in scope/);
  });
});

describe("new labels, reason and actions", () => {
  it("user_clicked on a click row earns the bonus", () => {
    const r = gradePhish(k, sub({ flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "row1", type: "user_clicked" }] }), "beginner");
    expect(r.flags[1].outcome).toBe("bonus");
    expect(r.indicatorMath.bonus).toBe(2);
  });
  it("explained_auth_failure counts where a key accepts it", () => {
    const r = gradePhish(legit, { verdict: "legitimate", flags: [], actions: ["notify_user"], clears: [{ spot: "h1", reason: "explained_auth_failure" }] }, "expert");
    expect(r.clearMarks[0].outcome).toBe("right");
    expect(CLEAR_REASONS.explained_auth_failure.label).toMatch(/mailing list/);
  });
  it("every label has a one-line example and every action says what it does", () => {
    for (const [id, t] of Object.entries(INDICATOR_TYPES)) {
      expect(t.example.length, id).toBeGreaterThan(20);
      expect(t.example, id).not.toMatch(/—/);
    }
    for (const [id, a] of Object.entries(RESPONSE_ACTIONS)) expect(a.does.length, id).toBeGreaterThan(20);
  });
  it("SMS cases get phone actions, never the mail junk folder", () => {
    expect(actionOffered("mark_spam", "sms")).toBe(false);
    expect(actionOffered("report_junk_phone", "sms")).toBe(true);
    expect(actionOffered("text_stop", "sms")).toBe(true);
    for (const list of [BEGINNER_ACTIONS, INTERMEDIATE_ACTIONS]) {
      const all = list.flatMap(g => g.actions) as ResponseAction[];
      expect(all).toContain("report_junk_phone");
      expect(all).toContain("text_stop");
    }
  });
  it("beginner SMS terms appear for the beginner SMS cases", () => {
    const terms = (id: string) => {
      const c = PHISH_CASES.find(x => x.id === id)!;
      if (c.artifact.kind !== "sms") return [];
      const hay = JSON.stringify({ sender: c.artifact.sender, messages: c.artifact.messages });
      return PHISH_GLOSSARY.filter(g => (g.tabs as string[]).includes("message") && g.match.test(hay)).map(g => g.term);
    };
    expect(terms("mobile-plan-text")).toContain("Short code");
    // Wave P: the parcel text copies Veltra's template (no reply trick); both look twins define the sender name,
    // and the genuine twin's short link on vltr.post brings the short-link term.
    expect(terms("parcel-address-text")).toContain("Sender ID (a name instead of a number)");
    expect(terms("missed-delivery-text")).toEqual(expect.arrayContaining(["Shortened link", "Sender ID (a name instead of a number)"]));
  });
});

describe("shipped keys use the new wiring", () => {
  const keys = new Map<string, PhishKey>();
  beforeAll(async () => {
    const dir = join(__dirname, "keys");
    for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
      const mod = await import(pathToFileURL(join(dir, f)).href);
      keys.set(mod.key.id, mod.key);
    }
  });
  it("mobile-plan-text: STOP to the carrier's short code, or report junk, both count", () => {
    const key = keys.get("mobile-plan-text")!;
    for (const act of ["text_stop", "report_junk_phone"] as const) {
      const r = gradePhish(key, { verdict: "spam", flags: [], actions: ["notify_user", act], clears: [] }, "beginner");
      expect(r.parts.actions, act).toBe(r.max.actions);
    }
  });
  it("speakers-checkin-invite: token_granted names the code-to-token row", () => {
    const key = keys.get("speakers-checkin-invite")!;
    const ind = key.indicators.find(i => i.type === "account_misused" && i.followUp)!;
    expect(ind.accept).toContain("token_granted");
  });
  it("no SMS key lists mark_spam", () => {
    for (const c of PHISH_CASES.filter(x => x.channel === "sms")) {
      const key = keys.get(c.id)!;
      expect(JSON.stringify(key.actions), c.id).not.toMatch(/mark_spam/);
    }
  });
});

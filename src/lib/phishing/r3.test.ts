/** Round 3 (Tal 2026-12-11): clear bonus, scope collapse, the level rule, signature checks, guidance. */
import { describe, expect, it } from "vitest";
import { gradePhish as gradeAt, type PhishSubmission } from "./grade";
import { PHISH_CASES } from "./cases";
import { PHISH_KEYS } from "./keys";
import { clientCase } from "./clientCase";
import { levelRuleProblems } from "./levelRule";
import { deriveVerify } from "./verify";
import { BEGINNER_ACTIONS, guidanceAt } from "./guidance";
import { specAction, type EmailArtifact, type Level, type PhishKey } from "./types";
/** Tests grade at beginner unless they name a level (R4: the weights depend on the level). */
const gradePhish = (k: PhishKey, s: PhishSubmission, l: Level = "beginner") => gradeAt(k, s, l);


const x = "x".repeat(40);
const mal: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r", skills: ["x"],
  indicators: [{ spots: ["row"], type: "credentials_submitted", weight: "required", explain: x, proof: "Proxy POST", decides: true }],
  decoys: [{ spot: "banner", explain: "the normal banner" }, { spot: "date", explain: "office hours" }, { spot: "sig", explain: "his usual signature" }],
  clears: [{ spots: ["old1"], reason: "known_thread", explain: x }],
  actions: { required: ["reset_credentials"], wrong: [] },
  scope: { recipients: ["a@x.org"], accounts: ["a@x.org"], hosts: [] },
};

describe("R3 clear bonus in malicious cases", () => {
  const base: PhishSubmission = { verdict: "malicious", flags: [{ spot: "row", type: "credentials_submitted" }], actions: ["reset_credentials"], scope: { recipients: ["a@x.org"], accounts: ["a@x.org"] } };
  it("adds up to 2 points for right benign checks, only below the cap of the indicator part", () => {
    // With a missing required indicator the part is below its max, so the bonus shows.
    const k = { ...mal, indicators: [...mal.indicators, { spots: ["s9"], type: "urgency" as const, weight: "required" as const, explain: x }] };
    const none = gradePhish(k, base);
    const three = gradePhish(k, { ...base, clears: [{ spot: "old1", reason: "known_thread" }, { spot: "banner", reason: "real_infrastructure" }, { spot: "date", reason: "usual_pattern" }] });
    expect(three.clearBonus).toBe(2);
    expect(three.parts.indicators - none.parts.indicators).toBeCloseTo(2, 5);
  });
  it("gives nothing for a wrong reason on a key clear, and costs for clearing an indicator", () => {
    const r = gradePhish(mal, { ...base, clears: [{ spot: "old1", reason: "approved_change" }] });
    expect(r.clearBonus).toBe(0);
    const bad = gradePhish(mal, { ...base, clears: [{ spot: "row", reason: "usual_pattern" }] });
    expect(bad.clearMarks[0].outcome).toBe("indicator");
  });
  it("never adds a clear bonus in a legitimate case", () => {
    const leg: PhishKey = { ...mal, verdict: "legitimate", indicators: [], clears: [{ spots: ["h1"], reason: "aligned_auth", explain: x }] };
    expect(gradePhish(leg, { verdict: "legitimate", flags: [], actions: [], clears: [{ spot: "h1", reason: "aligned_auth" }] }).clearBonus).toBe(0);
  });
});

describe("R3 scope collapses for non-malicious verdicts", () => {
  it("scores full when both the key and the learner say not malicious", () => {
    const leg: PhishKey = { ...mal, verdict: "legitimate", indicators: [], clears: [{ spots: ["h1"], reason: "aligned_auth", explain: x }], scope: { recipients: [], accounts: [], hosts: [] } };
    const r = gradePhish(leg, { verdict: "spam", flags: [], actions: [], scope: { recipients: ["z@x.org"] } }, "advanced");
    expect(r.parts.scope).toBe(r.max.scope);
  });
  it("scores nothing when an attack is called legitimate", () => {
    const r = gradePhish(mal, { verdict: "legitimate", flags: [], actions: [], scope: { recipients: ["a@x.org"], accounts: ["a@x.org"] } }, "advanced");
    expect(r.parts.scope).toBe(0);
  });
});

describe("R3 level rule over the whole set", () => {
  it("every case passes L1 to L5", () => {
    for (const c of PHISH_CASES) {
      const k = PHISH_KEYS.find(y => y.id === c.id)!;
      expect(levelRuleProblems(c, k), c.id).toEqual([]);
    }
  });
  it("flags a deciding indicator that the artifact alone shows", () => {
    const c = PHISH_CASES.find(y => y.level === "advanced" && PHISH_KEYS.find(k => k.id === y.id)?.verdict === "malicious")!;
    const k = PHISH_KEYS.find(y => y.id === c.id)!;
    const art = c.artifact.kind === "email" ? c.artifact.fromSpot : c.artifact.kind === "web" ? c.artifact.urlSpot : c.artifact.senderSpot;
    const bad: PhishKey = { ...k, indicators: [{ spots: [art], type: "lookalike_domain", weight: "required", explain: x, proof: "Domain lookup", decides: true }] };
    const codes = levelRuleProblems(c, bad).map(p => p.code);
    expect(codes).toContain("L3");
    expect(codes).toContain("L5");
  });
  it("the set breaks the new-domain shortcut: malicious cases without a required new_domain, non-malicious ones above beginner", () => {
    const keyOf = (id: string) => PHISH_KEYS.find(k => k.id === id)!;
    const mal = PHISH_CASES.filter(c => keyOf(c.id).verdict === "malicious");
    const noNew = mal.filter(c => !keyOf(c.id).indicators.some(i => i.type === "new_domain" && i.weight === "required"));
    expect(noNew.length).toBeGreaterThanOrEqual(Math.ceil(mal.length / 3));
    expect(PHISH_CASES.some(c => c.level === "beginner" && keyOf(c.id).verdict === "legitimate")).toBe(true);
  });
});

describe("R3 beginner action list and guidance", () => {
  it("offers every required action of every beginner key", () => {
    const short = new Set(BEGINNER_ACTIONS.flatMap(g => g.actions));
    for (const c of PHISH_CASES.filter(y => y.level === "beginner")) for (const a of PHISH_KEYS.find(k => k.id === c.id)!.actions.required.map(specAction)) expect(short.has(a), `${c.id} ${a}`).toBe(true);
  });
  it("fades by level", () => {
    expect([guidanceAt("beginner"), guidanceAt("intermediate"), guidanceAt("advanced"), guidanceAt("expert")]).toEqual(["full", "medium", "short", "none"]);
  });
});

describe("R3 signature check", () => {
  it("derives one entry per DKIM-Signature that agrees with the worksheet key", () => {
    for (const c of PHISH_CASES) {
      if (c.artifact.kind !== "email") continue;
      const k = PHISH_KEYS.find(y => y.id === c.id)!;
      const a = clientCase(c).artifact as EmailArtifact;
      const rep = a.verify?.length ? a.verify : deriveVerify(a.rawHeaders, c.tools.domains, c.artifact.gateway?.stamp);
      if (k.auth && k.auth.dkimDomain !== "none") {
        const e = rep.find(r => r.header === "DKIM-Signature" && r.d === k.auth!.dkimDomain.toLowerCase());
        expect(e?.result === "pass", c.id).toBe(k.auth.dkimValid);
      }
    }
  });
});

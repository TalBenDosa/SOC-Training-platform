/**
 * Playtest round 3 (2026-12-11): every mark is reported, the indicator arithmetic is shown, action
 * specs with alternatives and optional actions, guidance fading and the signature check listing our
 * own ARC set.
 */
import { describe, expect, it } from "vitest";
import { gradePhish as gradeAt, type PhishSubmission } from "./grade";
import { groupedActions, guidanceAt, INTERMEDIATE_ACTIONS, plainHelp, PHISH_GLOSSARY } from "./guidance";
import { AUTH_FIELDS, authFieldHelp } from "./grade";
import { deriveVerify, stampResults, verifyReport } from "./verify";
import type { Level, PhishKey } from "./types";
/** Tests grade at beginner unless they name a level (R4: the weights depend on the level). */
const gradePhish = (k: PhishKey, s: PhishSubmission, l: Level = "beginner") => gradeAt(k, s, l);


const x = "x".repeat(40);
const key: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r", skills: ["x"],
  indicators: [
    { spots: ["e1", "e2"], type: "account_misused", weight: "required", explain: x },
    { spots: ["from"], type: "compromised_sender", weight: "required", explain: x },
    { spots: ["subj"], type: "urgency", weight: "bonus", explain: x },
  ],
  decoys: [{ spot: "banner", explain: "normal external banner" }],
  actions: {
    required: [
      "notify_partner",
      { action: "revoke_app_consent", alt: ["revoke_downstream"] },
      { action: "block_sender", targets: ["a@partner.example"], wrongTargets: ["partner.example"], optional: true },
    ],
    wrong: ["release_message"],
  },
};

describe("R3 playtest: every mark is reported", () => {
  it("attributes a second right mark on a found finding to that finding, counted once", () => {
    const r = gradePhish(key, { verdict: "malicious", flags: [{ spot: "e1", type: "account_misused" }, { spot: "e2", type: "account_misused" }, { spot: "from", type: "compromised_sender" }], actions: [] });
    const f = r.flags.filter(y => y.indicator === 0);
    expect(f).toHaveLength(2);
    expect(f.filter(y => y.extra)).toHaveLength(1);
    expect(r.indicatorMath.credit).toBe(r.max.indicators);
  });
  it("shows a penalty that a bonus covers", () => {
    const r = gradePhish(key, { verdict: "malicious", flags: [{ spot: "e1", type: "account_misused" }, { spot: "from", type: "compromised_sender" }, { spot: "subj", type: "urgency" }, { spot: "body", type: "urgency" }], actions: [] });
    expect(r.parts.indicators).toBe(r.max.indicators - 1); // all found + 2 bonus - 3 wrong mark, capped
    expect(r.indicatorMath.penalty).toBe(3);
    expect(r.indicatorMath.bonus).toBe(2);
    expect(r.flags.find(y => y.spot === "body")!.indicator).toBeUndefined();
  });
});

describe("R3 playtest: action specs", () => {
  it("meets a required action through its alternative, and an optional action earns nothing", () => {
    const viaAlt = gradePhish(key, { verdict: "malicious", flags: [], actions: ["notify_partner", "revoke_downstream"] });
    expect(viaAlt.parts.actions).toBe(viaAlt.max.actions);
    expect(viaAlt.actions.find(a => a.action === "revoke_app_consent")).toMatchObject({ chosen: true, via: "revoke_downstream" });
    const opt = gradePhish(key, { verdict: "malicious", flags: [], actions: ["notify_partner", "revoke_app_consent", { action: "block_sender", targets: ["a@partner.example"] }] });
    expect(opt.parts.actions).toBe(opt.max.actions);
    expect(opt.actions.find(a => a.action === "block_sender")!.expected).toBe("optional");
    const wrongT = gradePhish(key, { verdict: "malicious", flags: [], actions: ["notify_partner", "revoke_app_consent", { action: "block_sender", targets: ["partner.example"] }] });
    expect(wrongT.parts.actions).toBe(wrongT.max.actions - 5);
  });
});

describe("R3 playtest: guidance", () => {
  it("has a step between beginner and intermediate", () => {
    expect(guidanceAt("intermediate")).toBe("medium");
    expect(plainHelp("medium")).toBe(true);
    expect(groupedActions("intermediate", "email")!.flatMap(g => g.actions).length).toBeGreaterThan(groupedActions("beginner", "email")!.flatMap(g => g.actions).length);
    expect(groupedActions("advanced", "email")).toBeNull();
    expect(INTERMEDIATE_ACTIONS.flatMap(g => g.actions)).toContain("notify_partner");
  });
  it("keeps RFC numbers, reason codes and bestguesspass out of beginner and intermediate worksheet help", () => {
    for (const f of AUTH_FIELDS) for (const g of ["full", "medium"] as const) {
      const h = authFieldHelp(f, g, "Exchange Online") ?? "";
      expect(h, f.key).not.toMatch(/RFC|compauth|bestguesspass|\b1\d\d\b/);
    }
  });
  it("tags every glossary term with the tools it appears in, without RFC numbers", () => {
    for (const t of PHISH_GLOSSARY) { expect(t.tabs.length, t.term).toBeGreaterThan(0); expect(t.def, t.term).not.toMatch(/RFC \d/); }
  });
});

describe("R3 playtest: signature check lists our own ARC set", () => {
  const stamp = [
    "ARC-Seal: i=2; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=pass; b=AAAA",
    "ARC-Message-Signature: i=2; a=rsa-sha256; s=arcselector10001; d=microsoft.com; b=BBBB",
    "ARC-Authentication-Results: i=2; mx.microsoft.com 1; spf=pass",
    "Authentication-Results: spf=pass (sender IP is 192.0.2.1)",
    " smtp.mailfrom=list.example; dmarc=fail action=none header.from=example.org;compauth=pass reason=130",
    "Received-SPF: Pass (protection.outlook.com: domain of list.example designates 192.0.2.1 as permitted sender)",
  ].join("\n");
  const raw = [
    "ARC-Seal: i=1; a=rsa-sha256; d=list.example; s=arc; cv=none; b=CCCC",
    "ARC-Message-Signature: i=1; a=rsa-sha256; d=list.example; s=arc; b=DDDD",
    "ARC-Authentication-Results: i=1; mail.list.example; dmarc=pass",
    "From: a@example.org",
  ].join("\n");
  it("marks the i=2 set our tenant added and keeps the i=1 set", () => {
    const v = deriveVerify(raw, [], stamp);
    expect(v.map(e => `${e.i}:${e.ours ? "ours" : "theirs"}`)).toEqual(["2:ours", "1:theirs"]);
  });
  it("completes authored entries with the hops they do not cover", () => {
    const v = verifyReport(raw, [], [{ header: "ARC-Seal", d: "list.example", s: "arc", i: 1, result: "fail", lines: ["broken"] }], stamp);
    expect(v.map(e => `${e.i}:${e.result}`)).toEqual(["2:pass", "1:fail"]);
  });
  it("debrief stamp keeps only the result lines", () => {
    const out = stampResults(stamp);
    expect(out).toMatch(/^Authentication-Results/);
    expect(out).not.toMatch(/ARC-/);
    expect(out).toMatch(/Received-SPF/);
  });
});

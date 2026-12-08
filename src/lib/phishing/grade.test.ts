import { describe, expect, it } from "vitest";
import { gradePhish } from "./grade";
import type { PhishKey } from "./types";

const key: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r",
  indicators: [
    { spots: ["from"], type: "lookalike_domain", weight: "required", explain: "x".repeat(40) },
    { spots: ["from"], type: "display_name_spoof", weight: "required", explain: "x".repeat(40) },
    { spots: ["btn", "link2"], type: "link_text_mismatch", weight: "required", explain: "x".repeat(40) },
    { spots: ["subj"], type: "urgency", weight: "bonus", explain: "x".repeat(40) },
  ],
  decoys: [{ spot: "banner", explain: "normal external banner" }],
  actions: { required: ["purge_mailboxes", "block_url"], wrong: ["release_message"] },
};

describe("gradePhish", () => {
  it("full marks for the model answer", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: ["purge_mailboxes", "block_url"],
      flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "btn", type: "link_text_mismatch" }] });
    expect(r.score).toBe(100);
    expect(r.indicators[1].found).toBe(true); // the second indicator on the same spot
    expect(r.parts.verdict).toBe(35);
    expect(r.parts.actions).toBe(20);
    expect(r.indicators[0].found).toBe(true);
    expect(r.indicators[2].found).toBe(true);
  });
  it("a wrong verdict on a malicious message earns nothing for the verdict", () => {
    expect(gradePhish(key, { verdict: "legitimate", actions: [], flags: [] }).parts.verdict).toBe(0);
  });
  it("a right verdict with no cited identifier is a guess (half)", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: [], flags: [] });
    expect(r.guessed).toBe(true);
    expect(r.parts.verdict).toBe(17.5);
  });
  it("grades the authentication worksheet field by field and accepts it as evidence", () => {
    const k2: PhishKey = { ...key, indicators: [], verdict: "legitimate", actions: { required: [], wrong: [] }, auth: {
      sendingIp: "203.0.113.7", envelopeDomain: "bounce.esp.example", fromDomain: "vendor.example", dkimDomain: "vendor.example",
      spfAuthorizes: true, dkimValid: true, spfAligned: false, dkimAligned: true, dmarcPolicy: "reject", dmarcPass: true, explain: "e" } };
    const r = gradePhish(k2, { verdict: "legitimate", actions: [], flags: [], auth: {
      sendingIp: " 203.0.113.7 ", envelopeDomain: "bounces@Bounce.ESP.example", fromDomain: "vendor.example", dkimDomain: "vendor.example",
      spfAuthorizes: true, dkimValid: true, spfAligned: false, dkimAligned: true, dmarcPolicy: "reject", dmarcPass: true } });
    expect(r.auth?.every(a => a.ok)).toBe(true);
    expect(r.parts.auth).toBe(20);
    expect(r.guessed).toBe(false);
    expect(r.score).toBe(100);
  });
  it("flagging everything is penalised", () => {
    const spray = gradePhish(key, { verdict: "malicious", actions: ["purge_mailboxes", "block_url"],
      flags: ["from", "btn", "banner", "a", "b", "c", "d", "e"].map(spot => ({ spot, type: "urgency" as const })) });
    const clean = gradePhish(key, { verdict: "malicious", actions: ["purge_mailboxes", "block_url"],
      flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "btn", type: "link_text_mismatch" }] });
    expect(spray.parts.indicators).toBeLessThan(clean.parts.indicators);
    expect(spray.flags.find(f => f.spot === "banner")?.outcome).toBe("decoy");
  });
  it("a right spot with the wrong label earns half", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: [], flags: [{ spot: "btn", type: "urgency" }] });
    expect(r.flags[0].outcome).toBe("hit_wrong_type");
    expect(r.indicators[2].typeCorrect).toBe(false);
  });
  it("a wrong action costs points", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: ["purge_mailboxes", "block_url", "release_message"], flags: [] });
    expect(r.parts.actions).toBe(15);
  });
});

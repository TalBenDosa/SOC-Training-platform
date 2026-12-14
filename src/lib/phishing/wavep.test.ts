/**
 * Wave P (Tal 2026-12-14: "it's very clear there is a malicious indication, I want them to reach it on their own").
 * No case, at any level, is decided by the visible artifact and the ticket alone: every key names tool evidence
 * (G69), malicious artifacts carry none of the textbook cues (G70), beginner and intermediate are at least 40%
 * not malicious (G71), the ticket and the glossary stay neutral (G72), and the courier text has a look twin (G63 e).
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkPArtifact, checkPLevelMix, checkPTicket, checkPToolDecides } from "../../../scripts/phish-gate-p";
import { checkR10Twins, LOOK_TWINS } from "../../../scripts/phish-gate-r10";
import { PHISH_CASES } from "./cases";
import { gradePhish } from "./grade";
import { levelRuleProblems, spotPlaces } from "./levelRule";
import type { PhishCase, PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;
const run = (fn: (report: (code: string, id: string, m: string) => void) => void) => { const out: string[] = []; fn((code, id, m) => out.push(`${code} ${id} ${m}`)); return out; };

describe("G69: tool evidence decides every case", () => {
  it("every listed key, at every level, names a tool row, WHOIS block or header line as what decides it", () => {
    expect(run(r => { for (const c of PHISH_CASES) checkPToolDecides(c, keys.get(c.id)!, r); })).toEqual([]);
  });
  it("levelRule L1 to L5 now hold at beginner too", () => {
    for (const c of PHISH_CASES) expect(levelRuleProblems(c, keys.get(c.id)!), c.id).toEqual([]);
    const k = keys.get("parcel-address-text")!;
    const noDecides = { ...k, indicators: k.indicators.map(i => ({ ...i, decides: false })) };
    expect(levelRuleProblems(caseOf("parcel-address-text"), noDecides).map(p => p.code)).toContain("L1");
  });
  it("fails a malicious key whose only deciding indicator sits on the artifact", () => {
    const c = caseOf("parcel-address-text"), k = keys.get(c.id)!;
    const onArtifact = { ...k, indicators: k.indicators.map(i => (i.decides ? { ...i, spots: ["s6"] } : i)) };
    expect(run(r => checkPToolDecides(c, onArtifact, r)).join(" ")).toMatch(/G69 .*sit only on the artifact/);
  });
  it("fails a legitimate key whose clears all sit on the artifact", () => {
    const c = caseOf("missed-delivery-text"), k = keys.get(c.id)!;
    const looksOnly = { ...k, clears: [{ spots: ["s1", "s6"], reason: "brand_owned_domain" as const, explain: "x" }] };
    expect(run(r => checkPToolDecides(c, looksOnly, r)).join(" ")).toMatch(/G69 .*the look alone would decide it/);
  });
  it("every beginner malicious key decides on a spot that is a tool row, WHOIS block or header line", () => {
    for (const c of PHISH_CASES.filter(x => x.level === "beginner")) {
      const k = keys.get(c.id)!;
      if (k.verdict !== "malicious") continue;
      const places = spotPlaces(c);
      const tool = k.indicators.filter(i => i.decides).flatMap(i => i.spots).filter(sp => places.get(sp) === "row" || places.get(sp) === "header");
      expect(tool.length, c.id).toBeGreaterThan(0);
    }
  });
});

describe("G70: the artifact reads like the real sender", () => {
  it("no malicious artifact carries a textbook cue", () => {
    expect(run(r => { for (const c of PHISH_CASES) checkPArtifact(c, keys.get(c.id)!, r); })).toEqual([]);
  });
  it("catches a misspelled wordmark, a plain-HTTP link, a link that shows another host and 'Dear Member'", () => {
    const c = caseOf("streaming-payment-update");
    if (c.artifact.kind !== "email") throw new Error("email expected");
    const body = c.artifact.body.map(b => (b.t === "brandmark" ? { ...b, text: "Flikwave" } : b));
    body.push({ t: "p", inl: ["Dear Member, ", { t: "link", spot: "zz", text: "https://flickwave.tv/account", href: "http://pay.example/x" }] });
    const bad: PhishCase = { ...c, artifact: { ...c.artifact, body } };
    const out = run(r => checkPArtifact(bad, keys.get(c.id)!, r)).join("\n");
    expect(out).toMatch(/wordmark is drawn as "Flikwave"/);
    expect(out).toMatch(/plain HTTP/);
    expect(out).toMatch(/shows flickwave\.tv but goes to pay\.example/);
    expect(out).toMatch(/"Dear Member"/);
  });
  it("the beginner parcel text copies Veltra's template: no fee, no deadline, no reply trick, no mobile number", () => {
    const a = caseOf("parcel-address-text").artifact;
    if (a.kind !== "sms") throw new Error("sms expected");
    const text = JSON.stringify(a.messages);
    expect(a.sender).toBe("VeltraPost");
    expect(text).not.toMatch(/EUR|fee|within \d+ hours|final notice|reply y/i);
  });
});

describe("G71 and G63 e: a courier look is not a verdict", () => {
  it("beginner and intermediate are at least 40% not malicious", () => {
    expect(run(r => checkPLevelMix(PHISH_CASES, [...keys.values()], r))).toEqual([]);
    for (const lv of ["beginner", "intermediate"] as const) {
      const at = PHISH_CASES.filter(c => c.level === lv);
      const benign = at.filter(c => keys.get(c.id)!.verdict !== "malicious");
      expect(benign.length / at.length, lv).toBeGreaterThanOrEqual(0.4);
    }
  });
  it("the courier texts are declared look twins and the twin gate is clean", () => {
    expect(LOOK_TWINS.some(t => t.pair[0] === "missed-delivery-text" && t.pair[1] === "parcel-address-text")).toBe(true);
    expect(run(r => checkR10Twins(PHISH_CASES, keys, r))).toEqual([]);
  });
  it("the twin gate catches a text twin whose wording drifts", () => {
    const drift = PHISH_CASES.map(c => {
      if (c.id !== "parcel-address-text" || c.artifact.kind !== "sms") return c;
      const messages = c.artifact.messages.map(m => ({ ...m, inl: [...m.inl, " Final notice."] }));
      return { ...c, artifact: { ...c.artifact, messages } };
    });
    expect(run(r => checkR10Twins(drift, keys, r)).join(" ")).toMatch(/G63 parcel-address-text text 1 reads/);
  });
  it("the only visible difference between the twins is the link's host, and only tools explain it", () => {
    const host = (id: string) => { const a = caseOf(id).artifact; return a.kind === "sms" ? new URL(JSON.stringify(a.messages).match(/https:\/\/[^"\s]+/)![0]).host : ""; };
    expect(host("missed-delivery-text")).toBe("vltr.post");
    expect(host("parcel-address-text")).toBe("vltr-post.com");
    const w = (id: string, d: string) => caseOf(id).tools.domains.find(x => x.domain === d)!;
    expect(w("missed-delivery-text", "vltr.post").registrant).toBe("Veltra Post N.V.");
    expect(w("parcel-address-text", "vltr-post.com").registered).toBe("2026-12-07");
  });
  it("'same look, so legitimate' fails on the malicious twin, and 'same look, so malicious' fails on the genuine one", () => {
    const mal = gradePhish(keys.get("parcel-address-text")!, { verdict: "legitimate", flags: [], actions: ["notify_user"] }, "beginner");
    const gen = gradePhish(keys.get("missed-delivery-text")!, { verdict: "malicious", flags: [], actions: ["block_url"] }, "beginner");
    expect(mal.verdictCorrect).toBe(false);
    expect(gen.verdictCorrect).toBe(false);
  });
});

describe("G72: the ticket stays neutral", () => {
  it("no title, glossary term, definition or help line names an attack type", () => {
    expect(run(r => checkPTicket(PHISH_CASES, r))).toEqual([]);
  });
  it("catches a title that names the technique", () => {
    const c = { ...caseOf("parcel-address-text"), title: "Smishing text" };
    expect(run(r => checkPTicket([c], r)).join(" ")).toMatch(/G72 parcel-address-text/);
  });
});

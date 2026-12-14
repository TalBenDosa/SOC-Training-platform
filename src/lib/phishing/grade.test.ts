import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { gradePhish as gradeAt, sameAccount, spotMarks, type PhishSubmission } from "./grade";
import { PHISH_CASES } from "./cases";
import { caseSpots, collectCase, targetCandidates, urlSources, urlToolEntries } from "./collect";
import { clientCase } from "./clientCase";
import { INDICATOR_TYPES, type IndicatorType, type Level, type PhishKey } from "./types";
/** Tests grade at beginner unless they name a level (R4: the weights depend on the level). */
const gradePhish = (k: PhishKey, s: PhishSubmission, l: Level = "beginner") => gradeAt(k, s, l);


const key: PhishKey = {
  id: "t", verdict: "malicious", summary: "s", reference: "r", skills: ["x"],
  indicators: [
    { spots: ["from"], type: "lookalike_domain", weight: "required", explain: "x".repeat(40) },
    { spots: ["from"], type: "display_name_spoof", weight: "required", explain: "x".repeat(40) },
    { spots: ["btn", "link2"], type: "link_text_mismatch", weight: "required", explain: "x".repeat(40) },
    { spots: ["subj"], type: "urgency", weight: "bonus", explain: "x".repeat(40) },
  ],
  decoys: [{ spot: "banner", explain: "normal external banner" }],
  actions: { required: ["purge_mailboxes", "block_url"], wrong: ["release_message"] },
};
const model: PhishSubmission = { verdict: "malicious", actions: ["purge_mailboxes", "block_url"], flags: [
  { spot: "from", type: "lookalike_domain" }, { spot: "from", type: "display_name_spoof" }, { spot: "btn", type: "link_text_mismatch" }] };

describe("gradePhish", () => {
  it("full marks for the model answer", () => {
    const r = gradePhish(key, model);
    expect(r.score).toBe(100);
    expect(r.indicators.slice(0, 3).every(i => i.found && i.typeCorrect)).toBe(true);
    expect(r.skills).toEqual(["x"]);
  });
  it("one flag claims one indicator, even when a spot carries two", () => {
    const r = gradePhish(key, { ...model, flags: [{ spot: "from", type: "lookalike_domain" }, { spot: "btn", type: "link_text_mismatch" }] });
    expect(r.indicators[0].found).toBe(true);
    expect(r.indicators[1].found).toBe(false);
    expect(r.parts.indicators).toBeCloseTo(r.max.indicators * 2 / 3, 0);
  });
  it("a label that matches nothing on an indicator spot claims one unfound indicator at half credit", () => {
    const r = gradePhish(key, { ...model, flags: [{ spot: "from", type: "urgency" }] });
    expect(r.flags[0].outcome).toBe("hit_wrong_type");
    expect(r.indicators.filter(i => i.found)).toHaveLength(1);
    expect(r.indicators[0].typeCorrect).toBe(false);
    expect(r.parts.indicators).toBeCloseTo(r.max.indicators / 6, 0);
  });
  it("a right label is never displaced by a wrong label placed first", () => {
    const r = gradePhish(key, { ...model, flags: [{ spot: "from", type: "urgency" }, { spot: "from", type: "lookalike_domain" }] });
    expect(r.indicators[0].typeCorrect).toBe(true);
    expect(r.indicators[1].found).toBe(true);
    expect(r.indicators[1].typeCorrect).toBe(false);
  });
  it("accept lists more labels for the same indicator", () => {
    const k2: PhishKey = { ...key, indicators: [{ ...key.indicators[2], accept: ["call_to_action"] }] };
    const r = gradePhish(k2, { ...model, flags: [{ spot: "btn", type: "call_to_action" }] });
    expect(r.indicators[0].typeCorrect).toBe(true);
  });
  it("more than three labels on a spot, or the same label twice, are ignored", () => {
    const flags = (["lookalike_domain", "lookalike_domain", "display_name_spoof", "urgency", "generic_greeting"] as IndicatorType[]).map(type => ({ spot: "from", type }));
    const r = gradePhish(key, { ...model, flags });
    expect(r.flags.map(f => f.outcome)).toEqual(["hit", "duplicate", "hit", "hit_wrong_type", "duplicate"]);
  });
  it("a learner who flags only the button does not get the text link marked found", () => {
    const r = gradePhish(key, { ...model, flags: [{ spot: "btn", type: "link_text_mismatch" }] });
    expect(r.indicators[2].foundOn).toBe("btn");
    const m = spotMarks(r);
    expect(m.btn).toBe("hit");
    expect(m.link2).toBeUndefined();
    expect(m.from).toBe("missed");
  });
  it("a wrong verdict on a malicious message earns nothing for the verdict", () => {
    expect(gradePhish(key, { verdict: "legitimate", actions: [], flags: [] }).parts.verdict).toBe(0);
  });
  it("a right verdict with no cited identifier is a guess (half)", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: [], flags: [] });
    expect(r.guessed).toBe(true);
    expect(r.parts.verdict).toBe(r.max.verdict / 2);
  });
  it("wrong flags cost 3, decoys 5, and can take the indicator part below zero", () => {
    const r = gradePhish(key, { ...model, flags: [{ spot: "banner", type: "urgency" }, { spot: "a", type: "urgency" }] });
    expect(r.parts.indicators).toBe(-8);
    expect(r.guessed).toBe(true);
  });
  it("a wrong action costs points", () => {
    const r = gradePhish(key, { verdict: "malicious", actions: ["purge_mailboxes", "block_url", "release_message"], flags: [] });
    expect(r.parts.actions).toBe(r.max.actions - 5);
  });
});

describe("evidence for non-malicious verdicts and the worksheet", () => {
  const auth = { sendingIp: "203.0.113.7", envelopeDomain: "bounce.esp.example", fromDomain: "vendor.example", dkimDomain: "vendor.example",
    spfAuthorizes: true, dkimValid: true, spfAligned: false, dkimAligned: true, dmarcPolicy: "reject" as const, dmarcResult: "pass" as const };
  const legit: PhishKey = { ...key, indicators: [], verdict: "legitimate", decoys: [{ spot: "h4", explain: "spf" }], actions: { required: [], wrong: [] },
    clears: [{ spots: ["h1"], reason: "aligned_auth", explain: "e".repeat(40) }], auth: { ...auth, explain: "e" } };
  it("grades the worksheet field by field", () => {
    const r = gradePhish(legit, { verdict: "legitimate", actions: [], flags: [], auth: { ...auth, sendingIp: " 203.0.113.7 ", envelopeDomain: "bounces@Bounce.ESP.example" } });
    expect(r.auth?.every(a => a.ok)).toBe(true);
    expect(r.parts.auth).toBe(20);
  });
  it("a right legitimate verdict with no clear is a guess, even with a perfect worksheet, unless auth decides the case", () => {
    const r = gradePhish(legit, { verdict: "legitimate", actions: [], flags: [], auth });
    expect(r.guessed).toBe(true);
    const r2 = gradePhish({ ...legit, authDecisive: true }, { verdict: "legitimate", actions: [], flags: [], auth });
    expect(r2.guessed).toBe(false);
    expect(r2.score).toBe(100);
  });
  it("a clear with the right reason cites the verdict; another reason does not", () => {
    const ok = gradePhish(legit, { verdict: "legitimate", actions: [], flags: [], clears: [{ spot: "h1", reason: "aligned_auth" }] });
    expect(ok.guessed).toBe(false);
    expect(ok.clears[0].foundOn).toBe("h1");
    expect(spotMarks(ok).h1).toBe("cleared");
    const other = gradePhish(legit, { verdict: "legitimate", actions: [], flags: [], clears: [{ spot: "h1", reason: "known_thread" }] });
    expect(other.guessed).toBe(true);
    expect(other.clearMarks[0].outcome).toBe("right_spot");
  });
  it("marking an indicator as benign costs points and is a miss", () => {
    const r = gradePhish(key, { ...model, clears: [{ spot: "from", reason: "brand_owned_domain" }] });
    expect(r.clearMarks[0].outcome).toBe("indicator");
    expect(r.parts.indicators).toBe(r.max.indicators - 5);
  });
  it("up to two reasons on one spot: right when either matches, and one mark per spot", () => {
    const r = gradePhish(legit, { verdict: "legitimate", actions: [], flags: [], clears: [{ spot: "h1", reason: "known_thread" }, { spot: "h1", reason: "aligned_auth" }] });
    expect(r.guessed).toBe(false);
    expect(r.clearMarks).toHaveLength(1);
    expect(r.clearMarks[0].outcome).toBe("right");
    expect(r.clearMarks[0].reasons).toEqual(["known_thread", "aligned_auth"]);
  });
  it("optional scope values cost nothing and earn nothing (scope is graded when the learner calls it malicious)", () => {
    const k: PhishKey = { ...legit, scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["a.b@org.example"] } } };
    const r = gradePhish(k, { verdict: "malicious", actions: [], flags: [], scope: { recipients: ["a.b@org.example"] } }, "advanced");
    expect(r.parts.scope).toBe(r.max.scope);
    expect(r.scope?.find(x => x.value === "a.b@org.example")?.optional).toBe(true);
    const r2 = gradePhish(k, { verdict: "malicious", actions: [], flags: [], scope: { recipients: ["x.y@org.example"] } }, "advanced");
    expect(r2.parts.scope ?? 0).toBeLessThan(r2.max.scope ?? 0);
    // R3: a legitimate verdict collapses the step; any stray pick is ignored.
    const r3 = gradePhish(k, { verdict: "legitimate", actions: [], flags: [], clears: [{ spot: "h1", reason: "aligned_auth" }], scope: { recipients: ["x.y@org.example"] } }, "advanced");
    expect(r3.parts.scope).toBe(r3.max.scope);
  });
  it("DMARC none is its own answer (RFC 9989)", () => {
    const k3: PhishKey = { ...legit, auth: { ...auth, dmarcPolicy: "no record", dmarcResult: "none", explain: "e" } };
    const r = gradePhish(k3, { verdict: "legitimate", actions: [], flags: [], auth: { dmarcResult: "fail" } });
    expect(r.auth?.find(a => a.key === "dmarcResult")?.ok).toBe(false);
  });
});

describe("account matching in scope and targets", () => {
  it("a bare name equals the UPN with the same local part; two UPNs must match whole", () => {
    expect(sameAccount("c.lehner", "c.lehner@isarkant.de")).toBe(true);
    expect(sameAccount("C.Lehner@isarkant.de", "c.lehner@isarkant.de")).toBe(true);
    expect(sameAccount("c.lehner@other.example", "c.lehner@isarkant.de")).toBe(false);
  });
  it("picking the bare name and the UPN of one account is one pick, not an extra", () => {
    const k: PhishKey = { ...key, scope: { recipients: [], accounts: ["a.fauvel"], hosts: [] },
      actions: { required: [{ action: "reset_credentials", targets: ["a.fauvel"] }], wrong: [] } };
    const r = gradePhish(k, { ...model, actions: [{ action: "reset_credentials", targets: ["a.fauvel@fondation.example", "a.fauvel"] }],
      scope: { accounts: ["a.fauvel@fondation.example", "a.fauvel"] } }, "expert");
    expect(r.parts.scope).toBe(r.max.scope);
    expect(r.parts.actions).toBe(r.max.actions);
  });
});

describe("every shipped case", () => {
  const keys = new Map<string, PhishKey>();
  beforeAll(async () => {
    const dir = join(__dirname, "keys");
    for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
      const mod = await import(pathToFileURL(join(dir, f)).href);
      keys.set(mod.key.id, mod.key);
    }
  });
  const base = (k: PhishKey): PhishSubmission => ({ verdict: k.verdict, actions: k.actions.required.map(a => (typeof a === "string" ? a : { action: a.action, targets: a.targets })), flags: [] });

  it("a spray of every spot with one label scores below flagging nothing (every label of the channel)", () => {
    for (const c of PHISH_CASES) {
      const k = keys.get(c.id)!;
      const guess = gradePhish(k, base(k), c.level).score;
      const spots = [...caseSpots(clientCase(c)).spots.keys()];
      for (const t of Object.keys(INDICATOR_TYPES) as IndicatorType[]) {
        if (!(INDICATOR_TYPES[t].channels as readonly string[]).includes(c.channel)) continue;
        const spray = gradePhish(k, { ...base(k), flags: spots.map(spot => ({ spot, type: t })) }, c.level);
        expect(spray.score, `${c.id} sprayed with ${t}: ${spray.score} vs ${guess}`).toBeLessThan(guess);
      }
    }
  });

  it("fewer flags than required indicators never reach full indicator points", () => {
    for (const c of PHISH_CASES) {
      const k = keys.get(c.id)!;
      // R4: follow-ups count in the scope part at advanced and expert.
      const deep = c.level === "advanced" || c.level === "expert";
      const req = k.indicators.filter(i => i.weight === "required" && !(deep && i.followUp));
      if (!req.length) continue;
      const flags = req.slice(1).map(i => ({ spot: i.spots[0], type: i.type }));
      const r = gradePhish(k, { ...base(k), flags }, c.level);
      expect(r.parts.indicators, c.id).toBeLessThan(r.max.indicators);
      const full = gradePhish(k, { ...base(k), flags: req.map(i => ({ spot: i.spots[0], type: i.type })) }, c.level);
      expect(full.parts.indicators, `${c.id} model flags`).toBe(full.max.indicators);
    }
  });

  it("R4: at advanced and expert the model answer with follow-ups found scores full scope", () => {
    for (const c of PHISH_CASES) {
      const k = keys.get(c.id)!;
      if (k.verdict !== "malicious" || !(c.level === "advanced" || c.level === "expert")) continue;
      const flags = k.indicators.filter(i => i.weight === "required").map(i => ({ spot: i.spots[0], type: i.type }));
      const r = gradePhish(k, { ...base(k), flags, scope: { recipients: k.scope!.recipients, accounts: k.scope!.accounts, hosts: k.scope!.hosts } }, c.level);
      expect(r.parts.scope, c.id).toBe(r.max.scope);
      const noFollow = gradePhish(k, { ...base(k), flags: flags.filter((_, n) => !k.indicators.filter(i => i.weight === "required")[n].followUp), scope: k.scope }, c.level);
      expect(noFollow.parts.scope ?? 0, `${c.id} without follow-ups`).toBeLessThan(r.max.scope ?? 0);
    }
  });

  it("every legitimate and spam case can be cited with a clear", () => {
    for (const c of PHISH_CASES) {
      const k = keys.get(c.id)!;
      if (k.verdict === "malicious") continue;
      const cl = k.clears![0];
      const r = gradePhish(k, { ...base(k), clears: [{ spot: cl.spots[0], reason: cl.reason }] }, c.level);
      expect(r.guessed, c.id).toBe(false);
    }
  });
});

describe("tools offer only what has been found (R2 G3)", () => {
  const none = { tabs: new Set<string>(), ran: new Set<string>(), decoded: new Set<number>() };
  it("a URL found only in a log or a sandbox run is not listed before it is opened", () => {
    for (const c of PHISH_CASES.map(x => clientCase(x))) {
      const listed = new Set(urlToolEntries(c, () => false, none).map(u => u.url));
      for (const u of c.tools.urls) {
        if (listed.has(u.url)) {
          const src = urlSources(c, u.url);
          const onArtifact = collectCase(c).urls.some(x => x.url === u.url);
          expect(onArtifact || src.includes("ticket"), `${c.id} ${u.url}`).toBe(true);
        }
      }
      // With everything opened, every entry is reachable (the gate's view).
      const all = new Set(urlToolEntries(c).map(u => u.url));
      for (const u of c.tools.urls) if (!collectCase(c).qrs.includes(u.url)) expect(all.has(u.url), `${c.id} ${u.url}`).toBe(true);
    }
  });
  it("action targets grow with what is opened", () => {
    for (const c of PHISH_CASES.map(x => clientCase(x))) {
      const few = targetCandidates(c, none), all = targetCandidates(c);
      for (const k of Object.keys(few) as (keyof typeof few)[]) for (const v of few[k]) expect(all[k], `${c.id} ${k} ${v}`).toContain(v);
    }
  });
});

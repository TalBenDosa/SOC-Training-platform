/**
 * R8 playtest (2026-12-13), waves M and N: browser versions agree across records, the forged SMS text as a
 * spot, the stealer domain as a target, first-step ties, case glossary terms, record formats, the new
 * labels and actions, the staff directory and the phone-log line.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkR9Browsers, checkR9Dns, checkR9Eop, checkR9Formats, checkR9People, checkR9PhoneLogs, checkR9Terms } from "../../../scripts/phish-gate-r9";
import { PHISH_CASES } from "./cases";
import { targetCandidates } from "./collect";
import { gradePhish, GRADING_RULES, type PhishSubmission } from "./grade";
import { caseGlossary, PHISH_GLOSSARY } from "./guidance";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, specAction, type PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;
const requiredOf = (id: string) => keys.get(id)!.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction);

describe("wave M gates hold on every shipped case", () => {
  it("G56-G62 report nothing", () => {
    const out: string[] = [];
    const report = (code: string, id: string, m: string) => out.push(`${id} [${code}] ${m}`);
    for (const c of PHISH_CASES) {
      const k = keys.get(c.id);
      checkR9Browsers(c, report); checkR9Eop(c, report); checkR9Formats(c, report); checkR9Dns(c, report);
      checkR9People(c, report); checkR9PhoneLogs(c, report);
      if (k) checkR9Terms(c, k, report);
    }
    expect(out).toEqual([]);
  });
});

describe("first step: a tie in the same minute accepts either action", () => {
  it.each([
    ["voicemail-notification", ["isolate_host", "revoke_device_token", "reset_credentials"]],
    ["sso-session-page", ["reset_credentials", "revoke_cloud_credentials"]],
  ])("%s", (id, firsts) => {
    const k = keys.get(id)!;
    const sub: PhishSubmission = { verdict: "malicious", flags: [], actions: requiredOf(id) };
    for (const f of firsts) expect(gradePhish(k, { ...sub, first: f as never }, "expert").firstStep?.right, `${id} ${f}`).toBe(true);
    expect(k.firstStep!.explain).toMatch(/either|any of them/i);
  });
  it("the Decide panel states the tie rule and the aftermath rule", () => {
    expect(GRADING_RULES.some(r => /same minute|either one counts/i.test(r))).toBe(true);
    expect(GRADING_RULES.some(r => /^Aftermath labels/.test(r) && /saved and never started/.test(r))).toBe(true);
  });
});

describe("SMS: the forged sender ID counts on the forged text itself", () => {
  it("corporate-card-alert-text: spoofed_sender_id on the 10:02 text's sender prefix earns the indicator", () => {
    const k = keys.get("corporate-card-alert-text")!;
    const r = gradePhish(k, { verdict: "malicious", flags: [{ spot: "s16", type: "spoofed_sender_id" }], actions: [] }, "expert");
    expect(r.flags.find(f => f.spot === "s16")?.outcome).toBe("hit");
  });
  it("the genuine 3 December prefix is a decoy", () => {
    expect((keys.get("corporate-card-alert-text")!.decoys ?? []).some(d => ("spot" in d ? d.spot === "s15" : false))).toBe(true);
  });
});

describe("targets and actions", () => {
  it("the stealer download domain is a block_url target and offered as a candidate", () => {
    const spec = keys.get("corporate-card-alert-text")!.actions.required.find(s => typeof s !== "string" && s.action === "block_url");
    expect(spec && typeof spec !== "string" ? spec.targets : []).toContain("bauplanviewer-pro.com");
    expect(targetCandidates(caseOf("corporate-card-alert-text")).domain).toContain("bauplanviewer-pro.com");
  });
  it("the new actions exist and are wired where the testers needed them", () => {
    for (const a of ["quarantine_file", "bank_secure_line", "fix_auth_gap", "close_tune_detection", "reset_outside_account"]) expect(RESPONSE_ACTIONS).toHaveProperty(a);
    expect(requiredOf("meeting-app-download")).toContain("quarantine_file");
    expect(requiredOf("line-transfer-text")).toContain("bank_secure_line");
    expect(requiredOf("shared-file-viewer")).toContain("fix_auth_gap");
    expect(requiredOf("pump-parts-quote")).toContain("close_tune_detection");
    for (const k of keys.values()) if (k.verdict === "malicious") expect(k.actions.wrong, k.id).toContain("close_tune_detection");
  });
  it("the two new labels exist and meeting-app-download uses them", () => {
    expect(INDICATOR_TYPES).toHaveProperty("untrusted_signer");
    expect(INDICATOR_TYPES).toHaveProperty("malvertising");
    const types = keys.get("meeting-app-download")!.indicators.map(i => i.type);
    expect(types).toContain("untrusted_signer");
    expect(types).toContain("malvertising");
  });
});

describe("glossary: neutral, per case, key terms defined", () => {
  it("every advanced and expert key names key terms the case's tools really show", () => {
    for (const c of PHISH_CASES) {
      if (c.level !== "advanced" && c.level !== "expert") continue;
      const k = keys.get(c.id);
      if (!k) continue;
      const shown = new Set(caseGlossary(c).map(g => g.term));
      expect(k.keyTerms?.length, c.id).toBeGreaterThan(0);
      for (const t of k.keyTerms ?? []) expect(shown.has(t), `${c.id}: ${t}`).toBe(true);
    }
  });
  it("no glossary line leans on a verdict", () => {
    const lean = /\b(always|never) (means|a sign of)|\bproves? (it is|this is)|\bso it is (malicious|safe|legitimate)/i;
    for (const g of PHISH_GLOSSARY) expect(`${g.def} ${g.deep ?? ""}`, g.term).not.toMatch(lean);
  });
});

describe("records the products really write", () => {
  it("the beginner Workvine page carries no hosting badge; whose host it is comes from the tools (wave Q)", () => {
    const c = caseOf("network-message-page");
    const a = c.artifact;
    if (a.kind !== "web") throw new Error("web");
    expect(JSON.stringify(a)).not.toMatch(/Boxlane|bxp-badge/);
    expect(c.tools.domains.map(d => d.domain)).toEqual(expect.arrayContaining(["wvmessages.com", "wvmsg.net"]));
  });
  it("every text case says what the phone keeps", () => {
    for (const c of PHISH_CASES) if (c.artifact.kind === "sms") expect(c.tools.phoneLogs, c.id).toBeTruthy();
  });
});

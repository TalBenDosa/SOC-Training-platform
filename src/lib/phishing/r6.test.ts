/**
 * R6 playtest (2026-12-13): the expert twins, the new actions and labels, "opened but sent nothing",
 * the Decide-panel line on where a label goes, and the safe form of the AWS key id.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { PHISH_CASES } from "./cases";
import { clientCase } from "./clientCase";
import { gradePhish, GRADING_RULES } from "./grade";
import { groupedActions } from "./guidance";
import { CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, specAction, type PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const required = (id: string) => keys.get(id)!.actions.required.filter(s => typeof s === "string" || !s.optional).map(specAction);

describe("expert base rate", () => {
  it("at least 40% of expert cases are not malicious, and every channel has one", () => {
    const exp = PHISH_CASES.filter(c => c.level === "expert");
    const benign = exp.filter(c => keys.get(c.id)!.verdict !== "malicious");
    expect(benign.length / exp.length).toBeGreaterThanOrEqual(0.4);
    for (const ch of ["email", "sms", "web"] as const) expect(benign.some(c => c.channel === ch), ch).toBe(true);
  });
});

describe("new actions are wired where a real SOC needs them", () => {
  it("sso: code hosting tokens, cloud persistence hunt, management escalation", () => {
    expect(required("sso-session-page")).toEqual(expect.arrayContaining(["revoke_code_host_tokens", "hunt_cloud_persistence", "escalate_management"]));
  });
  it("speakers: the device code grant is restricted", () => {
    expect(required("speakers-checkin-invite")).toContain("restrict_device_code");
  });
  it("endpoint chains: evidence is preserved before the rebuild; the SMS stealer case blocks and hunts the hash", () => {
    expect(required("voicemail-notification")).toContain("preserve_evidence");
    expect(required("corporate-card-alert-text")).toEqual(expect.arrayContaining(["preserve_evidence", "block_hash"]));
    expect(RESPONSE_ACTIONS.block_hash.channels).toEqual(["email", "sms", "web"]);
    expect(RESPONSE_ACTIONS.block_hash.label).toMatch(/hunt/);
  });
  it("tier-1 basics are offered at beginner and intermediate", () => {
    for (const lvl of ["beginner", "intermediate"] as const) {
      const all = groupedActions(lvl, "email")!.flatMap(g => g.actions);
      expect(all).toEqual(expect.arrayContaining(["confirm_with_user", "escalate_tier2"]));
    }
  });
});

describe("labels and reasons", () => {
  it("HTML smuggling is a label and voicemail accepts it on the page rows", () => {
    expect(INDICATOR_TYPES.html_smuggling.family).toBe("Web page");
    const k = keys.get("voicemail-notification")!;
    expect(k.indicators.some(i => i.spots.includes("e1") && i.accept?.includes("html_smuggling"))).toBe(true);
  });
  it("compromised_sender covers an unknown third party", () => {
    expect(INDICATOR_TYPES.compromised_sender.label).toMatch(/unknown third party/);
  });
  it("'opened but sent nothing' on a row whose only finding is the open costs nothing", () => {
    expect(CLEAR_REASONS.opened_no_data.label).toMatch(/sent nothing/);
    // Wave P: mailbox-storage-notice's open rows now show the sender's own domain, so they carry the domain
    // findings too (G14); take any key with a row whose only finding is the open.
    const onlyOpen = (k: PhishKey) => k.indicators.find(i => i.type === "user_clicked")?.spots.find(sp => k.indicators.every(j => j.type === "user_clicked" || !j.spots.includes(sp)));
    const k = [...keys.values()].find(x => x.verdict === "malicious" && onlyOpen(x))!;
    const open = onlyOpen(k)!;
    const base = { verdict: "malicious" as const, flags: [], actions: [] };
    const a = gradePhish(k, base, "advanced");
    const b = gradePhish(k, { ...base, clears: [{ spot: open, reason: "opened_no_data" as const }] }, "advanced");
    expect(b.indicatorMath.penalty).toBe(a.indicatorMath.penalty);
    const c = gradePhish(k, { ...base, clears: [{ spot: open, reason: "usual_pattern" as const }] }, "advanced");
    expect(c.indicatorMath.penalty).toBeGreaterThan(a.indicatorMath.penalty);
  });
});

describe("spot placement", () => {
  it("the Decide panel says where each label family goes and that either place of one fact counts", () => {
    const line = GRADING_RULES.find(r => r.startsWith("Where a label goes"))!;
    expect(line).toMatch(/Sender labels/);
    expect(line).toMatch(/either place counts/);
  });
  it("the message trace is a spot and the countable fact sits on it", () => {
    const c = clientCase(PHISH_CASES.find(x => x.id === "streaming-payment-update")!);
    expect(c.tools.messageTrace?.spot).toBe("t1");
    expect(keys.get("streaming-payment-update")!.indicators.find(i => i.type === "mass_recipients")!.spots).toContain("t1");
  });
});

describe("AWS key id", () => {
  it("is a real-shaped temporary key id in the record, but no contiguous literal in the source", () => {
    const src = readFileSync(join(__dirname, "cases", "sso-session-page.ts"), "utf8");
    expect(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/.test(src)).toBe(false);
    const c = PHISH_CASES.find(x => x.id === "sso-session-page")!;
    const raw = c.tools.auditLogs!.flatMap(l => l.rows.map(r => r.raw ?? "")).join("\n");
    expect(raw).toMatch(/"accessKeyId":"ASIA[A-Z2-7]{16}"/);
    expect(raw).not.toMatch(/EXAMPLE/);
  });
});

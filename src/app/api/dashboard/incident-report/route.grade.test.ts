// QA 2026-10-17 (QA-DASH-1/2/3): the deterministic incident-report grader (the only
// grader in production, which has no AI key) passed keyword-stuffed, wrong-attack,
// evidence-free reports, and its failure feedback named the attack and the victim.
// Stage B2: the browser no longer holds (or sends) an answer, so the grader is exercised through a server
// training: a B1-format shift row (its story and answer kept server-side) and the feed as "seen" text.
import { describe, it, expect, vi } from "vitest";
import type { ShiftRow } from "@/lib/dashboard/shiftStore";

const user = { id: "11111111-1111-4111-8111-111111111111", orgId: "22222222-2222-4222-8222-222222222222", email: null, role: "analyst" };
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => user) }));
vi.mock("@/lib/ai/usage", () => ({ checkAiBudget: vi.fn(), recordAiUsage: vi.fn() }));
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => ({}) }));
vi.mock("@/lib/progress/record", () => ({ recordIncident: vi.fn(async () => true), isMissingSchema: () => false }));
const SHIFT_ID = "33333333-3333-4333-8333-333333333333";
const past = new Date(Date.now() - 5 * 60_000).toISOString();
const row = (): ShiftRow => ({
  id: SHIFT_ID, user_id: user.id, org_id: user.orgId, company_id: "nexacorp", difficulty: "easy", started_at: past, ended_at: null, session_id: null,
  stories: [{
    storyId: "clickfix-fake-captcha", title: "Fake CAPTCHA (ClickFix) to PowerShell Infostealer",
    mitre: ["T1204.004", "T1059.001", "T1555.003"],
    indicators: ["WS-SALES-1876", "a.kaplan@nexacorp.com", "185.222.58.14", "explorer.exe"],
    dealtAt: past, opensAt: past, bestScore: null, caughtAt: null,
  }],
});
vi.mock("@/lib/dashboard/shiftStore", () => ({ loadShift: vi.fn(async () => row()), saveStories: vi.fn(async () => true), saveStoriesIfUnset: vi.fn(async () => true) }));
vi.stubEnv("ANTHROPIC_API_KEY", "");

const { POST } = await import("./route");

const story = {
  company: "NexaCorp",
  shiftId: SHIFT_ID,
  storyId: "clickfix-fake-captcha",
  evidenceText: JSON.stringify([
    { hostname: "WS-SALES-1876", user_email: "a.kaplan@nexacorp.com", raw: { "process.parent.name": "explorer.exe", "destination.ip": "185.222.58.14" } },
    { hostname: "WS-SALES-1876", src_ip: "10.0.0.15" },
  ]),
};
const grade = async (summary: string) => {
  const res = await POST(new Request("https://x/api/dashboard/incident-report", { method: "POST", body: JSON.stringify({ ...story, summary }) }));
  return res.json() as Promise<{ score: number; passed: boolean; feedback: string; gaps: string[] }>;
};

describe("incident-report grader", () => {
  it("the automatic grade's feedback carries no misleading cause note (the result banner explains it)", async () => {
    const r = await grade("ClickFix on WS-SALES-1876: a.kaplan@nexacorp.com ran PowerShell to 185.222.58.14. Isolate the host; data at risk.");
    expect(r.feedback).not.toMatch(/temporarily|briefly unavailable|Note:/i);
  });

  it("refuses a report that is not in English (422, not graded), Hebrew gibberish included", async () => {
    for (const summary of [
      "מתקפת ClickFix על WS-SALES-1876: המשתמש a.kaplan@nexacorp.com הריץ PowerShell שהתחבר ל-185.222.58.14. לבודד את המחשב.",
      "דגכשדגכדגכ שדגשדגשדגשדגשדגש דכדגכדגכדגכ",
      "ClickFix on WS-SALES-1876 by a.kaplan@nexacorp.com to 185.222.58.14, לבודד the host.",
    ]) {
      const res = await POST(new Request("https://x/api/dashboard/incident-report", { method: "POST", body: JSON.stringify({ ...story, summary }) }));
      expect(res.status, summary).toBe(422);
      expect((await res.json()).error).toMatch(/English only/);
    }
  });

  it("fails a wrong-attack report with no evidence even when it says MITRE and 'laptop'", async () => {
    for (const s of [
      "Kerberos golden ticket on the laptop, per MITRE. Isolate it, data at risk.",
      "Something odd happened on a laptop per MITRE ATT&CK. Isolate it; data at risk.",
    ]) expect((await grade(s)).passed, s).toBe(false);
  });

  it("everyday process names are not evidence", async () => {
    const r = await grade("explorer.exe chrome.exe launched something. Isolate the machine. Data risk.");
    expect(r.passed).toBe(false);
  });

  it("guided-form labels do not earn the impact or action points by themselves", async () => {
    const labelsOnly = await grade("What happened: odd\nEvidence (IOCs): none\nRecommended action: tbd\nBusiness impact: tbd");
    expect(labelsOnly.passed).toBe(false);
    expect(labelsOnly.score).toBeLessThan(30);
  });

  it("an IP must match as a whole value: 10.0.0.1 is not 10.0.0.15", async () => {
    const r = await grade("ClickFix infostealer: powershell beacon to 10.0.0.1. Isolate WS-FIN-0000, revoke tokens, credential theft risk.");
    expect(r.passed).toBe(false);
  });

  it("failure feedback never names the attack or the real indicators", async () => {
    const r = await grade("odd thing on a laptop");
    const text = [r.feedback, ...r.gaps].join(" ");
    expect(text).not.toContain("ClickFix");
    expect(text).not.toContain("WS-SALES-1876");
    expect(text).not.toContain("a.kaplan");
  });

  it("a forged answer in the request is ignored: with no training the server can read, nothing passes", async () => {
    const res = await POST(new Request("https://x/api/dashboard/incident-report", { method: "POST", body: JSON.stringify({
      company: "NexaCorp", attackTitle: "Made Up", attackMitreTechniques: ["T1000"], realIndicators: ["6.6.6.6"],
      evidenceText: "6.6.6.6", summary: "Made Up attack from 6.6.6.6 (T1000). Block 6.6.6.6, isolate the host. Impact: data at risk.",
    }) }));
    expect((await res.json()).passed).toBe(false);
  });

  it("a real investigation still passes", async () => {
    const r = await grade(
      "ClickFix fake CAPTCHA: a.kaplan@nexacorp.com pasted a PowerShell command on WS-SALES-1876 (T1204.004, T1059.001), " +
      "an infostealer then sent browser credentials to 185.222.58.14. Isolate WS-SALES-1876, block 185.222.58.14, reset a.kaplan's " +
      "password and revoke sessions. Impact: stolen credentials and customer data risk.",
    );
    expect(r.passed).toBe(true);
  });
});

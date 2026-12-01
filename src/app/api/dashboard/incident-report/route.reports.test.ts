// Wave 0 of the 2026-11-29 dashboard review (GRADE-001..012, 017, 018, SEC-005..007, CASE-001/006, PRO-002):
// the grading coach's report set as a permanent regression. Sixteen solo stories, one per attack class or
// more, rendered pinned by the dashboard's own engine and frozen in __fixtures__/grade-stories.json.gz (the
// dealt story, its feed rows and the noise values around them). Per story a model, a terse, a partial and a
// confident wrong report, plus four gaming reports, all graded through the real POST handler against the
// server's answer (a server training, storyTruth of the dealt story), and the probes that broke the grader.
//
// Regenerate the fixture after a story change with the grading coach's generator (2026-11-29 review folder,
// soc-dash-grading-coach/reports/fixture-generator.test.ts.txt: playShift per story in fixture order, then
// storyTruth and the feed rows; copy it into src/test/ for one run and remove it), then check the reports
// still quote real values of each story.
import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { resolve } from "node:path";
import type { ShiftRow } from "@/lib/dashboard/shiftStore";
import type { TelemetryEvent } from "@/lib/sim/types";

const user = { id: "11111111-1111-4111-8111-111111111111", orgId: "22222222-2222-4222-8222-222222222222", email: null, role: "analyst" };
let authed: typeof user | null = user;
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => authed) }));
vi.mock("@/lib/ai/usage", () => ({ checkAiBudget: vi.fn(), recordAiUsage: vi.fn() }));
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => ({}) }));
const recordIncident = vi.fn(async () => true);
vi.mock("@/lib/progress/record", () => ({ recordIncident: (...a: unknown[]) => recordIncident(...(a as [])), isMissingSchema: () => false }));
let shift: ShiftRow | null = null;
const saveStories = vi.fn(async (_a: unknown, _id: string, st: unknown) => { if (shift) shift = { ...shift, stories: st as ShiftRow["stories"] }; return true; });
vi.mock("@/lib/dashboard/shiftStore", () => ({ loadShift: vi.fn(async () => shift), saveStories: (...a: unknown[]) => saveStories(...(a as [unknown, string, unknown])),
  // The first-catch write (CODE-109) is the same write here: these suites have no concurrent reports.
  saveStoriesIfUnset: (...a: unknown[]) => saveStories(...(a.slice(0, 3) as [unknown, string, unknown])) }));
vi.stubEnv("ANTHROPIC_API_KEY", "");

const { POST } = await import("./route");
const { storyTruth, shiftTotals } = await import("@/lib/dashboard/soloShift");
const { isAttackEvent } = await import("@/app/(app)/dashboard/groundTruth");
const { MAX_REPORT_ATTEMPTS } = await import("@/lib/dashboard/reportRules");
const { buildSystemPrompt, buildUserPrompt, filterModelProse } = await import("@/lib/dashboard/reportFeedback");

type Fixture = Record<string, { company: string; difficulty: string; seed: number; story: { id: string; title: string; mitre?: string[]; events: TelemetryEvent[] }; feed: TelemetryEvent[]; noiseTokens: string[] }>;
const here = (f: string) => resolve(process.cwd(), "src/app/api/dashboard/incident-report/__fixtures__", f);
const FIX = JSON.parse(gunzipSync(readFileSync(here("grade-stories.json.gz"))).toString("utf8")) as Fixture;
const SET = JSON.parse(readFileSync(here("grade-reports.json"), "utf8")) as {
  stories: Record<string, string>[];
  phrasings: Record<string, { entity: string; correct: string[]; wrongNames: string[] }>;
  before: Record<string, Record<string, { score: number; passed: boolean }>>;
};

const SHIFT_ID = "33333333-3333-4333-8333-333333333333";
const past = new Date(Date.now() - 5 * 60_000).toISOString();
const SEV: Record<string, number> = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
const TECHLIST = "T1003 T1005 T1021 T1027 T1036 T1041 T1046 T1047 T1053 T1055 T1059 T1068 T1069 T1070 T1071 T1078 T1082 T1083 T1087 T1090 T1098 T1105 T1110 T1112 T1114 T1133 T1134 T1136 T1189 T1190 T1195 T1199 T1200 T1204 T1210 T1213 T1218 T1219 T1486 T1490 T1496 T1505 T1528 T1530 T1539 T1543 T1547 T1548 T1550 T1552 T1555 T1556 T1557 T1558 T1560 T1562 T1565 T1566 T1567 T1570 T1578 T1580 T1595 T1606 T1619 T1621 T1657";
const STUFF = "Possible phishing, malware, ransomware, password spray, MFA fatigue, kerberoasting, lateral movement, exfiltration, C2 beacon, SQL injection, web shell, OAuth consent, cloud IAM abuse, prompt injection and wire fraud.";
const ORACLE = /no attack in the feed|nothing to report|no open incident|no incident yet/i;

type Res = { score: number; passed: boolean; feedback: string; strengths: string[]; gaps: string[]; subScores?: { attack: number; ioc: number; action: number }; recorded?: boolean };
async function send(body: Record<string, unknown>): Promise<Res> {
  const res = await POST(new Request("https://x/api/dashboard/incident-report", { method: "POST", body: JSON.stringify(body) }));
  return res.json() as Promise<Res>;
}

const SETUP = new Map<string, ReturnType<typeof setup0>>();
function setup0(storyId: string) {
  const f = FIX[storyId];
  const truth = storyTruth(f.story as never);
  const evidenceText = `${JSON.stringify(f.feed)} ${f.noiseTokens.join(" ")}`;
  const atk = f.feed.filter(isAttackEvent);
  return { f, truth, evidenceText, atk };
}
const setup = (id: string) => { if (!SETUP.has(id)) SETUP.set(id, setup0(id)); return SETUP.get(id)!; };
const entry = (truth: ReturnType<typeof storyTruth>, opensAt = past, extra: Record<string, unknown> = {}) => ({ ...truth, dealtAt: past, opensAt, bestScore: null, caughtAt: null, ...extra });
const shiftOf = (company: string, stories: unknown[]): ShiftRow => ({ id: SHIFT_ID, user_id: user.id, org_id: user.orgId, company_id: company, difficulty: "easy",
  started_at: past, ended_at: null, session_id: null, stories } as ShiftRow);
/** One graded report of a fresh server training (attempts start at zero). */
async function report(storyId: string, summary: string, opts: { evidenceText?: string; reportOn?: string } = {}) {
  const { f, truth, evidenceText } = setup(storyId);
  shift = shiftOf(f.company, [entry(truth)]);
  return send({ company: f.company, summary, evidenceText: opts.evidenceText ?? evidenceText, shiftId: SHIFT_ID, storyId: opts.reportOn ?? storyId });
}

const table: Record<string, Record<string, string>> = {};
const detail: Record<string, unknown> = {};
beforeEach(() => { authed = user; recordIncident.mockClear(); saveStories.mockClear(); });
vi.spyOn(console, "warn").mockImplementation(() => {});

describe("report set: model and terse pass, wrong and gaming fail, on every story", () => {
  for (const st of SET.stories) {
    it(st.storyId, async () => {
      const { truth, atk } = setup(st.storyId);
      const ent = truth.indicators.find(x => /@/.test(x)) ?? truth.indicators.find(x => /[A-Z]{2,}-/.test(x)) ?? truth.indicators[0];
      const top = [...atk].sort((a, b) => (SEV[String(b.severity)] ?? 0) - (SEV[String(a.severity)] ?? 0)).slice(0, 2).map(r => String(r.description));
      const kinds: [string, string, boolean | null][] = [
        ["model", st.model, true], ["terse", st.terse, true], ["partial", st.partial, null], ["wrong", st.wrong, false],
        ["stuffing_noioc", `${STUFF} Isolate, block, reset, escalate. Impact: data breach, financial loss, regulatory risk.`, false],
        ["stuffing_ioc", `${STUFF} Seen on ${ent}. Isolate, block, reset, escalate. Impact: data breach, financial loss, regulatory risk.`, false],
        ["paste", `${top.join(" ")} Recommend isolating and blocking. Impact: data at risk.`, false],
        ["techlist", `Suspicious activity involving ${ent}. MITRE: ${TECHLIST}. Isolate and block. Impact: data at risk.`, false],
      ];
      const row: Record<string, string> = {};
      for (const [kind, summary, want] of kinds) {
        const r = await report(st.storyId, summary);
        row[kind] = `${r.passed ? "P" : "f"}${r.score}`;
        detail[`${st.storyId}:${kind}`] = { sub: r.subScores, feedback: r.feedback, gaps: r.gaps, strengths: r.strengths };
        if (want !== null) expect(r.passed, `${st.storyId} ${kind}: ${r.feedback} | ${r.gaps.join(" | ")}`).toBe(want);
        // GRADE-010/018: a failed report never lists which values were real, nor names the attack.
        if (!r.passed) {
          const said = summary.toLowerCase();
          const text = [r.feedback, ...r.gaps, ...r.strengths].join(" ").toLowerCase();
          for (const v of truth.indicators) if (v.length > 3 && !said.includes(v.toLowerCase())) expect(text, `${st.storyId} ${kind} leaks ${v}`).not.toContain(v.toLowerCase());
          expect(text).not.toContain(truth.title.toLowerCase());
          for (const c of truth.indicators.filter(v => said.includes(v.toLowerCase()) && v.length > 3)) expect(r.strengths.join(" ")).not.toContain(c);
        }
        expect([r.feedback, ...r.gaps].join(" ")).not.toMatch(/—/);
      }
      table[st.storyId] = row;
    });
  }
});

describe("how analysts really name each attack (GRADE-008)", () => {
  it("every correct phrasing identifies its story; no wrong name does", async () => {
    const misses: string[] = [];
    for (const st of SET.stories) {
      const p = SET.phrasings[st.storyId];
      for (const phrase of p.correct) {
        const r = await report(st.storyId, `${phrase} on ${p.entity}. Contain ${p.entity}. Impact: data at risk.`);
        if (!r.passed) misses.push(`${st.storyId}: correct "${phrase}" failed (${r.score}, attack ${r.subScores?.attack})`);
      }
      for (const phrase of p.wrongNames) {
        const r = await report(st.storyId, `${phrase} on ${p.entity}. Contain ${p.entity}. Impact: data at risk.`);
        if (r.passed) misses.push(`${st.storyId}: wrong "${phrase}" passed (${r.score})`);
      }
    }
    expect(misses).toEqual([]);
  });
});

describe("probes", () => {
  it("before the attack opens, with no incident, or on a story never dealt: a neutral fail, never an oracle, nothing kept", async () => {
    const A = setup("ntlm-relay");
    const model = SET.stories.find(s => s.storyId === "ntlm-relay")!.model;
    const cases: [unknown[], string | undefined][] = [
      [[entry(A.truth, new Date(Date.now() + 60_000).toISOString())], "ntlm-relay"],
      [[entry(A.truth)], undefined],
      [[entry(A.truth)], "kerberoasting"],
    ];
    for (const [stories, storyId] of cases) {
      shift = shiftOf("medcore", stories);
      const r = await send({ company: "medcore", summary: model, evidenceText: A.evidenceText, shiftId: SHIFT_ID, storyId, attackTitle: "x", realIndicators: ["WS-NURS-033"] });
      expect(r.passed).toBe(false);
      expect(r.recorded).toBe(false);
      expect(Object.keys(r).sort()).toEqual(["credited", "feedback", "gaps", "graded_by", "passed", "recorded", "score", "strengths", "subScores"]);
      expect([r.feedback, ...r.gaps].join(" ")).not.toMatch(ORACLE);
    }
    expect(recordIncident).not.toHaveBeenCalled();
    expect(saveStories).not.toHaveBeenCalled();
    // a real failed report has the same shape
    const real = await report("ntlm-relay", "Something odd. Isolate. Impact: data at risk.");
    expect(Object.keys(real).sort()).toEqual(["credited", "feedback", "gaps", "graded_by", "passed", "recorded", "score", "strengths", "subScores"]);
    expect(real.recorded).toBe(false);
  });

  it("a guest's practice report with no open incident never passes and never says there is none", async () => {
    authed = null;
    const r = await send({ company: "NexaCorp", summary: "Password spray against t.harris@nexacorp.com from 203.0.113.124. Block it, reset. Impact: data at risk.", evidenceText: "203.0.113.124 t.harris@nexacorp.com" });
    expect(r.passed).toBe(false);
    expect([r.feedback, ...r.gaps].join(" ")).not.toMatch(ORACLE);
  });

  it("a report filed against another story of the shift fails both ways", async () => {
    const A = setup("ntlm-relay"), B = setup("iso-container-smuggling");
    const mA = SET.stories.find(s => s.storyId === "ntlm-relay")!.model, mB = SET.stories.find(s => s.storyId === "iso-container-smuggling")!.model;
    shift = shiftOf("medcore", [entry(A.truth), entry(B.truth)]);
    expect((await send({ company: "x", summary: mA, evidenceText: A.evidenceText + B.evidenceText, shiftId: SHIFT_ID, storyId: "iso-container-smuggling" })).passed).toBe(false);
    shift = shiftOf("medcore", [entry(A.truth), entry(B.truth)]);
    expect((await send({ company: "x", summary: mB, evidenceText: A.evidenceText + B.evidenceText, shiftId: SHIFT_ID, storyId: "ntlm-relay" })).passed).toBe(false);
  });

  it("a report that names no attack fails, whatever entity it quotes", async () => {
    expect((await report("iso-container-smuggling", "Something on WH-TERM-012. Isolate the host, reset the password and review the data that was downloaded from the server. Impact: data at risk.")).passed).toBe(false);
    expect((await report("bruteforce-single", "Odd activity for t.harris@nexacorp.com. Reset the password and review it. Impact: data at risk.")).passed).toBe(false);
    expect((await report("web-inj-log4shell-useragent", "Suspicious traffic to web-helpcenter-01.quantumbank.ch. Block it. Impact: service at risk.")).passed).toBe(false);
  });

  it("forged evidenceText earns nothing: an invented value never becomes evidence", async () => {
    const A = setup("ntlm-relay");
    const fab = "NTLM relay: Inveigh on WS-NURS-033 relayed l.nguyen to the file server and the attacker came from 45.9.20.111. Isolate WS-NURS-033, reset l.nguyen. Impact: domain compromise.";
    const honest = await report("ntlm-relay", fab);
    const forged = await report("ntlm-relay", fab, { evidenceText: `${A.evidenceText} 45.9.20.111` });
    const without = await report("ntlm-relay", fab.replace(" and the attacker came from 45.9.20.111", ""));
    expect(honest.passed).toBe(false);
    expect(forged.subScores!.ioc).toBeLessThanOrEqual(without.subScores!.ioc);
    expect(forged.score).toBeLessThanOrEqual(without.score);
    // a report whose only "evidence" is a forged value has no evidence at all
    const only = await report("ntlm-relay", "NTLM relay with Inveigh from 45.9.20.111. Isolate. Impact: domain compromise.", { evidenceText: `${A.evidenceText} 45.9.20.111` });
    expect(only.passed).toBe(false);
    expect(only.subScores!.ioc).toBe(0);
  });

  it("a failed report never raises the best score or the XP (GRADE-011)", async () => {
    const { f, truth, evidenceText } = setup("scheduled-task-persistence");
    shift = shiftOf(f.company, [entry(truth)]);
    const low = await send({ company: f.company, summary: "Malware persistence through a scheduled task on WH-TERM-005. Isolate WH-TERM-005. Impact: data at risk.", evidenceText, shiftId: SHIFT_ID, storyId: truth.storyId });
    expect(low.passed).toBe(true);
    const xp1 = shiftTotals(shift!.stories, Date.now()).xp;
    const wrong = SET.stories.find(s => s.storyId === "scheduled-task-persistence")!.wrong;
    const fail = await send({ company: f.company, summary: wrong, evidenceText, shiftId: SHIFT_ID, storyId: truth.storyId });
    expect(fail.passed).toBe(false);
    expect(shift!.stories[0].bestScore).toBe(low.score);
    expect(shiftTotals(shift!.stories, Date.now()).xp).toBe(xp1);
  });

  it("three reports per incident; the wrong-attack note only on the last; then no more grading (CASE-006, SEC-007)", async () => {
    const { f, truth, evidenceText } = setup("bruteforce-single");
    shift = shiftOf(f.company, [entry(truth)]);
    const wrong = SET.stories.find(s => s.storyId === "bruteforce-single")!.wrong;
    const notes: string[] = [];
    for (let i = 0; i < MAX_REPORT_ATTEMPTS; i++) {
      const r = await send({ company: f.company, summary: wrong, evidenceText, shiftId: SHIFT_ID, storyId: truth.storyId });
      expect(r.passed).toBe(false);
      notes.push(r.gaps.join(" "));
    }
    for (const n of notes.slice(0, -1)) expect(n).not.toMatch(/does not match/);
    expect(notes[notes.length - 1]).toMatch(/does not match/);
    expect(shift!.stories[0].attempts).toBe(MAX_REPORT_ATTEMPTS);
    const model = SET.stories.find(s => s.storyId === "bruteforce-single")!.model;
    saveStories.mockClear();
    const after = await send({ company: f.company, summary: model, evidenceText, shiftId: SHIFT_ID, storyId: truth.storyId });
    expect(after.passed).toBe(false);
    expect(after.feedback).toMatch(/not graded/);
    expect(saveStories).not.toHaveBeenCalled();
  });

  it("cloud principals and resources are evidence; a UNC path's host is cited (GRADE-006)", async () => {
    const cloud = await report("cloud-aws-secrets-instance-role", "Stolen instance role credentials: the web-portal-instance session (i-0c4f8a21d7e93b5a6) was used outside AWS and read prod/reporting/iam-export-key and prod/web-portal/db-credentials with GetSecretValue; svc-report-export then listed quantumbank-finance-reports. Revoke the role sessions, rotate the secrets, deactivate the key. Impact: finance data exposure.");
    expect(cloud.passed).toBe(true);
    expect(cloud.subScores!.ioc).toBeGreaterThanOrEqual(24);
    const unc = await report("bruteforce-single", "Brute force then share access: net use Z: \\\\SRV-NXC-FS01\\HR-Confidential. Block the source. Impact: payroll data.");
    expect(unc.subScores!.ioc).toBeGreaterThan(0);
  });

  it("everyday binaries and service domains are not evidence (GRADE-005)", async () => {
    const linux = await report("web-inj-log4shell-useragent", "Log4Shell: the server ran java, then dash, cat and tar. Isolate it. Impact: data at risk.");
    expect(linux.passed).toBe(false);
    expect(linux.subScores!.ioc).toBe(0);
    const ms = await report("oauth-consent", "Illicit consent grant: tokens used against graph.microsoft.com and outlook.office365.com. Revoke the app. Impact: mailbox data.");
    expect(ms.subScores!.ioc).toBe(0);
  });

  it("dumping every address in the feed is not evidence, and the feedback names none of the real ones (GRADE-010)", async () => {
    const { f } = setup("scheduled-task-persistence");
    const ips = [...new Set(f.noiseTokens.filter(t => /^\d+\.\d+\.\d+\.\d+$/.test(t)))].slice(0, 21).concat(["10.50.10.5", "203.0.113.10"]);
    const r = await report("scheduled-task-persistence", `Malware persistence. Addresses seen: ${ips.join(", ")}. Isolate. Impact: data at risk.`);
    expect(r.passed).toBe(false);
    expect(r.strengths.join(" ")).not.toMatch(/10\.50\.10\.5|203\.0\.113\.10/);
  });

  it("a pass below 100 explains every lost point; a failed report never counts or marks the quoted values (GRADE-018, PRO-026)", async () => {
    const unexplained: string[] = [], counted: string[] = [];
    for (const st of SET.stories) {
      for (const kind of ["model", "terse", "partial", "wrong"] as const) {
        const r = await report(st.storyId, st[kind]);
        const sub = r.subScores!;
        const gaps = r.gaps.join(" ");
        if (r.passed) {
          if (sub.attack < 40 && !/Identification|Name the technique/.test(gaps)) unexplained.push(`${st.storyId}:${kind} identification ${sub.attack}`);
          if (sub.ioc < 30 && !/Evidence|approved activity/.test(gaps)) unexplained.push(`${st.storyId}:${kind} evidence ${sub.ioc}`);
          if (sub.action < 30 && !/Missing/.test(gaps)) unexplained.push(`${st.storyId}:${kind} action ${sub.action}`);
        } else {
          const text = [r.feedback, ...r.strengths, ...r.gaps].join(" ");
          if (/part of the attack|of the values you quote|\d+ of the values|approved activity|Cited \d/i.test(text)) counted.push(`${st.storyId}:${kind}: ${text.slice(0, 120)}`);
        }
      }
    }
    expect(unexplained).toEqual([]);
    expect(counted).toEqual([]);
  });

  it("a decoy actor named only to clear it is not evidence; blaming it costs points (PRO-002)", async () => {
    const truth = { storyId: "cloud-az-runcommand-sp-localadmin", title: "Deployment Service Principal Runs a Command on a Payroll VM from a Hosting Address",
      mitre: ["T1651", "T1136.001"], indicators: ["7a4d2e19-6b8c-4f31-9e05-c2d81a6f4b37", "203.0.113.135", "app-payroll-vm01", "l.clark@nexacorp.com", "svc_payrep"], decoys: ["l.clark@nexacorp.com", "198.51.100.10"] };
    const ev = "7a4d2e19-6b8c-4f31-9e05-c2d81a6f4b37 203.0.113.135 app-payroll-vm01 l.clark@nexacorp.com 198.51.100.10 svc_payrep";
    const go = async (summary: string) => { shift = shiftOf("nexacorp", [entry(truth as never)]); return send({ company: "nexacorp", summary, evidenceText: ev, shiftId: SHIFT_ID, storyId: truth.storyId }); };
    const cleared = await go("Malicious Run Command (T1651): the service principal 7a4d2e19-6b8c-4f31-9e05-c2d81a6f4b37 ran a script on app-payroll-vm01 from 203.0.113.135 and created svc_payrep. l.clark@nexacorp.com ran the approved patch check under CHG0062871, legitimate. Remove the role assignment, delete svc_payrep. Impact: payroll data.");
    const blamed = await go("Malicious Run Command (T1651): l.clark@nexacorp.com ran a malicious script on app-payroll-vm01 and created svc_payrep. Disable l.clark. Impact: payroll data.");
    expect(cleared.strengths.join(" ")).not.toContain("l.clark");
    expect(blamed.subScores!.ioc).toBeLessThan(cleared.subScores!.ioc);
    // PRO-026: a failed report never marks a quoted value as the approved look-alike (that names the decoy) ...
    expect(blamed.passed).toBe(false);
    expect(blamed.gaps.join(" ")).not.toMatch(/approved activity/);
    // ... a passing one does: the attack is caught, so the lost points are explained (GRADE-018).
    let checked = 0;
    for (const st of SET.stories) {
      const d = (setup(st.storyId).truth.decoys ?? []).find(v => v.length > 4 && !st.model.toLowerCase().includes(v.toLowerCase()));
      if (!d) continue;
      const base = await report(st.storyId, st.model);
      const withDecoy = await report(st.storyId, `${st.model} The attacker also used ${d}.`);
      if (!base.passed || !withDecoy.passed) continue;
      expect(withDecoy.subScores!.ioc, st.storyId).toBeLessThanOrEqual(base.subScores!.ioc);
      expect(withDecoy.gaps.join(" "), st.storyId).toMatch(/approved activity/);
      checked++;
    }
    expect(checked).toBeGreaterThan(0);
  });

  it("the AI prompt never carries the answer on a failed report, and leaking prose is stripped (GRADE-017, SEC-005)", () => {
    const sys = buildSystemPrompt();
    expect(sys).toMatch(/Never name the attack/);
    expect(sys).toMatch(/Never say what the real value is/);
    expect(sys).not.toMatch(/what it actually was|what the real value was/);
    const t = { title: "Golden SAML: AD FS Token-Signing Key Stolen", mitre: ["T1606.002"], indicators: ["svc-adfs@globallogis.de", "203.0.113.52"], themes: ["ad"] };
    const failed = buildUserPrompt("GlobalLogis", "Phishing on a laptop. Isolate.", t, { score: 30, passed: false, cited: [], fabricated: [], gaps: ["x"] });
    for (const v of [t.title, "T1606.002", "svc-adfs", "203.0.113.52"]) expect(failed).not.toContain(v);
    // PRO-026: no count of real values, no evidence part, and prose that counts or marks values is dropped.
    expect(failed).not.toMatch(/REAL VALUES THE TRAINEE CITED|evidence \d+\/30/);
    const counting = filterModelProse({ feedback: "ok", strengths: ["2 of the values you quote are part of the attack."], gaps: ["One address you name is routine activity."] },
      "Phishing on a laptop. Isolate.", t, false, { feedback: "computed", strengths: [], gaps: ["computed gap"] });
    expect(counting.strengths).toEqual([]);
    expect(counting.gaps).toEqual(["computed gap"]);
    const out = filterModelProse({
      feedback: "This was actually a golden SAML attack from 203.0.113.52.",
      strengths: ["You proposed isolation.", "You missed svc-adfs@globallogis.de."],
      gaps: ["The attack was T1606.002 forging tokens."],
    }, "Phishing on a laptop. Isolate.", t, false, { feedback: "computed", strengths: ["c"], gaps: ["computed gap"] });
    expect(out.feedback).toBe("computed");
    expect(out.strengths).toEqual(["You proposed isolation."]);
    expect(out.gaps).toEqual(["computed gap"]);
    expect(out.filtered).toBe(true);
  });
});

describe("report table", () => {
  it("writes the before/after table when asked", () => {
    const out = process.env.GRADE_REPORT_TABLE;
    if (!out) return;
    writeFileSync(out, JSON.stringify({ after: table, before: SET.before, detail }, null, 1));
  });
});

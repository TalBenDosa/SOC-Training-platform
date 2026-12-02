// Regression tests for the missions QA fixes of 2026-12-02 (wave B): the code editor's own
// edits (Tab, Shift+Tab, completions) and the coaching around code: an error says what to do,
// and code that runs but does not do what it looks like gets a warning.
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { gradeMissionStep } = await import("./grade");
const { getDataset } = await import("./datasets");
import { runMissionQuery } from "./kqlCompare";
import { describeTypographyFix, kqlErrorTip, kqlQueryWarnings, normalizeTypography, sigmaFieldWarnings, yaraErrorTip } from "./codeTips";
import { parseSigma } from "./sigma";
import { compileYara } from "./yara";
import { SUPPORTED } from "./sigma/detection";
import { indentEdit, ruleCompletions } from "@/components/rooms/mission/editorOps";
import type { MissionTask } from "./types";

const all = ROOMS.flatMap(r => r.tasks.filter((t): t is MissionTask => t.type === "mission"));
const task = (id: string) => all.find(t => t.id === id)!;
const stepIndex = (t: MissionTask, id: string) => t.steps.findIndex(s => s.id === id);

const sky = getDataset("clear-sky")!.visible;
const sign = getDataset("rule-and-sign")!.visible;

function tipFor(query: string, ds = sky) {
  const r = runMissionQuery(ds, query);
  expect(r.ok, query).toBe(false);
  if (r.ok) return null;
  return kqlErrorTip(query, r.error, ds.tables);
}

describe("wave B: editor operations", () => {
  const apply = (v: string, e: ReturnType<typeof indentEdit>) => (e ? v.slice(0, e.start) + e.text + v.slice(e.end) : v);

  it("Tab without a line break in the selection inserts the indent and keeps the text", () => {
    const v = "SigninLogs";
    const e = indentEdit(v, 3, 3, false)!;
    expect(apply(v, e)).toBe("Sig  ninLogs");
    expect([e.selStart, e.selEnd]).toEqual([5, 5]);
  });
  it("Tab over several lines indents every line and keeps them selected", () => {
    const v = "SigninLogs\n| where A\n| project B";
    const e = indentEdit(v, 2, v.length, false)!;
    expect(apply(v, e)).toBe("  SigninLogs\n  | where A\n  | project B");
    expect(apply(v, e).slice(e.selStart, e.selEnd)).toBe("gninLogs\n  | where A\n  | project B");
  });
  it("Shift+Tab outdents the touched lines and never deletes code", () => {
    const v = "x\n  | where A\n    | project B";
    const e = indentEdit(v, 4, v.length, true)!;
    expect(apply(v, e)).toBe("x\n| where A\n  | project B");
    expect(indentEdit("no indent", 3, 3, true)).toBeNull();
  });
});

describe("wave B: pasted typography", () => {
  it("curly quotes, non-breaking and zero-width spaces are cleaned and the note says so", () => {
    const f = normalizeTypography("SigninLogs\u00A0| where ResultType == \u201C0\u201D\u200B");
    expect(f.text).toBe("SigninLogs | where ResultType == \"0\"");
    expect(describeTypographyFix(f)).toMatch(/Replaced 2 curly quotes.*1 non-breaking space.*removed 1 invisible/);
    expect(describeTypographyFix(normalizeTypography("plain"))).toBeNull();
  });
  it("a curly quote that reaches the engine gets a tip that names it", () => {
    expect(tipFor("SigninLogs | where ResultType == \u201C0\u201D")).toMatch(/curly quote/);
  });
});

describe("wave B: KQL errors say what to do", () => {
  it("a number for a text column: write it in quotes, with the learner's own column", () => {
    expect(tipFor("SigninLogs | where ResultType == 0")).toContain("ResultType == \"0\"");
    expect(tipFor("SigninLogs | where ResultType in (0, 50126)")).toContain("ResultType in(\"0\"");
  });
  it("the other product's time column is named", () => {
    expect(tipFor("SigninLogs | where Timestamp > ago(1d)")).toMatch(/SigninLogs has no Timestamp column; its time column is TimeGenerated/);
    expect(tipFor("DeviceProcessEvents | where TimeGenerated > ago(1d)", sign)).toMatch(/its time column is Timestamp/);
  });
  it("SQL and C habits get the KQL spelling", () => {
    expect(tipFor("SigninLogs | where IPAddress = \"1.2.3.4\"")).toMatch(/Use ==/);
    expect(tipFor("SigninLogs | where ResultType == \"0\" && IPAddress == \"1\"")).toMatch(/and, not &&/);
    expect(tipFor("SigninLogs | where ResultType == \"0\" || IPAddress == \"1\"")).toMatch(/or, not \|\|/);
    expect(tipFor("SigninLogs | where ResultType == \"0\" AND IPAddress == \"1\"")).toMatch(/lower case: write and/);
    expect(tipFor("SELECT * FROM SigninLogs")).toMatch(/not SQL/);
    expect(tipFor("SigninLogs | summarize count(distinct Location) by UserPrincipalName")).toMatch(/dcount/);
    expect(tipFor("SigninLogs | summarize count by IPAddress")).toMatch(/count\(\) with brackets/);
  });
  it("a query left unfinished says where", () => {
    expect(tipFor("SigninLogs | where ResultType == \"0\" |")).toMatch(/ends with a pipe/);
    expect(tipFor("SigninLogs | where")).toMatch(/right after 'where'/);
    expect(tipFor("SigninLogs | project UserPrincipalName,")).toMatch(/ends with a comma/);
  });
  it("an error that already has a Did you mean gets no extra line", () => {
    expect(tipFor("SigninLogs | where ResultTyp == \"0\"")).toBeNull();
  });
});

describe("wave B: code that runs but is not what it looks like", () => {
  it("a Windows path in a normal string warns about the backslash; verbatim and doubled do not", () => {
    expect(kqlQueryWarnings("DeviceProcessEvents | where FolderPath endswith \"\\bitsadmin.exe\"").join(" ")).toMatch(/backslash starts an escape/);
    expect(kqlQueryWarnings("DeviceProcessEvents | where FolderPath startswith \"C:\\Windows\\System32\"").join(" ")).toMatch(/verbatim string/);
    expect(kqlQueryWarnings("DeviceProcessEvents | where FolderPath endswith @\"\\bitsadmin.exe\"")).toEqual([]);
    expect(kqlQueryWarnings("DeviceProcessEvents | where FolderPath endswith \"\\\\bitsadmin.exe\"")).toEqual([]);
    expect(kqlQueryWarnings("print x = \"a\\nb\"")).toEqual([]);
  });
  it("a Sigma field that no event has is named, with the fields the events do have", () => {
    const t = task("sigyara-mx1");
    const src = "title: t\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    ProcessCommandLine|contains: 'transfer'\n  condition: selection\nlevel: high\n";
    const p = parseSigma(src);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const w = sigmaFieldWarnings(p.rule.searches.flatMap(s => s.fields), t.events ?? [], src);
    expect(w.join(" ")).toMatch(/no event in the test set has a field named 'ProcessCommandLine'.*CommandLine/);
    const ok = parseSigma(src.replace("ProcessCommandLine", "CommandLine"));
    if (ok.ok) expect(sigmaFieldWarnings(ok.rule.searches.flatMap(s => s.fields), t.events ?? [])).toEqual([]);
  });
  it("the Check of a Sigma rule carries the field warning", () => {
    const t = task("sigyara-mx1");
    const src = "title: t\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    ProcessCommandLine|contains: 'transfer'\n  condition: selection\nlevel: high\n";
    const g = gradeMissionStep(t, stepIndex(t, "sigma"), { source: src }, 1, 0);
    expect(g.ok).toBe(true);
    if (g.ok) expect(((g.reveal.rule as { fieldWarnings: string[] }).fieldWarnings).join(" ")).toMatch(/ProcessCommandLine/);
  });
  it("a YARA escape error says how to write the pipe name", () => {
    const src = "rule r {\n  strings:\n    $p = \"\\\\.\\pipe\\pcal_ctl\" ascii wide\n  condition:\n    $p\n}\n";
    const c = compileYara(src);
    expect(c.ok).toBe(false);
    if (!c.ok) expect(yaraErrorTip(src, c.error)).toMatch(/every backslash is written twice/);
  });
  it("a KQL error on Check carries the tip", () => {
    const t = task("sentinel-m5");
    const g = gradeMissionStep(t, stepIndex(t, "hunt"), { query: "SigninLogs | where ResultType == 50126 | distinct IPAddress" }, 1, 0);
    expect(g.ok).toBe(false);
    if (!g.ok) expect(g.error).toContain("ResultType == \"50126\"");
  });
});

describe("wave B: rule completions", () => {
  it("Sigma offers modifiers after a bar and the test set's fields elsewhere", () => {
    const mods = ruleCompletions("sigma", "    Image|", 10, ["Image", "CommandLine"], SUPPORTED).map(c => c.label);
    expect(mods).toContain("endswith");
    expect(ruleCompletions("sigma", "    Comm", 8, ["Image", "CommandLine"], SUPPORTED).map(c => c.label)).toEqual(["CommandLine"]);
  });
  it("YARA offers the rule's own string ids after a $", () => {
    const src = "rule r {\n strings:\n  $pipe = \"x\"\n  $mutex = \"y\"\n condition:\n  $p";
    expect(ruleCompletions("yara", src, src.length, [], []).map(c => c.label)).toEqual(["$pipe"]);
  });
});

describe("wave B: no reference answer is warned about", () => {
  it("every KQL reference query runs without a code warning", () => {
    for (const t of all) for (const s of t.steps) {
      if (s.kind !== "kql") continue;
      for (const q of s.answer.reference) expect(kqlQueryWarnings(q), `${t.id}/${s.id}: ${q}`).toEqual([]);
    }
  });
});

// Detection Forge "forge-run-keys": the bench is fair. The broken production rule fails, the write-step rule
// passes the morning but not the whole day, the tuned rule passes, and the shortcuts a learner might
// try (a value-name allowlist, a folder-wide filter, a filter that forgot UNC escaping) are caught by
// the hidden set or the budget.
import { describe, it, expect } from "vitest";
import { gradeMissionStep } from "../grade";
import { FORGE_RUN_KEYS_STUDY, FORGE_RUN_KEYS_WRITE, FORGE_RUN_KEYS_TUNE, FORGE_RUN_KEYS_SIGNOFF } from "./forgeRunKeys";
import { matchSigma, parseSigma } from "../sigma";
import type { MissionTask } from "../types";

const P = String.raw;
const src = (t: MissionTask) => String((t.steps[0].solution as { source?: unknown } | undefined)?.source ?? "");
const grade = (t: MissionTask, source: string) => gradeMissionStep(t, 0, { source }, 1, 0);
const pass = (t: MissionTask, source: string) => { const g = grade(t, source); return g.ok && g.correct; };
const reveal = (t: MissionTask, source: string) => { const g = grade(t, source); if (!g.ok) throw new Error(g.error); return g.reveal.rule as { falseHits: number; hiddenMissed: unknown[]; visibleWrong: string[] }; };

describe("forge-run-keys", () => {
  it("the broken production starter misses every replay event and fires on AppData software", () => {
    const starter = FORGE_RUN_KEYS_WRITE.steps[0].kind === "rule" ? FORGE_RUN_KEYS_WRITE.steps[0].starter ?? "" : "";
    const p = parseSigma(starter);
    if (!p.ok) throw new Error(p.error.message);
    const ev = FORGE_RUN_KEYS_WRITE.events ?? [];
    expect(ev.filter(e => e.label === "bad" && matchSigma(p.rule, e.fields).matched)).toEqual([]);
    expect(ev.filter(e => e.label === "good" && matchSigma(p.rule, e.fields).matched).length).toBeGreaterThan(3);
    expect(pass(FORGE_RUN_KEYS_WRITE, starter)).toBe(false);
  });

  it("the write rule passes the morning with exactly one hidden false hit, inside the budget", () => {
    expect(pass(FORGE_RUN_KEYS_WRITE, src(FORGE_RUN_KEYS_WRITE))).toBe(true);
    expect(reveal(FORGE_RUN_KEYS_WRITE, src(FORGE_RUN_KEYS_WRITE)).falseHits).toBe(1);
  });

  it("the write rule is over budget on the whole day, which is why the tune step exists", () => {
    expect(pass(FORGE_RUN_KEYS_TUNE, src(FORGE_RUN_KEYS_WRITE))).toBe(false);
  });

  it("the tuned rule passes with the Logitech value as its only false hit", () => {
    const r = reveal(FORGE_RUN_KEYS_TUNE, src(FORGE_RUN_KEYS_TUNE));
    expect(r.falseHits).toBe(1);
    expect(pass(FORGE_RUN_KEYS_TUNE, src(FORGE_RUN_KEYS_TUNE))).toBe(true);
    const p = parseSigma(src(FORGE_RUN_KEYS_TUNE));
    if (!p.ok) throw new Error(p.error.message);
    const hits = (FORGE_RUN_KEYS_TUNE.events ?? []).filter(e => e.label === "good" && matchSigma(p.rule, e.fields).matched).map(e => e.id);
    expect(hits).toEqual(["logilda"]);
  });

  it("forgetting the expanded-variable spellings misses a hidden variant", () => {
    const noEnv = src(FORGE_RUN_KEYS_WRITE).replace(/\n {6}- '%[A-Za-z]+%'/g, "");
    expect(noEnv).not.toContain("%PUBLIC%");
    expect(pass(FORGE_RUN_KEYS_WRITE, noEnv)).toBe(false);
  });

  it("a value-name allowlist is beaten by the fake OneDrive", () => {
    const byName = P`title: Run Key Not On The Allowlist
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains: '\CurrentVersion\Run'
  filter_names:
    TargetObject|endswith:
      - '\Run\OneDrive'
      - '\Run\Spotify'
      - '\Run\Discord'
      - '\Run\GLX ScanAgent'
  filter_edge:
    TargetObject|contains: '\Run\MicrosoftEdgeAutoLaunch_'
  condition: selection and not 1 of filter_*
level: high
`;
    expect(pass(FORGE_RUN_KEYS_WRITE, byName)).toBe(false);
  });

  it("a folder-wide Package Cache filter and a share-wide filter hide hidden variants", () => {
    const loose = src(FORGE_RUN_KEYS_TUNE)
      .replace(P`    Details|endswith: '-File \\\\globallogis.example\NETLOGON\mapdrives.ps1'`, P`    Details|contains: 'mapdrives.ps1'`)
      .replace(/ {4}TargetObject\|contains: '\\CurrentVersion\\RunOnce\\'\n {4}Details\|contains\|all:\n {6}- ':\\ProgramData\\Package Cache\\\{'\n {6}- '" \/burn\.runonce'/, P`    Details|contains: '\ProgramData\Package Cache\'`);
    expect(loose).toContain("mapdrives.ps1'");
    expect(loose).not.toContain("burn.runonce'");
    const r = reveal(FORGE_RUN_KEYS_TUNE, loose);
    expect(r.hiddenMissed.length).toBe(2);
  });

  it("a filter written with two backslashes for the UNC prefix never matches, so IT's script stays a false hit", () => {
    const unescaped = src(FORGE_RUN_KEYS_TUNE).replace(P`'-File \\\\globallogis`, P`'-File \\globallogis`);
    expect(pass(FORGE_RUN_KEYS_TUNE, unescaped)).toBe(false);
  });

  it("the study and sign-off steps carry checkable answers", () => {
    for (const t of [FORGE_RUN_KEYS_STUDY, FORGE_RUN_KEYS_SIGNOFF]) {
      const s = t.steps[0];
      const answer = s.solution ?? (s.kind === "fields" ? { values: Object.fromEntries(s.fields.map(f => [f.id, f.accept[0]])) } : null);
      const g = gradeMissionStep(t, 0, answer, 1, 0);
      expect(g.ok && g.correct).toBe(true);
    }
  });
});

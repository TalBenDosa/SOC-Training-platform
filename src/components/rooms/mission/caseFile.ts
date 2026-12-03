/**
 * The room's case file (engine gap G2, DESIGN 35 section 8 v2): one readable document
 * assembled from what the LEARNER submitted and passed across the room's missions.
 *
 * Client only. Its inputs are the learner's own work already on this device:
 * - the draft of each step (typed fields, report slots, queries, picks, rules),
 *   copied ONLY once the step's status is "passed";
 * - the learner's own console actions on the incidents a console step checks
 *   (ConsoleSnapshot, built by the browser, the same object the check sends);
 * - the notebook's pins and indicators.
 * It never reads the check's `reveal` (worked answers, debriefs, verdicts) and never
 * fetches anything. Grading never reads it either, so it opens no answer path.
 *
 * Pure functions only (no React, no storage): captureMission builds a mission's record,
 * assembleCaseFile turns the records into sections, caseFileMarkdown into text.
 */
import { defang } from "@/lib/missions/normalize";
import type { ConsoleSnapshot, IocType } from "@/lib/missions/types";
import type { SanitizedMissionTask, SanitizedStep } from "@/lib/missions/sanitize";

export type StepKind = SanitizedStep["kind"];
export type StepStatus = "open" | "passed" | "worked" | "skipped";

export const KIND_LABEL: Record<StepKind, string> = {
  kql: "Query", fields: "Evidence form", iocs: "Collect indicators", strings: "Strings", rule: "Rule", report: "Finding", console: "Console",
};

/** One fact in the case file: a label from the mission (public) and the learner's own value. */
export interface CaseEntry { label: string; value: string; code?: boolean }
export interface CaseStepRecord { stepId: string; kind: StepKind; status: StepStatus; entries: CaseEntry[] }
export interface CaseMissionRecord { taskId: string; heading: string; objective: string; steps: CaseStepRecord[] }
export interface CaseFileStore { missions: Record<string, CaseMissionRecord> }

/** The parts of a step's local state the case file may read. `reveal` is deliberately absent. */
export interface StepInput {
  status: StepStatus;
  draft: { query?: string; values?: Record<string, string>; picks?: string[]; source?: string; slots?: Record<string, string> };
}

const clean = (s: unknown) => (typeof s === "string" ? s.trim() : "");

function incidentEntries(id: string, s: ConsoleSnapshot | undefined): CaseEntry[] {
  if (!s) return [];
  const facts = [
    `Status: ${s.status}`,
    s.owner ? `Owner: ${s.ownerIsMe ? "you" : s.owner}` : "",
    s.severity ? `Severity: ${s.severity}` : "",
    s.classification ? `Classification: ${s.classification}` : "",
  ].filter(Boolean).join(", ");
  const out: CaseEntry[] = [{ label: `Incident ${id}`, value: facts }];
  if (clean(s.closingComment)) out.push({ label: `Incident ${id}: closing comment`, value: clean(s.closingComment) });
  (s.comments ?? []).map(clean).filter(Boolean).forEach((c, i, all) => out.push({ label: `Incident ${id}: your comment${all.length > 1 ? ` ${i + 1}` : ""}`, value: c }));
  return out;
}

/** The learner's facts for ONE passed step, labelled with the mission's own (public) labels. */
export function stepEntries(step: SanitizedStep, input: StepInput, snaps?: Record<string, ConsoleSnapshot>): CaseEntry[] {
  const d = input.draft ?? {};
  const fieldEntries = (fields: { id: string; label: string }[]) =>
    fields.map(f => ({ label: f.label, value: clean(d.values?.[f.id]) })).filter(e => e.value);
  switch (step.kind) {
    case "fields": return fieldEntries(step.fields);
    case "report": return step.slots.map(s => ({ label: s.label, value: clean(d.slots?.[s.id]) })).filter(e => e.value);
    case "kql": return clean(d.query) ? [{ label: "Query", value: clean(d.query), code: true }] : [];
    case "rule": return clean(d.source) ? [{ label: "Rule", value: clean(d.source), code: true }] : [];
    case "strings": return (d.picks ?? []).length ? [{ label: "Strings picked", value: (d.picks ?? []).join("\n"), code: true }] : [];
    case "console": return [...step.checksIncidents.flatMap(id => incidentEntries(id, snaps?.[id])), ...fieldEntries(step.fields)];
    // The indicators live in the notebook; the case file lists them in its own section.
    case "iocs": return [];
  }
}

/**
 * Builds the case-file record of one mission from its local step states. A step's facts are copied only
 * when it is passed; a step already captured as passed keeps its first capture (a passed step is final,
 * and this keeps the console facts as they were when it passed).
 */
export function captureMission(
  task: SanitizedMissionTask,
  states: StepInput[],
  snaps?: Record<string, ConsoleSnapshot>,
  prev?: CaseMissionRecord,
): CaseMissionRecord {
  const before = new Map((prev?.steps ?? []).map(s => [s.stepId, s]));
  return {
    taskId: task.id,
    heading: task.heading,
    objective: task.objective,
    steps: task.steps.map((step, i) => {
      const old = before.get(step.id);
      if (old && old.status === "passed" && old.kind === step.kind) return old;
      const st = states[i];
      const status: StepStatus = st?.status ?? "open";
      return { stepId: step.id, kind: step.kind, status, entries: status === "passed" && st ? stepEntries(step, st, snaps) : [] };
    }),
  };
}

// ─── Assembly ────────────────────────────────────────────────────────────────

export interface CaseFileStepView { title: string; entries: CaseEntry[] }
export interface CaseFileMissionSection {
  kind: "mission"; id: string; title: string; objective: string;
  passed: number; total: number; steps: CaseFileStepView[];
}
export interface CaseFileTimelineSection { kind: "timeline"; id: "timeline"; title: string; rows: { time?: string; text: string }[] }
export interface CaseFileIndicatorSection { kind: "indicators"; id: "indicators"; title: string; rows: { type: IocType; value: string; source: string }[] }
export type CaseFileSection = CaseFileMissionSection | CaseFileTimelineSection | CaseFileIndicatorSection;
export interface CaseFileDoc { sections: CaseFileSection[]; passed: number; total: number; isEmpty: boolean }

export interface CaseFileInput {
  missions: Record<string, CaseMissionRecord> | CaseMissionRecord[];
  pins?: { text: string; time?: string }[];
  iocs?: { type: IocType; value: string; source: string }[];
  /** The room's mission ids in room order, when the caller knows it. Otherwise missions sort by id (m1, m2a, m2b, m10). */
  order?: string[];
}

const byId = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" });

/**
 * Turns the stored records into the case file: one section per mission in room order (only the steps the
 * learner passed, with how many are still open), then the pinned timeline and the indicators. Copies only
 * whitelisted fields, so nothing else stored beside a record can reach the document.
 */
export function assembleCaseFile(input: CaseFileInput): CaseFileDoc {
  const list = (Array.isArray(input.missions) ? input.missions : Object.values(input.missions ?? {}))
    .filter((m): m is CaseMissionRecord => !!m && typeof m.taskId === "string" && Array.isArray(m.steps));
  const rank = new Map((input.order ?? []).map((id, i) => [id, i]));
  list.sort((a, b) => {
    const ra = rank.get(a.taskId), rb = rank.get(b.taskId);
    if (ra !== undefined && rb !== undefined) return ra - rb;
    if (ra !== undefined) return -1;
    if (rb !== undefined) return 1;
    return byId(a.taskId, b.taskId);
  });

  let passed = 0, total = 0;
  const sections: CaseFileSection[] = list.map(m => {
    const done = m.steps.filter(s => s.status === "passed");
    passed += done.length; total += m.steps.length;
    return {
      kind: "mission" as const, id: m.taskId, title: clean(m.heading) || m.taskId, objective: clean(m.objective),
      passed: done.length, total: m.steps.length,
      steps: done
        .map(s => ({
          title: `Step ${m.steps.indexOf(s) + 1}: ${KIND_LABEL[s.kind] ?? s.kind}`,
          entries: (s.entries ?? []).map(e => ({ label: clean(e.label), value: clean(e.value), ...(e.code ? { code: true } : {}) })).filter(e => e.label && e.value),
        }))
        .filter(s => s.entries.length > 0),
    };
  });

  const pins = [...(input.pins ?? [])].filter(p => clean(p.text)).sort((a, b) => (a.time ?? "").localeCompare(b.time ?? ""));
  if (pins.length) sections.push({ kind: "timeline", id: "timeline", title: "Timeline (pinned evidence)", rows: pins.map(p => ({ time: p.time, text: clean(p.text) })) });
  const iocs = (input.iocs ?? []).filter(i => clean(i.value));
  if (iocs.length) sections.push({ kind: "indicators", id: "indicators", title: "Indicators", rows: iocs.map(i => ({ type: i.type, value: clean(i.value), source: clean(i.source) })) });

  const hasFacts = sections.some(s => s.kind !== "mission" || s.steps.length > 0);
  return { sections, passed, total, isEmpty: !hasFacts };
}

/** The case file as Markdown, for copy and download. Indicators are defanged, as in the notebook. */
export function caseFileMarkdown(doc: CaseFileDoc, opts: { title?: string; caseId?: string; date?: string } = {}): string {
  const out: string[] = [`# ${opts.title ?? "Case file"}`];
  const meta = [opts.caseId ? `Case ${opts.caseId}` : "", opts.date ? `Exported ${opts.date}` : "", `${doc.passed} of ${doc.total} steps passed`].filter(Boolean);
  out.push("", meta.join(" | "));
  if (doc.isEmpty) out.push("", "Nothing passed yet. Pass a step and its facts appear here.");
  for (const s of doc.sections) {
    out.push("", `## ${s.title}`);
    if (s.kind === "mission") {
      if (s.objective) out.push("", `Deliverable: ${s.objective}`);
      if (s.passed < s.total) out.push("", `_${s.total - s.passed} of ${s.total} steps not passed yet._`);
      for (const st of s.steps) {
        out.push("", `### ${st.title}`);
        for (const e of st.entries) {
          if (e.code) out.push("", `**${e.label}**`, "", "```", e.value, "```");
          else if (e.value.includes("\n")) out.push("", `**${e.label}**`, "", e.value);
          else out.push(`- **${e.label}:** ${e.value}`);
        }
      }
    } else if (s.kind === "timeline") {
      out.push("");
      for (const r of s.rows) out.push(`- \`${r.time ?? "no time"}\` ${r.text}`);
    } else {
      out.push("");
      for (const r of s.rows) out.push(`- ${r.type}: \`${defang(r.type, r.value)}\`${r.source ? ` (${r.source})` : ""}`);
    }
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n") + "\n";
}

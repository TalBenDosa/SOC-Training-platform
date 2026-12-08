/**
 * Grades ONE step of a practical mission. Pure; runs on the server only (it
 * reads the answer fields that sanitize.ts strips). Called from
 * src/lib/rooms/grading.ts for task type "mission".
 *
 * Help ladder and XP (SPEC section 2, principle 5):
 *  - checks 1..3 that pass: full step XP, or 60% if the learner opened the
 *    second hint ("where to look"). The client reports hint use; it can only
 *    lower XP, never raise it.
 *  - after the 3rd wrong check the worked answer is released; a later pass still
 *    completes the step (it counts toward the room's pass gate) but pays 0 XP.
 *  - a query that does not run, or an empty answer, is NOT a check: it returns an
 *    error before an attempt is claimed (the submit route's dry run).
 */
import { gradeKql } from "./kqlCompare";
import { kqlErrorTip, kqlQueryWarnings, sigmaErrorTip, sigmaFieldWarnings, yaraErrorTip } from "./codeTips";
import { getDataset } from "./datasets";
import { getConsole } from "./consoles";
import { iocKey, looseText, normalizeAs, parseNumber, parseUtc, splitList, detectIocType } from "./normalize";
import { HINT2_FACTOR, WORKED_AFTER_MISSES, type ConsoleExpect, type ConsoleSnapshot, type FieldTrap, type MissionField, type MissionTask, type ReportStep, type StepWithXp, type IocType, type TextCheck } from "./types";
import { buildSample, extractStrings } from "./yara/samples";
import { compileYara, scanYara } from "./yara";
import { matchSigma, parseSigma } from "./sigma";

export type StepGrade =
  | { ok: true; correct: boolean; xpEarned: number; reveal: Record<string, unknown> }
  | { ok: false; error: string; status: number };

const MAX_TEXT = 20_000;

function fail(error: string, status = 422): StepGrade { return { ok: false, error, status }; }

// ─── Typed fields ─────────────────────────────────────────────────────────────

function fieldCorrect(f: MissionField, raw: string): boolean {
  if (f.format === "choice") return f.accept.includes(raw.trim());
  if (f.format === "int" || f.format === "number") {
    const n = parseNumber(raw);
    if (n === null) return false;
    return f.accept.some(a => { const want = parseNumber(a); return want !== null && Math.abs(n - want) <= (f.tolerance ?? 0); });
  }
  if (f.format === "utc") {
    const got = parseUtc(raw);
    if (!got) return false;
    const tol = f.tolerance ?? 0;
    return f.accept.some(a => {
      const want = parseUtc(a);
      if (!want) return false;
      if (want.kind === got.kind) return Math.abs(want.minutes - got.minutes) <= tol;
      // A bare time against a date-time: compare the time of day (the case's day is fixed), wrapping at midnight.
      const d = Math.abs((((want.minutes - got.minutes) % 1440) + 1440) % 1440);
      return Math.min(d, 1440 - d) <= tol;
    });
  }
  if (f.format === "set") {
    const norm = (s: string) => normalizeAs(f.item ?? "text", s);
    const got = new Set(splitList(raw).map(norm));
    const want = new Set(f.accept.map(norm));
    return got.size === want.size && [...want].every(v => got.has(v));
  }
  if (f.format === "text") {
    const g = looseText(raw);
    return f.accept.some(a => a.startsWith("re:") ? safeRe(a.slice(3)).test(raw.trim()) : looseText(a) === g);
  }
  const g = normalizeAs(f.format, raw);
  return f.accept.some(a => {
    const want = normalizeAs(f.format as Exclude<MissionField["format"], "set">, a);
    if (want === g) return true;
    // The same account or host written shorter or longer: d.okafor for d.okafor@corp.example,
    // WS-0412.corp.example for WS-0412. The case's names are unique, so the short form is not ambiguous.
    if (f.format === "account") return localPart(want) === localPart(g) && (!want.includes("@") || !g.includes("@"));
    if (f.format === "host") return firstLabel(want) === firstLabel(g) && (!want.includes(".") || !g.includes("."));
    return false;
  });
}

const localPart = (v: string) => v.split("@")[0];
const firstLabel = (v: string) => v.split(".")[0];

/** The same comparison as the field itself, against one trap value (format-aware: a time is never read as an IP with a port). */
function sameAsTrap(f: MissionField, trapValue: string, raw: string): boolean {
  if (looseText(trapValue) === looseText(raw)) return true;
  if (f.format === "text" || f.format === "choice") return false;
  // A set trap's value is a whole list ("a, b, c"): compare it as a set, in any order and spelling.
  const accept = f.format === "set" ? splitList(trapValue) : [trapValue];
  return fieldCorrect({ ...f, accept } as MissionField, raw);
}

/**
 * Engine gap G1: the first item trap whose value is one item of the learner's set, under the field's
 * per-item comparison. An item that is itself an accepted item never fires a trap (defence in depth:
 * the integrity gate already forbids a trap value that is accepted).
 */
function itemTrap(f: MissionField, raw: string): FieldTrap | undefined {
  if (f.format !== "set") return undefined;
  const traps = (f.traps ?? []).filter(t => t.item);
  if (!traps.length) return undefined;
  const one = (accept: string[]) => ({ ...f, format: f.item ?? "text", accept }) as MissionField;
  const items = splitList(raw).slice(0, 200).filter(it => !fieldCorrect(one(f.accept), it));
  return traps.find(t => items.some(it => looseText(t.value) === looseText(it) || fieldCorrect(one([t.value]), it)));
}

/**
 * A typed value the grader cannot read (a time it cannot parse, a number with no number in it) is
 * not a wrong answer: it is returned as an error before a check is counted, with the formats that work.
 */
function unreadableField(fields: MissionField[], values: Record<string, unknown>): string | null {
  for (const f of fields) {
    const raw = typeof values[f.id] === "string" ? (values[f.id] as string).trim() : "";
    if (!raw) continue;
    if (f.format === "utc" && !parseUtc(raw)) return `"${f.label}": can't read "${raw.slice(0, 40)}" as a time. Write it like 08:52, 2026-04-14 08:52 or copy it from the results grid. This was not counted as a check.`;
    if ((f.format === "int" || f.format === "number") && parseNumber(raw) === null) return `"${f.label}": can't read "${raw.slice(0, 40)}" as a number. Write the number, for example 4 or 1.4 GB. This was not counted as a check.`;
  }
  return null;
}

function emptyFields(fields: MissionField[], values: Record<string, unknown>): string | null {
  const empty = fields.filter(f => typeof values[f.id] !== "string" || !(values[f.id] as string).trim());
  if (!empty.length) return null;
  return `Fill in every field before checking. Still empty: ${empty.map(f => f.label).join(", ")}. This was not counted as a check.`;
}

function safeRe(p: string): RegExp {
  try { return new RegExp(p, "i"); } catch { return /$^/; }
}

// ─── Report checklist ─────────────────────────────────────────────────────────

function matches(pattern: string, text: string): boolean {
  if (pattern.startsWith("re:")) return safeRe(pattern.slice(3)).test(text);
  // A thousands separator may be a comma, a dot, a space or an apostrophe: "2,140", "2.140", "2 140".
  const norm = (s: string) => s.toLowerCase().replace(/(\d)[,. '  ](?=\d{3}\b)/g, "$1").replace(/\s+/g, " ");
  return norm(text).includes(norm(pattern));
}

function gradeReport(step: ReportStep, slots: Record<string, unknown>) {
  const perSlot = step.slots.map(s => {
    const text = typeof slots[s.id] === "string" ? (slots[s.id] as string).slice(0, MAX_TEXT) : "";
    const words = text.trim().split(/\s+/).filter(Boolean).length;
    const missing = s.checks.filter(c => !c.anyOf.some(p => matches(p, text))).map(c => c.label);
    const flagged = (s.forbidden ?? []).filter(f => matches(f.pattern, text)).map(f => f.say);
    const tooLong = words > s.maxWords;
    return { id: s.id, label: s.label, words, missing, flagged, tooLong, ok: !!text.trim() && missing.length === 0 && flagged.length === 0 && !tooLong };
  });
  return perSlot;
}

// ─── Console steps ────────────────────────────────────────────────────────────

function gradeFields(fields: MissionField[], values: Record<string, unknown>) {
  return fields.map(f => {
    const raw = typeof values[f.id] === "string" ? (values[f.id] as string).slice(0, 2000) : "";
    const ok = !!raw.trim() && fieldCorrect(f, raw);
    const trap = ok ? undefined : (f.traps?.find(t => !(t.item && f.format === "set") && sameAsTrap(f, t.value, raw)) ?? itemTrap(f, raw));
    return { id: f.id, ok, say: ok ? undefined : (trap?.say ?? f.coach) };
  });
}

const str = (v: unknown, max = MAX_TEXT) => (typeof v === "string" ? v.slice(0, max) : "");

/** The browser's snapshot of one incident, re-shaped and bounded (never trusted as sent). */
function readSnapshot(raw: unknown): ConsoleSnapshot | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  const list = (v: unknown, n: number) => (Array.isArray(v) ? v.slice(0, n) : []);
  return {
    status: str(r.status, 20), owner: typeof r.owner === "string" ? r.owner.slice(0, 200) : null, ownerIsMe: r.ownerIsMe === true,
    severity: str(r.severity, 20), classification: str(r.classification, 100) || undefined, closingComment: str(r.closingComment, 4000) || undefined,
    comments: list(r.comments, 50).map(c => str(c, 4000)),
    bookmarks: list(r.bookmarks, 30).map(b => {
      const x = (b && typeof b === "object" ? b : {}) as Record<string, unknown>;
      return {
        name: str(x.name, 200), notes: str(x.notes, 4000), columns: list(x.columns, 60).map(c => str(c, 200)), query: str(x.query, 4000),
        rows: list(x.rows, 200).map(row => Object.fromEntries(Object.entries(row && typeof row === "object" ? row as Record<string, unknown> : {}).slice(0, 60).map(([k, v]) => [k.slice(0, 200), str(v, 2000)]))),
      };
    }),
  };
}

/** True when no incident a console step checks has been changed by the learner since the console started. */
function untouched(task: MissionTask, expect: ConsoleExpect[], snaps: Record<string, unknown>): boolean {
  const spec = task.console ? getConsole(task.console) : null;
  return expect.every(e => {
    const s = readSnapshot(snaps[e.incidentId]);
    if (!s) return true;
    const start = spec?.states[e.incidentId];
    const startStatus = start?.status ?? "New";
    const startOwner = start?.owner ?? null;
    return s.status === startStatus && !s.ownerIsMe && s.owner === startOwner && !s.comments.some(c => c.trim()) && !s.bookmarks.length && !s.closingComment;
  });
}

function textMisses(checks: TextCheck[], text: string): string[] {
  return checks.filter(c => !c.anyOf.some(p => matches(p, text))).map(c => c.label);
}

/** One incident's console state against what the step expects: the problems, in the learner's words. */
function checkIncident(e: ConsoleExpect, snap: ConsoleSnapshot | null, number: string): string[] {
  const s = snap ?? { status: "New", owner: null, ownerIsMe: false, severity: "", comments: [], bookmarks: [] };
  const out: string[] = [];
  if (e.ownerIsMe && !s.ownerIsMe) out.push(`Incident ${number} is not assigned to you. Take it (Owner) before you work it: an incident without an owner is one nobody is working.`);
  if (e.status && s.status !== e.status) {
    out.push(e.status === "Active" ? `Incident ${number} is ${s.status}. Set its status to Active: you are working it, and it is not finished.`
      : e.status === "Closed" ? `Incident ${number} is still ${s.status}. Close it with a classification and a closing comment.`
      : `Incident ${number} should be ${e.status}, and it is ${s.status}.`);
  }
  if (e.classification && s.status === "Closed") {
    const c = s.classification ?? "";
    if (!e.classification.accept.includes(c)) out.push(e.classification.say?.[c] ?? e.classification.coach);
  }
  if (e.closingComment && s.status === "Closed") {
    const text = s.closingComment ?? "";
    const miss = textMisses(e.closingComment.checks, text);
    if (miss.length) out.push(`The closing comment on ${number} does not say: ${miss.join("; ")}.`);
    for (const f of e.closingComment.forbidden ?? []) if (matches(f.pattern, text)) out.push(f.say);
  }
  if (e.comment) {
    const text = s.comments.join("\n");
    if (!text.trim()) out.push(`Incident ${number} has no comment from you yet. Write what you found in a comment on the incident.`);
    else {
      const miss = textMisses(e.comment.checks, text);
      if (miss.length) out.push(`Your comments on ${number} do not say: ${miss.join("; ")}.`);
      for (const f of e.comment.forbidden ?? []) if (matches(f.pattern, text)) out.push(f.say);
    }
  }
  if (e.bookmark) {
    // A value counts when it is in the saved rows or in the query that selected them: a pivot grouped by
    // account and result has no IP column, but its `where IPAddress == ...` is what makes it the IP's pivot.
    const holds = (b: ConsoleSnapshot["bookmarks"][number], v: string) =>
      b.rows.some(r => Object.values(r).some(x => looseText(x).includes(looseText(v)))) || (!!b.query && looseText(b.query).includes(looseText(v)));
    const ok = s.bookmarks.some(b => e.bookmark!.values.every(v => holds(b, v.value)));
    if (!ok) {
      out.push(s.bookmarks.length === 0
        ? `Incident ${number} has no bookmark. Run the query, select the rows that prove the finding and add them to the incident as a bookmark.`
        : `No bookmark on ${number} holds ${e.bookmark.values.map(v => v.label).join(" and ")}. Bookmark the rows that show it.`);
    }
  }
  return out;
}

// ─── Rule steps ───────────────────────────────────────────────────────────────

type RuleRun = { name: string; label: "bad" | "good"; note?: string; matched: boolean };

/**
 * A rule passes when it matches every malicious file or event (visible and hidden) and matches
 * at most `budget` clean ones, visible and hidden together (0 when the step states no budget).
 * Clean hits inside the budget are not listed as wrong; over the budget, every one is.
 */
export function ruleVerdict(vis: RuleRun[], hid: RuleRun[], budget = 0) {
  const missed = (r: RuleRun) => r.label === "bad" && !r.matched;
  const falseHit = (r: RuleRun) => r.label === "good" && r.matched;
  const falseHits = vis.filter(falseHit).length + hid.filter(falseHit).length;
  const over = falseHits > budget;
  const correct = !vis.some(missed) && !hid.some(missed) && !over;
  return {
    correct,
    reveal: {
      visibleWrong: vis.filter(r => missed(r) || (over && falseHit(r))).map(r => r.name),
      hiddenMissed: hid.filter(missed).map(r => ({ name: r.name, note: r.note })),
      hiddenFalse: over ? hid.filter(falseHit).map(r => ({ name: r.name, note: r.note })) : [],
      hiddenTotal: hid.length,
      falseHits,
      budget,
    },
  };
}

// ─── Main ─────────────────────────────────────────────────────────────────────

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- the answer shape depends on the step kind and is narrowed per case
export function gradeMissionStep(task: MissionTask, stepIndex: number, answer: any, attemptNo: number, hintsUsed: number): StepGrade {
  const step = task.steps[stepIndex] as StepWithXp | undefined;
  if (!step) return fail("Unknown step.", 404);
  if (!answer || typeof answer !== "object") return fail("answer (object) is required.", 400);

  let correct = false;
  const reveal: Record<string, unknown> = {};

  switch (step.kind) {
    case "kql": {
      const query = typeof answer.query === "string" ? answer.query : "";
      if (!query.trim()) return fail("Write a query first.", 400);
      if (query.length > MAX_TEXT) return fail("That query is too long.", 400);
      const ds = task.dataset ? getDataset(task.dataset) : null;
      if (!ds) return fail("This mission has no data.", 500);
      const v = gradeKql(step.answer, query, ds.visible, ds.shadow);
      if (v.error) {
        const tip = kqlErrorTip(query, v.error, ds.visible.tables);
        return fail(`Your query did not run: ${v.error.message} (line ${v.error.line}).${tip ? ` ${tip}` : ""} Fix it and run it before you check.`, 422);
      }
      correct = v.pass;
      reveal.feedback = correct ? v.feedback : [...kqlQueryWarnings(query), ...v.feedback];
      if (v.overfit) reveal.overfit = true;
      break;
    }

    case "fields": {
      const values = answer.values && typeof answer.values === "object" ? answer.values as Record<string, unknown> : null;
      if (!values) return fail("values (object) is required.", 400);
      if (step.fields.every(f => typeof values[f.id] !== "string" || !(values[f.id] as string).trim())) return fail("Fill in at least one field.", 400);
      const missing = emptyFields(step.fields, values);
      if (missing) return fail(missing, 400);
      const unreadable = unreadableField(step.fields, values);
      if (unreadable) return fail(unreadable, 400);
      const per = gradeFields(step.fields, values);
      correct = per.every(p => p.ok);
      reveal.fields = per;
      break;
    }

    case "iocs": {
      const rows = Array.isArray(answer.iocs) ? answer.iocs.slice(0, 60) : null;
      if (!rows || rows.length === 0) return fail("Add indicators to the notebook first.", 400);
      const typed: { type: IocType; key: string; raw: string }[] = [];
      for (const r of rows) {
        const raw = typeof r?.value === "string" ? r.value.slice(0, 2048) : "";
        if (!raw.trim()) continue;
        const type = (typeof r?.type === "string" ? r.type : detectIocType(raw)) as IocType | null;
        if (!type) continue;
        typed.push({ type, key: iocKey(type, raw), raw });
      }
      const keysOf = (value: string, type?: IocType) => {
        const t = type ?? detectIocType(value);
        return t ? iocKey(t, value) : value.trim().toLowerCase();
      };
      const have = new Set(typed.map(t => t.key));
      const found = step.expect.filter(e => have.has(keysOf(e.value, e.type)));
      const missing = step.expect.filter(e => !have.has(keysOf(e.value, e.type))).map(e => e.label);
      const flagged = step.forbidden.filter(f => have.has(keysOf(f.value))).map(f => ({ value: typed.find(t => t.key === keysOf(f.value))?.raw ?? f.value, say: f.say }));
      correct = missing.length === 0 && flagged.length === 0;
      reveal.iocs = { found: found.length, total: step.expect.length, missing, flagged };
      break;
    }

    case "strings": {
      const picks = Array.isArray(answer.picks) ? answer.picks.filter((p: unknown) => typeof p === "string").slice(0, 40) as string[] : null;
      if (!picks || picks.length === 0) return fail("Pick at least one string.", 400);
      const samples = task.samples ?? [];
      const sample = samples[step.sample];
      if (!sample) return fail("This mission has no sample.", 500);
      const counts = stringCorpusCounts(task);
      const sampleStrings = new Set(extractStrings(buildSample(sample.spec).bytes).map(s => s.value));
      const per = picks.map(p => {
        const c = counts.get(p);
        const inSample = sampleStrings.has(p);
        const ok = inSample && !!c && c.good === 0 && c.bad >= step.minBad;
        return { value: p, ok, good: c?.good ?? 0, bad: c?.bad ?? 0, inSample };
      });
      const goodPicks = per.filter(p => p.ok).length;
      correct = goodPicks >= step.minPicks && per.every(p => p.ok);
      reveal.picks = per;
      reveal.need = step.minPicks;
      break;
    }

    case "rule": {
      const source = typeof answer.source === "string" ? answer.source : "";
      if (!source.trim()) return fail("Write the rule first.", 400);
      if (source.length > 64_000) return fail("That rule is too long.", 400);
      if (step.language === "yara") {
        const compiled = compileYara(source);
        if (!compiled.ok) {
          const tip = yaraErrorTip(source, compiled.error);
          return fail(`Your rule did not compile: line ${compiled.error.line}: ${compiled.error.message}${tip ? `. ${tip}` : ""}`, 422);
        }
        const visible = task.samples ?? [];
        const hidden = step.hidden.samples ?? [];
        const run = (s: { label: "bad" | "good"; name: string; note?: string; spec: Parameters<typeof buildSample>[0] }) => {
          const built = buildSample(s.spec);
          return { name: s.name, label: s.label, note: s.note, matched: scanYara(compiled.rules, built.bytes, built.filesize).matched };
        };
        const v = ruleVerdict(visible.map(run), hidden.map(run), step.fpBudget);
        correct = v.correct;
        reveal.rule = v.reveal;
      } else {
        const parsed = parseSigma(source);
        if (!parsed.ok) {
          const tip = sigmaErrorTip(source, parsed.error);
          return fail(`Your rule did not parse: line ${parsed.error.line}: ${parsed.error.message}${tip ? `. ${tip}` : ""}`, 422);
        }
        const run = (e: { id: string; label: "bad" | "good"; note?: string; fields: Record<string, unknown> }) => ({ id: e.id, label: e.label, note: e.note, matched: matchSigma(parsed.rule, e.fields).matched });
        const v = ruleVerdict((task.events ?? []).map(run).map(r => ({ ...r, name: r.id })), (step.hidden.events ?? []).map(run).map(r => ({ ...r, name: r.id })), step.fpBudget);
        correct = v.correct;
        reveal.rule = {
          ...v.reveal,
          unit: "event",
          warnings: parsed.warnings,
          fieldWarnings: sigmaFieldWarnings(parsed.rule.searches.flatMap(x => x.fields), task.events ?? [], source),
        };
      }
      break;
    }

    case "console": {
      const values = answer.values && typeof answer.values === "object" ? answer.values as Record<string, unknown> : {};
      const snaps = answer.console && typeof answer.console === "object" ? answer.console as Record<string, unknown> : {};
      const fields = step.fields ?? [];
      const typed = fields.some(f => typeof values[f.id] === "string" && (values[f.id] as string).trim());
      if (!typed && !step.expect?.length) return fail("Fill in at least one field.", 400);
      if (!typed && !Object.keys(snaps).length) return fail("Do the work in the console first.", 400);
      if (!typed && step.expect?.length && untouched(task, step.expect, snaps)) return fail("Do the work in the console first: the incidents this step checks are as the console started. This was not counted as a check.", 400);
      if (typed) {
        const missing = emptyFields(fields, values);
        if (missing) return fail(missing, 400);
      }
      const unreadable = unreadableField(fields, values);
      if (unreadable) return fail(unreadable, 400);
      const per = gradeFields(fields, values);
      const numberOf = (id: string) => id.replace(/^inc-/, "");
      const incidents = (step.expect ?? []).map(e => {
        const problems = checkIncident(e, readSnapshot(snaps[e.incidentId]), numberOf(e.incidentId));
        return { incident: numberOf(e.incidentId), ok: problems.length === 0, problems };
      });
      correct = per.every(p => p.ok) && incidents.every(i => i.ok);
      if (fields.length) reveal.fields = per;
      if (incidents.length) reveal.console = incidents;
      break;
    }

    case "report": {
      const slots = answer.slots && typeof answer.slots === "object" ? answer.slots as Record<string, unknown> : null;
      if (!slots || step.slots.every(s => typeof slots[s.id] !== "string" || !(slots[s.id] as string).trim())) return fail("Write the finding first.", 400);
      const per = gradeReport(step, slots);
      correct = per.every(p => p.ok);
      reveal.slots = per;
      break;
    }
  }

  const misses = correct ? attemptNo - 1 : attemptNo;
  const workedOut = misses >= WORKED_AFTER_MISSES;
  let xpEarned = 0;
  if (correct) {
    // The attempt that passes after the worked answer was shown pays nothing.
    const sawWorked = attemptNo - 1 >= WORKED_AFTER_MISSES;
    xpEarned = sawWorked ? 0 : Math.round(step.xp * (hintsUsed >= 2 ? HINT2_FACTOR : 1));
  }
  if (correct || workedOut) {
    reveal.worked = step.worked;
    reveal.debrief = step.debrief;
  }
  reveal.misses = misses;
  return { ok: true, correct, xpEarned, reveal };
}

/** For every string in the mission's samples: in how many bad and good files (visible and hidden) it appears. */
export function stringCorpusCounts(task: MissionTask): Map<string, { bad: number; good: number }> {
  const all = [...(task.samples ?? [])];
  for (const s of task.steps) if (s.kind === "rule") all.push(...(s.hidden.samples ?? []));
  const out = new Map<string, { bad: number; good: number }>();
  for (const s of all) {
    const seen = new Set(extractStrings(buildSample(s.spec).bytes).map(x => x.value));
    for (const v of seen) {
      const c = out.get(v) ?? { bad: 0, good: 0 };
      if (s.label === "bad") c.bad++; else c.good++;
      out.set(v, c);
    }
  }
  return out;
}

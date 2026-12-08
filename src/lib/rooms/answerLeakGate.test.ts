// Gate: no graded answer is printed where the learner sees it before the task.
//
// The room review (2026-12-08) found graded answers printed in the same room's
// warm-up labs, briefings, drills, hints, try chips, station labels and reading
// checkpoints (for example quiet-installer's `grep -i trellis` chip, plugin-night's
// `where` hint naming the rogue admin, email-protocols-forensics' r3 checkpoint
// printing the flag). Everything checked here ships to the browser before the
// graded task is answered.
//
// Answers checked: flag answers, query_fill blank answers, and mission field
// `accept` values (not `re:` patterns, not `choice` options, which the learner
// is shown anyway). Only values of 4+ characters that are not common words or
// query-language keywords count, matched case-insensitively on token boundaries.
//
// Places checked, same room only:
//  - the Operation Mode experience: briefing lines, mission line, stations
//    (label, tagline, topic), personas and every lab/drill (`briefings`);
//  - mission steps: `hint`, `where`, `try` chips, `starter`;
//  - flag `hint`;
//  - reading checkpoints: question and options.
//
// Known failures sit in answerLeakGate.allowlist.json so this gate does not block
// unrelated merges while the room agents fix them. Remove an entry when its room
// is fixed; the main session empties the list after the wave-1 merge. A NEW leak
// (not on the list) fails the test.
import { describe, it, expect, vi } from "vitest";
import allowlist from "./answerLeakGate.allowlist.json";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { getRoomExperience } = await import("./experience");

type Room = (typeof ROOMS)[number];

/** Common words and query-language keywords: printing these is teaching, not leaking. */
const COMMON = new Set(`
about above after again against also always another because been before being below between both
could does down during each every first from have having here into just like little made make many
more most much must never next only other over same should some such than that their them then
there these they this those through under until very want were what when where which while will
with would your yes none null true false high medium low critical informational info warning error
user users host hosts admin allow allowed deny denied block blocked drop pass fail failed failure
success successful time date name type value count field fields table event events alert alerts
file files process service account accounts network email mail login logon logoff sign signin
escalate escalated benign malicious suspicious clean contain isolate reset close closed open
where summarize project extend stats sort order limit take join union let and or not by in has
contains startswith endswith matches regex distinct count() dcount() sum() avg() min() max()
make_set() bin() ago() now() table eval rename search index sourcetype rex lookup dedup head tail
stdev avg sum comment find sudo nocase ascii wide base64 condition strings meta rule system notice
powershell containment eradication recovery detection preparation identification lessons
`.split(/\s+/).filter(Boolean));

function isSpecific(v: string): boolean {
  const s = v.trim();
  if (s.length < 4) return false;
  if (s.startsWith("re:")) return false;
  return !COMMON.has(s.toLowerCase());
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Case-insensitive, and not glued to a longer token (so "find" does not match "finding"). */
function contains(haystack: string, needle: string): boolean {
  const n = needle.trim();
  const left = /^[A-Za-z0-9_]/.test(n) ? "(?<![A-Za-z0-9_])" : "";
  const right = /[A-Za-z0-9_]$/.test(n) ? "(?![A-Za-z0-9_])" : "";
  return new RegExp(left + esc(n) + right, "i").test(haystack);
}

interface Answer { task: string; value: string }
interface Place { where: string; text: string }

function answersOf(room: Room): Answer[] {
  const out: Answer[] = [];
  for (const t of room.tasks) {
    if (t.type === "flag") out.push({ task: t.id, value: t.answer });
    if (t.type === "query_fill") for (const b of t.blanks) for (const a of b.answers) out.push({ task: `${t.id}/${b.id}`, value: a });
    if (t.type === "mission") for (const st of t.steps) {
      if (st.kind !== "fields") continue;
      for (const f of st.fields) {
        if (f.format === "choice") continue;
        for (const a of f.accept) {
          // A set field's accept value is a whole list: check each item.
          const items = f.format === "set" ? a.split(/[\n,]+/) : [a];
          for (const it of items) out.push({ task: `${t.id}/${st.id}/${f.id}`, value: it.trim() });
        }
      }
    }
  }
  return out.filter(a => isSpecific(a.value));
}

/** Strings of an object tree, skipping media URLs. */
function strings(node: unknown, out: string[] = []): string[] {
  if (typeof node === "string") { if (!/^(https?:)?\/\//.test(node) && !/\.(mp4|vtt|png|jpg|webp|svg)$/i.test(node)) out.push(node); }
  else if (Array.isArray(node)) node.forEach(n => strings(n, out));
  else if (node && typeof node === "object") Object.entries(node).forEach(([k, v]) => { if (k !== "story") strings(v, out); });
  return out;
}

function placesOf(room: Room): Place[] {
  const out: Place[] = [];
  const exp = getRoomExperience(room.id, room.tasks.map(t => t.id));
  if (exp) {
    out.push({ where: "briefing", text: [...exp.briefing, exp.mission].join("\n") });
    for (const s of exp.stations) out.push({ where: `station ${s.id}`, text: [s.label, s.tagline, s.topic ?? ""].join("\n") });
    for (const [taskId, labs] of Object.entries(exp.briefings ?? {})) labs.forEach((l, i) => out.push({ where: `lab ${taskId}#${i + 1}`, text: strings(l).join("\n") }));
    for (const [taskId, p] of Object.entries(exp.personas ?? {})) out.push({ where: `persona ${taskId}`, text: strings(p).join("\n") });
  }
  for (const t of room.tasks) {
    if (t.type === "flag" && t.hint) out.push({ where: `hint ${t.id}`, text: t.hint });
    if (t.type === "reading" && t.checkpoint) out.push({ where: `checkpoint ${t.id}`, text: [t.checkpoint.question, ...t.checkpoint.options].join("\n") });
    if (t.type === "mission") for (const st of t.steps) {
      out.push({ where: `hint ${t.id}/${st.id}`, text: st.hint });
      out.push({ where: `where ${t.id}/${st.id}`, text: st.where });
      if (st.try?.length) out.push({ where: `try ${t.id}/${st.id}`, text: st.try.join("\n") });
      if (st.kind === "kql" && st.starter) out.push({ where: `starter ${t.id}/${st.id}`, text: st.starter });
    }
  }
  return out;
}

/** One line per leak: "roomId | answer task | value | place". */
function leaks(): string[] {
  const out = new Set<string>();
  for (const room of ROOMS) {
    const answers = answersOf(room);
    if (!answers.length) continue;
    const places = placesOf(room);
    for (const a of answers) for (const p of places) {
      if (contains(p.text, a.value)) out.add(`${room.id} | ${a.task} | ${a.value} | ${p.where.replace(/#\d+$/, "")}`);
    }
  }
  return [...out].sort();
}

describe("answer leak gate: graded answers do not appear in labs, hints, chips, stations or checkpoints", () => {
  const found = leaks();
  const allowed = new Set<string>(allowlist.entries);

  it("finds no leak beyond the allow-list of known failures", () => {
    const fresh = found.filter(l => !allowed.has(l));
    expect(fresh, "new answer leaks (fix the room, never weaken the graded task)").toEqual([]);
  });

  it("reports allow-list entries that are fixed (remove them)", () => {
    const now = new Set(found);
    const stale = [...allowed].filter(l => !now.has(l));
    if (stale.length) console.warn(`answerLeakGate: ${stale.length} allow-list entries no longer fail; remove them:\n${stale.join("\n")}`);
    expect(Array.isArray(allowlist.entries)).toBe(true);
  });

  it("the matcher respects token boundaries and the common-word filter", () => {
    expect(contains("a finding was made", "find")).toBe(false);
    expect(contains("run grep -i trellis now", "trellis")).toBe(true);
    expect(contains("conn_state=\"REJ\" | stats", "conn_state=\"REJ\"")).toBe(true);
    expect(isSpecific("where")).toBe(false);
    expect(isSpecific("svc-data")).toBe(true);
    expect(isSpecific("re:^abc$")).toBe(false);
  });
});

// Used by the main session to regenerate the list: `ANSWER_LEAK_DUMP=1 vitest run answerLeakGate`.
if (process.env.ANSWER_LEAK_DUMP) console.log(JSON.stringify({ entries: leaks() }, null, 2));

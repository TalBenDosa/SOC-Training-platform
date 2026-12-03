// A trap is coaching for a specific wrong turn. It must never fire on a right answer: a learner whose
// filter is already correct and who is told to change it loses trust in every message after that
// (missions QA 2026-12-02, findings 3-4). This gate checks every mission in the curriculum:
//  - no KQL `ifQuery` trap matches a reference query or a query in the worked answer;
//  - no field trap value is itself an accepted value of that field;
//  - an item trap (G1, `item: true`) sits on a `set` field, its value is not an accepted item, and it fires
//    when added to the accepted set (so it is reachable and never swallowed by an accepted item);
//  - the worked answer of every KQL step passes the grader (the learner who copies it can finish).
import { describe, it, expect, vi } from "vitest";

vi.mock("server-only", () => ({}));
const { ROOMS } = await import("@/data/rooms");
const { gradeMissionStep } = await import("./grade");
import type { MissionTask } from "./types";

const missions: { roomId: string; task: MissionTask }[] = ROOMS.flatMap(r =>
  r.tasks.filter((t): t is MissionTask => t.type === "mission").map(task => ({ roomId: r.id, task })));

/** The fenced code blocks of a worked answer. */
function codeBlocks(md: string | undefined): string[] {
  if (!md) return [];
  return [...md.matchAll(/```[a-z]*\n?([\s\S]*?)```/g)].map(m => m[1].trim()).filter(Boolean);
}

const looksLikeKql = (q: string) => /^\s*[A-Za-z_]+\s*(\n\s*)?\|/.test(q);

describe("mission traps never fire on a right answer", () => {
  for (const { roomId, task } of missions) {
    task.steps.forEach((step, i) => {
      if (step.kind === "kql") {
        const traps = (step.answer.traps ?? []).filter(t => t.ifQuery);
        const rights = [...step.answer.reference, ...codeBlocks(step.worked).filter(looksLikeKql)];
        it(`room ${roomId} ${task.id} step ${i + 1} (${step.id}): no query trap matches a right query`, () => {
          for (const q of rights) {
            for (const t of traps) {
              expect(new RegExp(t.ifQuery!, "i").test(q), `trap /${t.ifQuery}/ fires on: ${q}`).toBe(false);
            }
          }
        });
        it(`room ${roomId} ${task.id} step ${i + 1} (${step.id}): the worked queries pass`, () => {
          for (const q of codeBlocks(step.worked).filter(looksLikeKql)) {
            const g = gradeMissionStep(task, i, { query: q }, 1, 0);
            expect(g.ok && g.correct, `worked query fails: ${q}`).toBe(true);
          }
        });
      }
      const fields = step.kind === "fields" ? step.fields : step.kind === "console" ? step.fields ?? [] : [];
      if (fields.some(f => f.traps?.length)) {
        it(`room ${roomId} ${task.id} step ${i + 1} (${step.id}): no field trap is an accepted value`, () => {
          for (const f of fields) {
            for (const t of f.traps ?? []) {
              if (t.item) continue; // item traps: their own test below
              const values = Object.fromEntries(fields.map(o => [o.id, o.id === f.id ? t.value : (o.format === "set" ? o.accept.join(", ") : o.accept.find(a => !a.startsWith("re:")) ?? "x")]));
              const g = gradeMissionStep(task, i, { values, console: {} }, 1, 0);
              if (!g.ok) continue; // unreadable in this format: cannot be confused with a right value
              const per = (g.reveal.fields as { id: string; ok: boolean }[]).find(p => p.id === f.id)!;
              expect(per.ok, `field ${f.id}: trap value "${t.value}" is accepted`).toBe(false);
            }
          }
        });
      }
      if (fields.some(f => f.traps?.some(t => t.item))) {
        it(`room ${roomId} ${task.id} step ${i + 1} (${step.id}): item traps are on set fields, not accepted, and fire`, () => {
          const rightOf = (o: (typeof fields)[number]) => (o.format === "set" ? o.accept.join(", ") : o.accept.find(a => !a.startsWith("re:")) ?? "x");
          for (const f of fields) {
            for (const t of (f.traps ?? []).filter(x => x.item)) {
              expect(f.format, `field ${f.id}: item trap "${t.value}" on a ${f.format} field`).toBe("set");
              const values = Object.fromEntries(fields.map(o => [o.id, o.id === f.id ? `${rightOf(o)}, ${t.value}` : rightOf(o)]));
              const g = gradeMissionStep(task, i, { values, console: {} }, 1, 0);
              expect(g.ok, `field ${f.id}: item trap "${t.value}" makes the answer unreadable`).toBe(true);
              if (!g.ok) continue;
              const per = (g.reveal.fields as { id: string; ok: boolean; say?: string }[]).find(p => p.id === f.id)!;
              expect(per.ok, `field ${f.id}: the accepted set plus "${t.value}" is accepted`).toBe(false);
              expect(per.say, `field ${f.id}: item trap "${t.value}" does not fire (is it an accepted item?)`).toBe(t.say);
            }
          }
        });
      }
    });
  }
});

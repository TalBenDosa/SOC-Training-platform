import { describe, it, expect } from "vitest";
import { planPaceChange, applyPaceToTimeline, isPaceNoise, rngFrom, sanitizePace, paceOf, gapForPace, logsPerMinOf, type PaceRow } from "./pace";

const noise = (i: number, due: number): PaceRow => ({ id: `n${i}`, channel: "feed", due_offset_ms: due, status: "pending", body: { id: `b${i}`, description: `routine ${i}` }, expected_action: { origin: "noise", expected_verdict: "benign" } });
const attack = (i: number, due: number): PaceRow => ({ id: `a${i}`, channel: "feed", due_offset_ms: due, status: "pending", body: { id: `x${i}` }, expected_action: { origin: "story", expected_verdict: "tp", incident_id: "story:s1" } });
const inject = (due: number): PaceRow => ({ id: "inj", channel: "inject", due_offset_ms: due, status: "pending", body: {}, expected_action: { kind: "ticket" } });

function shift(): PaceRow[] {
  const rows: PaceRow[] = [];
  for (let i = 0; i < 100; i++) rows.push(noise(i, i * 15_000));            // 25 min of noise, 4 a minute
  for (let i = 0; i < 6; i++) rows.push(attack(i, 300_000 + i * 60_000));
  rows.push(inject(600_000));
  return rows;
}

describe("log pace dial", () => {
  it("only routine noise is pace noise", () => {
    expect(isPaceNoise(noise(1, 0))).toBe(true);
    expect(isPaceNoise(attack(1, 0))).toBe(false);
    expect(isPaceNoise(inject(0))).toBe(false);
    expect(isPaceNoise({ channel: "feed", body: {}, expected_action: { origin: "noise", expected_verdict: "fp" } })).toBe(false);
    expect(isPaceNoise({ channel: "feed", body: {}, expected_action: { origin: "noise", expected_verdict: "benign", is_baseline: true } })).toBe(false);
    expect(isPaceNoise({ channel: "feed", body: {}, expected_action: { origin: "itsm", expected_verdict: "benign" } })).toBe(false);
    expect(isPaceNoise({ channel: "feed", body: {}, expected_action: { origin: "noise", expected_verdict: "benign", supports_inject: "m1" } })).toBe(false);
  });

  it("slowing down holds back future noise evenly and never touches attacks or rows about to arrive", () => {
    const rows = shift();
    const elapsed = 600_000;   // 10 min in
    const plan = planPaceChange(rows, elapsed, 3, 1, rngFrom("t"));
    const future = rows.filter(r => isPaceNoise(r) && r.due_offset_ms > elapsed + 10_000);
    expect(plan.skip.length).toBe(future.length - Math.round(future.length * 0.5));
    expect(plan.insert).toHaveLength(0);
    const skipped = new Set(plan.skip);
    for (const r of rows) {
      if (skipped.has(r.id)) { expect(isPaceNoise(r)).toBe(true); expect(r.due_offset_ms).toBeGreaterThan(elapsed + 10_000); }
    }
    // Evenly: no long run of skipped rows in a row.
    const order = future.map(r => skipped.has(r.id));
    let run = 0, worst = 0;
    for (const s of order) { run = s ? run + 1 : 0; worst = Math.max(worst, run); }
    expect(worst).toBeLessThanOrEqual(1);
  });

  it("speeding up after a slow-down restores the held rows before adding copies", () => {
    const rows = shift();
    const slow = planPaceChange(rows, 0, 3, 2, rngFrom("a"));
    const after = rows.map(r => slow.skip.includes(r.id) ? { ...r, status: "skipped", skip_reason: "pace" } : r);
    const back = planPaceChange(after, 0, 2, 3, rngFrom("b"));
    expect(back.restore.length).toBe(slow.skip.length);
    expect(back.insert).toHaveLength(0);
    expect(back.skip).toHaveLength(0);
  });

  it("speeding up past the sized pace adds copies with new ids, spread over the rest of the shift", () => {
    const rows = shift();
    const elapsed = 300_000;
    const plan = planPaceChange(rows, elapsed, 3, 5, rngFrom("c"));
    const future = rows.filter(r => isPaceNoise(r) && r.due_offset_ms > elapsed + 10_000);
    expect(plan.insert.length).toBe(future.length);
    const lastDue = Math.max(...future.map(r => r.due_offset_ms));
    const ids = new Set(rows.map(r => String(r.body.id)));
    for (const x of plan.insert) {
      expect(x.due_offset_ms).toBeGreaterThan(elapsed + 10_000);
      expect(x.due_offset_ms).toBeLessThanOrEqual(lastDue);
      expect(ids.has(String(x.body.id))).toBe(false);
      expect(String(x.body.id)).toMatch(/^e[0-9a-f]{12}$/);
      expect(isPaceNoise({ channel: x.channel, body: x.body, expected_action: x.expected_action })).toBe(true);
    }
    // Spread: both halves of the remaining shift get copies.
    const mid = (elapsed + lastDue) / 2;
    expect(plan.insert.some(x => x.due_offset_ms < mid)).toBe(true);
    expect(plan.insert.some(x => x.due_offset_ms > mid)).toBe(true);
  });

  it("repeated moves do not drift: 3 → 5 → 3 lands back on the sized amount", () => {
    let rows = shift();
    const up = planPaceChange(rows, 0, 3, 5, rngFrom("d"));
    rows = [...rows, ...up.insert.map((x, i) => ({ ...x, id: `c${i}`, status: "pending" }))];
    const down = planPaceChange(rows, 0, 5, 3, rngFrom("e"));
    const liveNoise = rows.filter(r => isPaceNoise(r) && !down.skip.includes(r.id) && r.due_offset_ms > 10_000).length;
    const baseNoise = shift().filter(r => isPaceNoise(r) && r.due_offset_ms > 10_000).length;
    expect(liveNoise).toBe(baseNoise);
  });

  it("the same level is a no-op", () => {
    expect(planPaceChange(shift(), 0, 3, 3)).toEqual({ skip: [], restore: [], insert: [] });
  });

  it("applies at /start: level 3 unchanged, 1 thinner, 5 denser, attacks always kept", () => {
    const tl = shift().map(r => ({ due_offset_ms: r.due_offset_ms, channel: r.channel as "feed" | "inject", body: r.body, answer: r.expected_action ?? undefined }));
    expect(applyPaceToTimeline(tl, 3, rngFrom("f"))).toBe(tl);
    const calm = applyPaceToTimeline(tl, 1, rngFrom("f"));
    const busy = applyPaceToTimeline(tl, 5, rngFrom("f"));
    const n = (t: typeof tl) => t.filter(r => isPaceNoise({ channel: r.channel, body: r.body, expected_action: r.answer ?? null })).length;
    const atk = (t: typeof tl) => t.filter(r => r.answer?.expected_verdict === "tp").length;
    expect(n(calm)).toBe(50);
    expect(n(busy)).toBe(200);
    expect(atk(calm)).toBe(6);
    expect(atk(busy)).toBe(6);
    expect(calm.some(r => r.channel === "inject")).toBe(true);
    for (let i = 1; i < busy.length; i++) expect(busy[i].due_offset_ms).toBeGreaterThanOrEqual(busy[i - 1].due_offset_ms);
  });

  it("sanitizes levels and scales the refill gap", () => {
    expect(sanitizePace(4)).toBe(4);
    expect(sanitizePace("2")).toBe(2);
    expect(sanitizePace(9)).toBeNull();
    expect(paceOf(null)).toBe(3);
    expect(paceOf({ pace: 5 })).toBe(5);
    const g = gapForPace(10_000, 2_000, 5);
    expect(g).toEqual({ gap: 5000, jitter: 1000 });
    expect(logsPerMinOf(g.gap, g.jitter)).toBeCloseTo(2 * logsPerMinOf(10_000, 2_000), 0);
  });
});

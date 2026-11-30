/**
 * PRO-021 (wave 0 acceptance): one time per row, whenever and wherever it is shown.
 *
 * A solo training's rows live in a fixed frame (shiftTimeline.ts SHIFT_T0 + elapsed) and are moved to the
 * learner's wall clock by an offset ("delta") when the rows channel sends them. The feed's clock stops while
 * it is paused, so the offset grows by every pause. Each row must keep the offset it was sent with: the
 * attack chain, the EDR case, Verify with IT and the debrief show the same instant the feed showed, not one
 * re-timed by the pauses since.
 *
 * The browser keeps the offsets it received as a short list of epochs, [first row index, delta], one per
 * offset change (a pause, in practice), and sends it back with every after-the-fact request (header
 * x-shift-clock, or `clock` in a body). The server never trusts it blindly: each row's offset is clamped to
 * what the rows channel could have sent for it (shiftAccess.ts rowDelta), so a forged clock can move a
 * row's time only within the learner's own pauses, and it reaches nothing but times. Pure: used by the page
 * (useLiveEvents) and the server routes.
 */

export const CLOCK_HEADER = "x-shift-clock";
/** The rows channel keeps the offset the browser already holds while the current one is within this of it (latency jitter). */
export const CLOCK_SNAP_MS = 2_000;
/** At most this many epochs travel (one per pause; a training has far fewer). */
export const CLOCK_MAX_EPOCHS = 200;

/** [index of the first row sent with this offset, offset ms], ascending by index. */
export type ShiftClock = [number, number][];

/** "from:delta,from:delta" (header-safe). */
export function encodeClock(c: ShiftClock): string {
  return c.slice(-CLOCK_MAX_EPOCHS).map(([f, d]) => `${f}:${d}`).join(",");
}

/** The epochs a request carries; anything malformed is dropped (an empty clock means "unknown"). */
export function parseClock(raw: unknown): ShiftClock {
  if (typeof raw !== "string" || !raw || raw.length > 8_000) return [];
  const out: ShiftClock = [];
  for (const part of raw.split(",").slice(0, CLOCK_MAX_EPOCHS)) {
    const m = /^(\d{1,6}):(-?\d{1,15})$/.exec(part.trim());
    if (!m) continue;
    const f = Number(m[1]), d = Number(m[2]);
    if (!Number.isSafeInteger(f) || !Number.isSafeInteger(d)) continue;
    if (out.length && f <= out[out.length - 1][0]) {
      // Not ascending: a later entry for the same first row replaces it; anything else is malformed.
      if (f === out[out.length - 1][0]) out[out.length - 1] = [f, d];
      continue;
    }
    out.push([f, d]);
  }
  return out;
}

/** Note the offset of a rows response whose first row had index `from`; returns the clock to keep. */
export function noteClock(c: ShiftClock, from: number, delta: number): ShiftClock {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(delta) || from < 0) return c;
  const last = c[c.length - 1];
  if (last && last[1] === delta) return c;
  if (last && from <= last[0]) return [...c.slice(0, -1), [last[0], delta]];
  return [...c, [from, delta]];
}

/** The offset the clock holds for row index `n`, or null when it holds none. */
export function clockDelta(c: ShiftClock, n: number): number | null {
  let d: number | null = null;
  for (const [f, v] of c) { if (f <= n) d = v; else break; }
  return d;
}

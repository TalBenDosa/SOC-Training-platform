/**
 * PRO-022 (wave 0 acceptance): a guest training's latest state, kept in process as a BEST EFFORT.
 *
 * A guest's training lives in its signed token, so an older copy of the token (from before a report, a deal
 * or the end) still verifies. The real defences are elsewhere: /end returns a token marked ended that every
 * guest route refuses (shiftToken.ts `e`), and a failed report says nothing a replay could learn from
 * (incident-report route, PRO-026). This ledger narrows what is left: every route that issues a new guest
 * token notes it here, and every guest request is read through it, so on the same server process an older
 * token is lifted to the newest state it knows (its report count, its catches, its deals, its end).
 *
 * Best effort only: it is memory of one process (bounded, least recently used out first, entries expire
 * with the token's TTL). A serverless deployment runs many short-lived instances that do not share it, and a
 * restart forgets it. It is never a record: a guest is recorded nowhere. Server only.
 */
import { GUEST_TOKEN_TTL_MS, type GuestDeal, type GuestShift } from "./shiftToken";

const SLOT = Symbol.for("hts.dashboardGuestLedger");
const MAX_ENTRIES = 5_000;
type Ledger = Map<string, { g: GuestShift; at: number }>;
type Holder = { [SLOT]?: Ledger };

/** Kept on globalThis: Next dev loads each route as its own module instance (as with the shift key). */
const ledger = (): Ledger => ((globalThis as Holder)[SLOT] ??= new Map());

const maxOf = (a?: number, b?: number) => (a == null ? b : b == null ? a : Math.max(a, b));
const minOf = (a?: number, b?: number) => (a == null ? b : b == null ? a : Math.min(a, b));

/** Two states of one guest training (same seed), merged to the furthest along. */
export function mergeGuest(a: GuestShift, b: GuestShift): GuestShift {
  if (a.s !== b.s || a.c !== b.c || a.d !== b.d || a.t !== b.t) return a;
  const len = Math.max(a.deals.length, b.deals.length);
  const deals: GuestDeal[] = [];
  for (let i = 0; i < len; i++) {
    const x = a.deals[i], y = b.deals[i];
    if (!x || !y) { deals.push({ ...(x ?? y)! }); continue; }
    const n = maxOf(x.n, y.n), best = maxOf(x.b, y.b), ce = minOf(x.ce, y.ce);
    // EDR calls (CODE-301): the union, the first call on a host kept.
    const calls: [string, number, number][] = [];
    for (const c of [...(x.x ?? []), ...(y.x ?? [])]) if (!calls.some(d => d[0].toLowerCase() === c[0].toLowerCase())) calls.push(c);
    deals.push({ at: x.at, ...(ce != null ? { ce } : {}), ...(n != null ? { n } : {}), ...(best != null ? { b: best } : {}), ...(calls.length ? { x: calls } : {}) });
  }
  const e = minOf(a.e, b.e);
  return { ...a, deals, ...(e != null ? { e } : {}), ...(a.h ?? b.h ? { h: a.h ?? b.h } : {}) };
}

/** A guest token's state as far as this process knows it. */
export function ledgerRead(g: GuestShift, now = Date.now()): GuestShift {
  const l = ledger();
  const hit = l.get(g.s);
  if (!hit) return g;
  if (now - hit.at > GUEST_TOKEN_TTL_MS) { l.delete(g.s); return g; }
  return mergeGuest(g, hit.g);
}

/** Note a guest training's new state (a route just issued a token for it). */
export function ledgerNote(g: GuestShift, now = Date.now()): void {
  const l = ledger();
  const prev = l.get(g.s);
  l.delete(g.s);
  l.set(g.s, { g: prev ? mergeGuest(g, prev.g) : g, at: now });
  while (l.size > MAX_ENTRIES) l.delete(l.keys().next().value as string);
}

/** Tests only. */
export const ledgerClear = () => ledger().clear();

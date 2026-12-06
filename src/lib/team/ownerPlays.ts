/**
 * Run and play (Tal, 2026-12-06): the organization admin who opens a team exercise can also play in it
 * (at the national digital agency the admin who sets up the training is one of the trainees).
 *
 *  - At creation the admin picks "Your seat": run only (the instructor seat, as before) or a playing seat.
 *  - A playing admin chooses the attacks, or has them picked at random and hidden ("Hide them from me").
 *  - While the shift is open (lobby, running, paused) a team admin who holds a playing seat is "blind":
 *    no answer key, no attack schedule, no storyline names, no manual inject. They keep Pause, End and
 *    the log pace dial. Once the shift ends, the full admin view and report open up.
 */

/** Seats an exercise admin may play in. */
export const OWNER_PLAY_SEATS = ["t1", "t2", "t3", "mgr"] as const;
export type OwnerPlaySeat = (typeof OWNER_PLAY_SEATS)[number];

export interface OwnerPlays { role: OwnerPlaySeat; hide_attacks: boolean }

/** The body's `owner_seat` ("run" or a playing seat) and `hide_attacks`; null = run only. */
export function sanitizeOwnerPlays(body: { owner_seat?: unknown; hide_attacks?: unknown } | null | undefined): OwnerPlays | null {
  const seat = String(body?.owner_seat ?? "run");
  if (!(OWNER_PLAY_SEATS as readonly string[]).includes(seat)) return null;
  return { role: seat as OwnerPlaySeat, hide_attacks: body?.hide_attacks === true };
}

export function ownerPlaysOf(config: unknown): OwnerPlays | null {
  const o = (config as { owner_plays?: { role?: unknown; hide_attacks?: unknown } } | null)?.owner_plays;
  return o ? sanitizeOwnerPlays({ owner_seat: o.role, hide_attacks: o.hide_attacks }) : null;
}

const NON_PLAYER = new Set(["instructor", "observer", ""]);
const OPEN = new Set(["lobby", "running", "paused"]);

/** A team admin seated as a player in a shift that is still open: they see what a player sees. */
export function playsBlind(isStaff: boolean, seatRole: string | null | undefined, memberStatus: string | null | undefined, sessionStatus: string | null | undefined): boolean {
  return isStaff && !NON_PLAYER.has(String(seatRole ?? "")) && memberStatus !== "left" && OPEN.has(String(sessionStatus ?? ""));
}

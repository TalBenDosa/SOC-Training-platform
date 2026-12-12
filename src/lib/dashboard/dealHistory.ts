/**
 * The solo deal's memory (ENG-002 / VAR-001, engine wave A 2026-12-11). Tal: "every time a learner clicks Start
 * training and picks a level, the attack is random but NEVER repeats".
 *
 * A learner's history is the list of every story they were dealt, newest first, one entry per deal (a story
 * dealt twice is listed twice). pickSoloStory (attackStories.ts) reads it as a shuffle bag per company x level:
 * a story of the pool never dealt comes first; only when every story of the pool was dealt does a new round
 * start, from the stories met longest ago. The single place the sizes of that memory live.
 *
 * Pure and free of the story catalog, so the guest token code (shiftToken.ts) can import it.
 */
import { createHash } from "node:crypto";

/** A training is 30 minutes; a few more stories than it can hold is the ceiling (a script, not a learner). */
export const MAX_STORIES_PER_SHIFT = 12;
/** Deals a signed-in learner's history reads back (dashboard_shifts + dashboard_incidents), newest first. */
export const DEAL_HISTORY_CAP = 500;
/** Recorded trainings read for it: two attacks per training on average, so the cap's worth of deals. */
export const DEAL_HISTORY_SHIFTS = 250;
/**
 * Deals a guest's sealed history keeps (it travels inside the guest token, three bytes a deal). Three times the
 * largest solo pool, like DEAL_HISTORY_CAP: a guest's bag stays whole for three rounds of the pool (G1). The
 * medium pools passed 50 stories when the easy pools were filled (2026-12-12), so 150 no longer held three rounds.
 */
export const GUEST_HISTORY_CAP = 180;

/**
 * A story id's tag in a guest's sealed history: three bytes of its hash, so 150 deals stay a few hundred bytes
 * inside the token. Tags of the catalog are unique (engine.invariants.test.ts); a tag of a story no longer in
 * the catalog simply matches nothing.
 */
export const TAG_PREFIX = "#";
export function storyTag(id: string): string {
  if (/^#[0-9a-f]{6}$/.test(id)) return id;
  return TAG_PREFIX + createHash("sha256").update(`hts-story:${id}`).digest("hex").slice(0, 6);
}

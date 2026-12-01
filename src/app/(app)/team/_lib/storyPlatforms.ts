/**
 * The Session Builder's storyline list shows every storyline (owner, 2026-12-01: "the admin chooses
 * which attacks he wants"). A storyline that needs a platform the Environment does not have yet is
 * marked in its option, choosing it adds the platform, and a later untick of that platform puts the
 * slot back to Random. Pure: the page keeps the state, the server re-checks every choice.
 */
import { platformLabels, withPlatforms, type Platform, type TeamEnv } from "@/lib/team/environment";

export interface ListedStory { id: string; title: string; needs?: Platform[] }

/** The option text: the title, then "(needs AWS)" when the Environment lacks a platform it needs. */
export function storyOptionText(s: ListedStory): string {
  return s.needs?.length ? `${s.title} (needs ${platformLabels(s.needs)})` : s.title;
}

/** How many listed storylines fit the Environment as it is (the pool Random draws from). */
export function fittingCount(list: ListedStory[]): number {
  return list.filter(s => !s.needs?.length).length;
}

/** Choosing a storyline: its missing platforms join the Environment, and the note says which. */
export function envForChoice(env: TeamEnv, story: ListedStory | undefined): { env: TeamEnv; note: string | null } {
  const { env: next, added } = withPlatforms(env, story?.needs ?? []);
  return { env: next, note: added.length ? `${platformLabels(added)} added to the Environment for this storyline.` : null };
}

/**
 * After the list reloads (Environment, difficulty or products changed): a chosen storyline that is
 * no longer listed, or now needs a platform the admin unticked, goes back to Random, with a note.
 * "" = Random; `off` = no attack; both stay as they are.
 */
export function reconcileSlots(slots: string[], list: ListedStory[], off: string): { slots: string[]; note: string | null } {
  const byId = new Map(list.map(s => [s.id, s]));
  const chosen = (id: string) => !!id && id !== off;
  const dropped = slots.filter(id => chosen(id) && !byId.has(id));
  const unfit = slots.filter(id => chosen(id) && !!byId.get(id)?.needs?.length);
  if (!dropped.length && !unfit.length) return { slots, note: null };
  const notes: string[] = [];
  if (dropped.length) notes.push(`${dropped.length === 1 ? "A chosen storyline isn't" : `${dropped.length} chosen storylines aren't`} offered at this difficulty and on these products.`);
  if (unfit.length) {
    const missing = [...new Set(unfit.flatMap(id => byId.get(id)!.needs!))];
    notes.push(`${unfit.length === 1 ? "A chosen storyline needs" : `${unfit.length} chosen storylines need`} ${platformLabels(missing)}, no longer in the Environment.`);
  }
  const reset = new Set([...dropped, ...unfit]);
  return { slots: slots.map(id => (reset.has(id) ? "" : id)), note: `${notes.join(" ")} Back to Random.` };
}

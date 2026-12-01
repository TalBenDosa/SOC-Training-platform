import "server-only";
/**
 * dashboard_shifts (0116): the server's record of one solo training, written only with the
 * service-role client by the /api/dashboard/shift routes and the incident-report grader.
 * Holds each dealt story's answer; nothing here is ever returned to the browser.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import type { OrgCompanyContent } from "@/lib/content/publicContent";
import type { AuthedUser } from "@/lib/auth/apiGuard";
import { isMissingSchema } from "@/lib/progress/record";
import type { ShiftStory, SoloDifficulty } from "./soloShift";

export interface ShiftRow {
  id: string;
  user_id: string;
  org_id: string | null;
  company_id: string;
  difficulty: SoloDifficulty;
  stories: ShiftStory[];
  started_at: string;
  ended_at: string | null;
  session_id: string | null;
}

const COLS = "id, user_id, org_id, company_id, difficulty, stories, started_at, ended_at, session_id";
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A training is 30 minutes; a shift older than this is closed (a forgotten tab, a replayed request). */
export const SHIFT_MAX_AGE_MS = 3 * 60 * 60 * 1000;
/** More solo trainings than this in an hour is a script (the same bound 0085 keeps for session rows). */
export const SHIFTS_PER_HOUR = 30;

export class ShiftSchemaMissing extends Error {}

/** The learner's own shift, or null (unknown id, another user's, or too old to accept reports). */
export async function loadShift(admin: SupabaseClient, id: unknown, userId: string): Promise<ShiftRow | null> {
  if (typeof id !== "string" || !UUID.test(id)) return null;
  const { data, error } = await admin.from("dashboard_shifts").select(COLS).eq("id", id).eq("user_id", userId).maybeSingle();
  if (error) { if (isMissingSchema(error, "dashboard_shifts")) throw new ShiftSchemaMissing(); throw new Error(error.message); }
  if (!data) return null;
  const row = data as ShiftRow;
  if (Date.now() - Date.parse(row.started_at) > SHIFT_MAX_AGE_MS) return null;
  return { ...row, stories: Array.isArray(row.stories) ? row.stories : [] };
}

export async function shiftsInLastHour(admin: SupabaseClient, userId: string): Promise<number> {
  const since = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const { count, error } = await admin.from("dashboard_shifts").select("id", { count: "exact", head: true })
    .eq("user_id", userId).gte("started_at", since);
  if (error) { if (isMissingSchema(error, "dashboard_shifts")) throw new ShiftSchemaMissing(); throw new Error(error.message); }
  return count ?? 0;
}

export async function insertShift(admin: SupabaseClient, row: Omit<ShiftRow, "id" | "started_at" | "ended_at" | "session_id">): Promise<string> {
  const { data, error } = await admin.from("dashboard_shifts").insert(row).select("id").single();
  if (error) { if (isMissingSchema(error, "dashboard_shifts")) throw new ShiftSchemaMissing(); throw new Error(error.message); }
  return (data as { id: string }).id;
}

/**
 * Writes a shift's stories only while the training is still open (security baseline item 14: the state is
 * re-checked at save time, not only when the request started). Returns false when the shift ended in the
 * meantime, so the caller records nothing. Two reports racing on one open shift is still last-write-wins;
 * closing that needs a jsonb_set RPC (a migration), see SEC-010.
 */
export async function saveStories(admin: SupabaseClient, id: string, stories: ShiftStory[]): Promise<boolean> {
  const { data, error } = await admin.from("dashboard_shifts").update({ stories })
    .eq("id", id).is("ended_at", null).select("id");
  if (error) throw new Error(error.message);
  return Array.isArray(data) && data.length > 0;
}

/**
 * saveStories, but only while story k's `field` is still unset in the stored row (CODE-009): the condition is
 * part of the UPDATE (a PostgREST JSON-path filter), so of two requests racing to set it exactly one writes and
 * the other gets false. Note: it still writes the whole array read at request start (CODE-007, needs a
 * per-story jsonb_set RPC and a migration; Tal decides).
 */
export async function saveStoriesIfUnset(admin: SupabaseClient, id: string, stories: ShiftStory[], k: number, field: "missedAt" | "caughtAt"): Promise<boolean> {
  if (!Number.isInteger(k) || k < 0) return false;
  const { data, error } = await admin.from("dashboard_shifts").update({ stories })
    .eq("id", id).is("ended_at", null).is(`stories->${k}->>${field}`, null).select("id");
  if (error) throw new Error(error.message);
  return Array.isArray(data) && data.length > 0;
}

/**
 * The story ids this learner met most recently, newest first: their recorded incidents (reported or
 * missed, any device) and the stories of their last trainings (a story dealt and abandoned still counts).
 */
export async function recentStoryIds(admin: SupabaseClient, userId: string): Promise<string[]> {
  const [inc, shifts] = await Promise.all([
    admin.from("dashboard_incidents").select("story_id, created_at").eq("user_id", userId)
      .not("story_id", "is", null).order("created_at", { ascending: false }).limit(60),
    admin.from("dashboard_shifts").select("stories, started_at").eq("user_id", userId)
      .order("started_at", { ascending: false }).limit(6),
  ]);
  const dated: { id: string; at: number }[] = [];
  for (const r of (inc.data ?? []) as { story_id: string | null; created_at: string }[]) {
    if (r.story_id) dated.push({ id: r.story_id, at: Date.parse(r.created_at) });
  }
  for (const s of (shifts.data ?? []) as { stories: ShiftStory[] | null }[]) {
    for (const st of Array.isArray(s.stories) ? s.stories : []) dated.push({ id: st.storyId, at: Date.parse(st.dealtAt) });
  }
  dated.sort((a, b) => b.at - a.at);
  const out: string[] = [];
  for (const d of dated) if (!out.includes(d.id)) out.push(d.id);
  return out.slice(0, 12);
}

/**
 * A college-authored company the learner may train on: published, and platform-wide or of the learner's own
 * organization (the read rule 0044 gave the browser). Read with the service role (SEC-008): from 0136 the
 * attack story lives in content_company_stories, which no browser can read; until 0136 is applied it is
 * still inside content_companies.content.
 */
export async function orgCompanyFor(admin: SupabaseClient, user: Pick<AuthedUser, "orgId">, companyId: string): Promise<OrgCompanyContent | null> {
  const rows = await orgCompanyRows(admin, user);
  const hit = rows.find(r => r.content?.profile?.id === companyId && Array.isArray(r.content.benignEvents));
  if (!hit) return null;
  let story = hit.content.story;
  const split = await admin.from("content_company_stories").select("story").eq("company_id", hit.id).maybeSingle();
  if (!split.error && split.data && (split.data as { story?: unknown }).story) story = (split.data as { story: OrgCompanyContent["story"] }).story;
  return story?.events ? { ...hit.content, story } : null;
}

/** The published college-authored companies a learner sees (profile, noise and, before 0136, the story). */
export async function orgCompanyRows(admin: SupabaseClient, user: Pick<AuthedUser, "orgId">): Promise<{ id: string; content: OrgCompanyContent }[]> {
  const { data, error } = await admin.from("content_companies").select("id, org_id, content").eq("status", "published");
  if (error || !data) return [];
  return (data as { id: string; org_id: string | null; content: OrgCompanyContent | null }[])
    .filter(r => r.content?.profile?.id && (r.org_id === null || (!!user.orgId && r.org_id === user.orgId)))
    .map(r => ({ id: r.id, content: r.content as OrgCompanyContent }));
}

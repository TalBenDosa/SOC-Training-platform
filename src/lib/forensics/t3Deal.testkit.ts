// Test kit: a Team Training story as a session deals it (rows re-timed to their release), for the
// Tier-3 forensic pins. The kit reads the answer key only to FIND the story's own rows; the engine
// under test never sees it.
import type { TelemetryEvent } from "@/lib/sim/types";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { buildTeamTimeline, resolveTeamStory } from "@/lib/team/buildTimeline";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { hostKey } from "@/lib/team/format";
import { COMPANY_STACKS } from "@/lib/logs/native/stack";
import { buildEvidenceView, hostInvestigation, type FeedRow, type HostState } from "./workbench";

export const T0 = Date.parse("2026-10-10T08:00:00.000Z");
export type DealRow = { r: FeedRow; orig: string };

export function deal(storyId: string, company: string, edr: string, seed = "t3v-fix") {
  const story = ATTACK_STORIES.find(s => s.id === storyId)!;
  const diff = story.complexity === "advanced" ? "hard" : story.complexity === "foundation" ? "easy" : "medium";
  // T3V-033: a story the company cannot run is refused, as POST /api/team/sessions refuses it,
  // never rendered as an empty deal (buildTeamTimeline would fill the slot with another story).
  if (!resolveTeamStory(company, diff, storyId, null, { ...COMPANY_STACKS[company], edr: edr as never }))
    throw new Error(`${storyId} is not dealt on ${company}: the storyline list does not offer it there`);
  const tl = buildTeamTimeline(company, diff, seed, storyId, undefined, { ...COMPANY_STACKS[company], edr: edr as never })
    .filter(e => e.channel === "feed").sort((a, b) => a.due_offset_ms - b.due_offset_ms);
  const ids = new Set(story.events.map(e => e.id));
  const feed: FeedRow[] = tl.map(e => { const at = T0 + e.due_offset_ms; return { ev: withRebasedTime(e.body as unknown as TelemetryEvent, new Date(at).toISOString()), atMs: at }; });
  const rows: DealRow[] = tl.map((e, i) => ({ r: feed[i], orig: String((e.answer as { original_id?: string } | undefined)?.original_id ?? "").replace(/__\d+$/, "") }))
    .filter(x => ids.has(x.orig));
  const byId = (id: string) => rows.find(x => x.orig === id)!.r;
  const lastOn = (host: string) => Math.max(...rows.filter(x => hostKey(String(x.r.ev.hostname)) === hostKey(host)).map(x => x.r.atMs));
  const inv = (host: string, at: number) => hostInvestigation(feed, host, at, "s")!;
  const view = (host: string, kind: "memory" | "triage", at: number, state: HostState = { isolatedAtMs: null, kills: [] }) =>
    buildEvidenceView({ feed, host, evidenceId: kind === "memory" ? "MEM-1" : "TRI-1", kind, snapshotMs: at, state, sessionId: "s" });
  return { feed, rows, byId, lastOn, inv, view };
}
export const table = (v: { tables: { plugin: string }[] }, plugin: string) => v.tables.find(t => t.plugin === plugin) as
  { plugin: string; columns: string[]; rows: (string | number)[][]; notes: string[] } | undefined;

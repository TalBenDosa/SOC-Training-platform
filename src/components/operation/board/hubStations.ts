import type { Station } from "@/lib/rooms/experience";
import type { HubStation } from "./types";

const MAX_SHIELDS = 3;

/**
 * The mission board's view of the stations: status, stars and progress.
 *
 * A station opens once every station before it has been cleared AT LEAST ONCE.
 * Not "is cleared right now": replaying a cleared station re-opens its tasks
 * (and saves that), so a "right now" rule locked every later station the moment
 * a learner stepped back into an earlier one (learner report, Phishing Analysis:
 * opening Archive locked Sorting Plant and Control Room). A station counts as
 * cleared before if it is cleared now, this device has stars for it, or any
 * later station already has progress (the learner could only get there through it).
 */
export function computeHubStations(
  stations: Station[],
  completed: Set<string>,
  stars: Record<string, number>,
  wrongByTask?: Record<string, number>,
): HubStation[] {
  const doneCount = stations.map(s => s.taskIds.filter(id => completed.has(id)).length);
  const lastWithProgress = doneCount.reduce((last, n, i) => (n > 0 ? i : last), -1);
  let blocked = false;
  return stations.map((s, i) => {
    const done = doneCount[i];
    const cleared = done === s.taskIds.length;
    const status = cleared ? "cleared" : blocked ? "locked" : "open";
    const clearedBefore = cleared || (stars[s.id] ?? 0) > 0 || i < lastWithProgress;
    if (!clearedBefore) blocked = true;
    return {
      id: s.id, label: s.label, boss: s.boss, building: s.building, status,
      // This device's best run, else what the server's graded answers show (another device).
      stars: cleared ? Math.max(1, stars[s.id] ?? MAX_SHIELDS - s.taskIds.reduce((n, t) => n + (wrongByTask?.[t] ?? 0), 0)) : 0,
      progress: `${done}/${s.taskIds.length}`,
    } as HubStation;
  });
}

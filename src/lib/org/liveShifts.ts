/**
 * One learner's solo Live SOC Dashboard history, for the org-admin student view:
 * each shift with when it ran, how long, the level, how many attacks were in it,
 * how many were caught, a score and pass / not passed, plus every incident report
 * the learner wrote in it (the text they wrote, the grade and the feedback).
 *
 * Rules (shown to the manager as a tooltip, keep them in step with the UI):
 *  - Attacks in the shift: the stories dealt that had opened by the end of the shift.
 *  - Caught: an attack with a passing report (dashboard_shifts.stories[].caughtAt).
 *  - Score: average, over the shift's attacks, of the best report score written for
 *    each one; an attack with no report counts 0.
 *  - Passed: every attack in the shift was caught.
 * Shifts played before shifts were stored on the server (dashboard_sessions only) show
 * their detection rate, with no score, pass or reports.
 */
import type { IncidentRow, SessionRow } from "@/lib/progress/selfView";

export interface ShiftStoryRow {
  storyId?: string; title?: string; opensAt?: string | null; caughtAt?: string | null; missedAt?: string | null; bestScore?: number | null;
}
export interface ShiftRow {
  id: string; started_at: string; ended_at: string | null; difficulty: string | null; company_id: string | null;
  stories: ShiftStoryRow[] | null; session_id: string | null;
}
export interface SessionWithId extends SessionRow { id?: string | null }

export interface LiveReport {
  id: number; title: string; severity: string | null; outcome: "passed" | "failed" | "missed";
  submitted_at: string; score: number | null;
  sub: { attack: number | null; ioc: number | null; action: number | null };
  /** What the learner wrote. Null for a missed attack (no report). */
  text: string | null;
  feedback: string | null; strengths: string[]; gaps: string[];
  /** For a missed attack: the clue they walked past. */
  missed_tell: string | null;
}
export interface LiveShift {
  id: string; started_at: string; ended_at: string | null; minutes: number | null;
  difficulty: string | null; company: string | null;
  attacks: number; caught: number; score: number | null; passed: boolean | null;
  detect_rate: number | null;
  reports: LiveReport[];
  /** true for an older shift with only the session summary (no score, pass or reports). */
  legacy: boolean;
}

const ms = (iso: string | null | undefined) => (iso ? Date.parse(iso) : NaN);

function toReport(i: IncidentRow): LiveReport {
  return {
    id: i.id, title: i.title, severity: i.severity, outcome: i.outcome, submitted_at: i.submitted_at,
    score: i.report_score, sub: { attack: i.attack_score, ioc: i.ioc_score, action: i.action_score },
    text: i.outcome === "missed" ? null : (i.summary ?? null),
    feedback: i.feedback, strengths: i.strengths ?? [], gaps: i.gaps ?? [], missed_tell: i.missed_tell,
  };
}

export function buildLiveShifts(shifts: ShiftRow[], incidents: IncidentRow[], sessions: SessionWithId[], now = Date.now()): LiveShift[] {
  const byShift = new Map<string, IncidentRow[]>();
  for (const i of incidents) {
    if (!i.shift_key) continue;
    const l = byShift.get(i.shift_key) ?? []; l.push(i); byShift.set(i.shift_key, l);
  }
  const sessionById = new Map(sessions.filter(s => s.id).map(s => [s.id as string, s]));
  const linked = new Set<string>();

  const out: LiveShift[] = shifts.map(sh => {
    const end = Number.isFinite(ms(sh.ended_at)) ? ms(sh.ended_at) : now;
    const stories = (sh.stories ?? []).map((s, k) => ({ s, k }))
      .filter(({ s }) => !s.opensAt || !Number.isFinite(ms(s.opensAt)) || ms(s.opensAt) <= end);
    const mine = byShift.get(sh.id) ?? [];
    // Best report score per attack: by its slot in the shift (incident_key "<shift>:<k>") or by story id.
    const best = stories.map(({ s, k }) => {
      const scores = mine.filter(i => i.outcome !== "missed" && (i.incident_key === `${sh.id}:${k}` || (!!s.storyId && i.story_id === s.storyId)))
        .map(i => i.report_score ?? 0);
      return scores.length ? Math.max(...scores) : 0;
    });
    const attacks = stories.length;
    const caught = stories.filter(({ s }) => !!s.caughtAt).length;
    const session = sh.session_id ? sessionById.get(sh.session_id) : undefined;
    if (sh.session_id) linked.add(sh.session_id);
    const minutes = Number.isFinite(ms(sh.ended_at)) ? Math.max(1, Math.round((ms(sh.ended_at) - ms(sh.started_at)) / 60_000)) : null;
    return {
      id: sh.id, started_at: sh.started_at, ended_at: sh.ended_at, minutes,
      difficulty: sh.difficulty, company: sh.company_id,
      attacks, caught,
      score: attacks ? Math.round(best.reduce((n, x) => n + x, 0) / attacks) : null,
      passed: attacks ? caught === attacks : null,
      detect_rate: session?.detect_rate ?? (attacks ? Math.round((caught / attacks) * 100) : null),
      reports: [...mine].sort((a, b) => ms(a.submitted_at) - ms(b.submitted_at)).map(toReport),
      legacy: false,
    };
  });

  // Reports whose shift has no stored row (shifts from before 0116, or a row since removed):
  // still shown, grouped by their shift key, with no score or pass (the shift's attacks are unknown).
  const known = new Set(shifts.map(s => s.id));
  for (const [key, list] of byShift) {
    if (known.has(key)) continue;
    const sorted = [...list].sort((a, b) => ms(a.submitted_at) - ms(b.submitted_at));
    const keys = new Set(list.map(i => i.incident_key ?? i.story_id ?? String(i.id)));
    const caughtKeys = new Set(list.filter(i => i.outcome === "passed").map(i => i.incident_key ?? i.story_id ?? String(i.id)));
    out.push({
      id: `reports:${key}`, started_at: sorted[0].injected_at ?? sorted[0].submitted_at, ended_at: null, minutes: null,
      difficulty: null, company: sorted[0].company,
      attacks: keys.size, caught: caughtKeys.size, score: null, passed: null, detect_rate: null,
      reports: sorted.map(toReport), legacy: true,
    });
  }

  for (const s of sessions) {
    if (!s.played_at || (s.id && linked.has(s.id))) continue;
    out.push({
      id: `session:${s.id ?? s.played_at}`, started_at: s.played_at, ended_at: null,
      minutes: s.duration_ms ? Math.max(1, Math.round(s.duration_ms / 60_000)) : null,
      difficulty: null, company: null,
      attacks: s.attacks_presented_count ?? 0, caught: s.attacks_caught_count ?? 0,
      score: null, passed: null, detect_rate: s.detect_rate ?? null, reports: [], legacy: true,
    });
  }
  return out.sort((a, b) => ms(b.started_at) - ms(a.started_at));
}

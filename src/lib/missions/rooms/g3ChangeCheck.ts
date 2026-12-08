/**
 * "Check the record before the verdict" (room review wave 2, roadmap item 1).
 *
 * In many rooms a verdict task used to say "change record CHG-... approves this
 * work" and the answer was then always benign. On shift the analyst has to find
 * the record and check that it covers THIS host or target, THIS window and THIS
 * account; the calendar usually holds a near miss. This builder makes a short
 * mission that hands the learner the calendar (or action log, runbook, plan)
 * with one near miss, and asks for:
 *   1. the record that covers the alert (text, traps on the near miss and the
 *      other rows);
 *   2. what rules the near miss out (choice).
 * The verdict task that follows then reads the record the learner named.
 *
 * Every value is evidence in the artifacts; the answers stay server-side.
 */
import type { MissionTask, FieldTrap } from "../types";

export interface ChangeCheckSpec {
  id: string;
  heading: string;
  /** Who asks and why now. */
  story: string;
  mentor?: string;
  /** The alert or record the verdict task is about, as a short native-looking excerpt. */
  alert: { title: string; body: string };
  /** The change calendar, action log, runbook or plan export, with the near miss in it. */
  calendar: { title: string; body: string };
  /** What the records are called in this room: "change record", "action log entry", "runbook row". */
  recordNoun: string;
  /** The covering record id and any other spelling of it. */
  record: string[];
  coachRecord: string;
  /** The near miss: its id, the right reason option, and the coaching shown when it is typed as the answer. */
  nearMiss: { id: string; reason: string; say: string };
  /** Other rows typed as the answer, with their own coaching. */
  otherTraps?: FieldTrap[];
  /** The options for "what rules the near miss out" (the right one is nearMiss.reason). */
  reasonOptions: string[];
  coachReason: string;
  xp?: number;
  hint: string;
  where: string;
  worked: string;
  debrief: string;
}

export function changeCheck(s: ChangeCheckSpec): MissionTask {
  const xp = s.xp ?? 20;
  return {
    type: "mission",
    id: s.id,
    heading: s.heading,
    story: s.story,
    objective: `Name the ${s.recordNoun} that covers the alert, and what rules out the one that only looks like it.`,
    mentor: s.mentor,
    artifacts: [
      { id: "alert", title: s.alert.title, format: "mono", body: s.alert.body },
      { id: "calendar", title: s.calendar.title, format: "mono", body: s.calendar.body },
    ],
    steps: [{
      kind: "fields",
      id: "cover",
      prompt: [
        `1. Read the alert: note the host or target, the time and the account that did it.`,
        `2. Find every ${s.recordNoun} in the export that touches the same system.`,
        `3. Check each one on all three: the same host or target, a window that holds the alert's time, the same account.`,
        `4. Type the ${s.recordNoun} that passes all three. If none does, the alert is not covered.`,
        `5. Say what rules out ${s.nearMiss.id}, the one that looks closest.`,
      ].join("\n"),
      artifactIds: ["alert", "calendar"],
      fields: [
        {
          id: "record", label: `The ${s.recordNoun} that covers the alert`, format: "text", placeholder: "Its id, as written in the export",
          accept: s.record, coach: s.coachRecord,
          traps: [{ value: s.nearMiss.id, say: s.nearMiss.say }, ...(s.otherTraps ?? [])],
        },
        {
          id: "miss", label: `What rules out ${s.nearMiss.id}?`, format: "choice",
          options: s.reasonOptions, accept: [s.nearMiss.reason], coach: s.coachReason,
        },
      ],
      xp,
      hint: s.hint,
      where: s.where,
      worked: s.worked,
      debrief: s.debrief,
    }],
  };
}

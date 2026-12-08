/**
 * Wave 2, roadmap item 1 ("stop handing over the verdict"). A small mission placed right before a
 * verdict task whose alert is explained by planned work. The learner gets the change calendar (or
 * the ticket export) as evidence, with one near miss, and names the record that covers this event
 * before choosing the verdict. The verdict task's scenario no longer names the record.
 *
 * Grading: one fields step. The covering record is a text field with a trap per near miss (coached
 * with the evidence, never the value); what is wrong with the closest near miss is a choice field.
 */
import type { MissionTask } from "../types";

export interface ChangeCheckSpec {
  id: string;
  heading: string;
  mentor?: string;
  story: string;
  /** The calendar or ticket export, as the tool prints it. */
  calendarTitle: string;
  calendar: string;
  /** What the event under review is, in one line, shown as a second artifact (host, account, time). */
  eventTitle: string;
  event: string;
  /** The covering record id (first) and other spellings of it. */
  covering: string[];
  /** Every other record id in the calendar, with the coaching shown when the learner names it. */
  nearMisses: { id: string; say: string }[];
  /** The record that looks closest but does not cover the event, and why. */
  closest: string;
  whyOptions?: string[];
  whyAnswer: string;
  whyCoach: string;
  hint: string;
  where: string;
  worked: string;
  debrief: string;
  xp?: number;
}

export const WHY_OPTIONS = [
  "It names another host or resource",
  "Its window does not include the event time",
  "It names another account or role",
  "It was not approved",
];

export function changeCheck(s: ChangeCheckSpec): MissionTask {
  return {
    type: "mission",
    id: s.id,
    heading: s.heading,
    mentor: s.mentor,
    story: s.story,
    objective: "Name the change record that covers this exact event, and say why the closest other record does not.",
    artifacts: [
      { id: "event", title: s.eventTitle, format: "mono", body: s.event },
      { id: "calendar", title: s.calendarTitle, format: "mono", body: s.calendar },
    ],
    steps: [
      {
        kind: "fields",
        id: "covering",
        xp: s.xp ?? 20,
        prompt: "1. Read the event: note the host or resource, the account or role, and the time (UTC).\n2. Check every record in the calendar against all three.\n3. Type the id of the one record that covers this event, then say what is wrong with the record " + s.closest + ".",
        artifactIds: ["event", "calendar"],
        fields: [
          {
            id: "record",
            label: "The change record that covers this event",
            format: "text",
            placeholder: "Record id",
            accept: s.covering,
            coach: "A record covers an event only when the host or resource, the account and the time all fall inside it, and it is approved. Check each record against the three values from the event.",
            traps: s.nearMisses.map(n => ({ value: n.id, say: n.say })),
          },
          {
            id: "why",
            label: `What is wrong with ${s.closest} for this event?`,
            format: "choice",
            options: s.whyOptions ?? WHY_OPTIONS,
            accept: [s.whyAnswer],
            coach: s.whyCoach,
          },
        ],
        hint: s.hint,
        where: s.where,
        worked: s.worked,
        debrief: s.debrief,
      },
    ],
  };
}

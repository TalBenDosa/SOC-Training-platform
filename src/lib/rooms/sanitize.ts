import "server-only";
/**
 * Strips answer-bearing fields from a Room before it's handed to a Client
 * Component. Used by the room-detail page (the SSR payload is otherwise the
 * exact leak the "server-only" guard on src/data/rooms.ts exists to prevent —
 * see that file's doc comment). The player (TaskPlayer.tsx) now gets the
 * correct/xp/reveal data at submit time from
 * /api/rooms/[id]/tasks/[taskId]/submit instead of reading it off the task.
 *
 * `matching` and `ordering` used to be passed through unchanged, because their
 * answer is structurally encoded in data the board needs to render. Both are
 * now closed, each in the way its own leak required:
 *
 *  - MATCHING leaked through shared ids: `pairs[i].id` was on both the left and
 *    the right item, so a correct pairing was readable straight off the payload.
 *    Measured across all 40 matching tasks, no task has two identical right-hand
 *    texts — so the text itself is a unique key and the right side needs no id
 *    at all. It now ships as a bare, shuffled list of strings, and the server
 *    matches submitted text against `pairs[].right`.
 *
 *  - ORDERING leaked twice: through `correct_order` (literally the answer) and,
 *    less obviously, through the order of `items[]` itself — 29 of 32 ordering
 *    tasks are authored with items already in the correct sequence, so dropping
 *    `correct_order` alone would have changed nothing. Items are now shuffled
 *    here as well.
 *
 * The shuffle uses real randomness, NOT a seed derived from the room/task id.
 * A seeded shuffle would be reproducible by the client, which could then invert
 * the permutation and recover the authored order — reintroducing the leak in a
 * form that looks fixed. Grading never depends on the delivered order (matching
 * grades by text, ordering grades submitted ids against `correct_order`), so
 * the permutation only has to be unknowable, never recoverable.
 */
import type { Room, RoomTask } from "@/data/rooms";
import type { TelemetryEvent } from "@/lib/sim/types";
import { sanitizeMission, type SanitizedMissionTask } from "@/lib/missions/sanitize";

/**
 * The event fields a room player actually renders (TaskPlayer's event cards,
 * the Operation Mode EvidenceBoard and TriageDesk): the header (source/vendor,
 * event type, host, time), the raw native record, and the IT-verification note
 * that is shown as evidence. Everything else on a TelemetryEvent is authoring
 * metadata that states or narrows the answer and is never rendered:
 * `description` (an analyst summary that often names the verdict or the
 * technique), `mitre_technique` / `mitre_tactic` (the answer to every "which
 * ATT&CK technique" question, e.g. proto-la1 and mitre-la1), `expected_verdict`,
 * `fp_explanation`, `it_context`, `severity`, `rule`, and the parsed
 * user/process/file/network fields (the raw record already carries what the
 * learner may see). An allowlist, so a new answer-bearing field on
 * TelemetryEvent stays server-side by default.
 */
export const CLIENT_EVENT_FIELDS = [
  "id", "ts", "source", "vendor", "event_type", "hostname", "raw",
  "it_verify_result", "it_verify_message",
] as const satisfies readonly (keyof TelemetryEvent)[];

export type ClientTelemetryEvent = Pick<TelemetryEvent, (typeof CLIENT_EVENT_FIELDS)[number]>;

export function sanitizeEvent(event: TelemetryEvent): ClientTelemetryEvent {
  const out: Record<string, unknown> = {};
  for (const k of CLIENT_EVENT_FIELDS) if (event[k] !== undefined) out[k] = event[k];
  return out as ClientTelemetryEvent;
}

/** Fisher-Yates on a copy. See the file doc for why this must not be seeded. */
function shuffled<T>(items: readonly T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

export type SanitizedRoomTask =
  | (Omit<Extract<RoomTask, { type: "question" }>, "answer" | "explanation">)
  | (Omit<Extract<RoomTask, { type: "log_analysis" }>, "questions" | "event"> & {
      event: ClientTelemetryEvent;
      questions: Omit<Extract<RoomTask, { type: "log_analysis" }>["questions"][number], "answer" | "explanation">[];
    })
  | (Omit<Extract<RoomTask, { type: "flag" }>, "answer" | "event"> & { event?: ClientTelemetryEvent | null })
  | (Omit<Extract<RoomTask, { type: "analyst_choice" }>, "correct_verdict" | "explanation" | "fp_trap" | "event"> & {
      event: ClientTelemetryEvent;
    })
  | (Omit<Extract<RoomTask, { type: "query_fill" }>, "blanks" | "explanation"> & {
      blanks: Omit<Extract<RoomTask, { type: "query_fill" }>["blanks"][number], "answers">[];
    })
  | (Omit<Extract<RoomTask, { type: "reading" }>, "checkpoint"> & {
      checkpoint?: Omit<NonNullable<Extract<RoomTask, { type: "reading" }>["checkpoint"]>, "answer" | "explanation">;
    })
  // Matching: the board gets left items (keyed, so a connection can be named)
  // and right items as bare shuffled text. No id ties the two sides together.
  | (Omit<Extract<RoomTask, { type: "matching" }>, "pairs" | "explanation"> & {
      left: { id: string; text: string }[];
      right: string[];
    })
  // Ordering: items shuffled, correct_order gone.
  | (Omit<Extract<RoomTask, { type: "ordering" }>, "correct_order" | "explanation">)
  // Written report: referenceIocs (the scoring answer key) and explanation
  // (the post-submit standards note) stay server-only until graded.
  | (Omit<Extract<RoomTask, { type: "written_report" }>, "referenceIocs" | "explanation">)
  // Mission: data and hints ship; answers, shadow data, hidden corpora and worked answers do not.
  | SanitizedMissionTask;

export interface SanitizedRoom extends Omit<Room, "tasks"> {
  tasks: SanitizedRoomTask[];
}

// Per-type aliases so client components can import a single sanitized type per
// sub-player, mirroring how they used to import ReadingTask/QuestionTask/etc.
// straight off RoomTask.
export type SanitizedReadingTask = Extract<SanitizedRoomTask, { type: "reading" }>;
export type SanitizedQuestionTask = Extract<SanitizedRoomTask, { type: "question" }>;
export type SanitizedLogAnalysisTask = Extract<SanitizedRoomTask, { type: "log_analysis" }>;
export type SanitizedFlagTask = Extract<SanitizedRoomTask, { type: "flag" }>;
export type SanitizedAnalystChoiceTask = Extract<SanitizedRoomTask, { type: "analyst_choice" }>;
export type SanitizedQueryFillTask = Extract<SanitizedRoomTask, { type: "query_fill" }>;
export type SanitizedMatchingTask = Extract<SanitizedRoomTask, { type: "matching" }>;
export type SanitizedOrderingTask = Extract<SanitizedRoomTask, { type: "ordering" }>;
export type SanitizedWrittenReportTask = Extract<SanitizedRoomTask, { type: "written_report" }>;
export type { SanitizedMissionTask } from "@/lib/missions/sanitize";

function sanitizeTask(task: RoomTask): SanitizedRoomTask {
  switch (task.type) {
    case "question": {
      const { answer: _answer, explanation: _explanation, ...rest } = task;
      return rest;
    }
    case "log_analysis": {
      return {
        ...task,
        event: sanitizeEvent(task.event),
        questions: task.questions.map(({ answer: _answer, explanation: _explanation, ...q }) => q),
      };
    }
    case "flag": {
      const { answer: _answer, event, ...rest } = task;
      // undefined = "resolve the log from the room", null = "no log": both pass through as-is.
      return event ? { ...rest, event: sanitizeEvent(event) } : event === null ? { ...rest, event: null } : rest;
    }
    case "analyst_choice": {
      const { correct_verdict: _cv, explanation: _explanation, fp_trap: _fp, event, ...rest } = task;
      return { ...rest, event: sanitizeEvent(event) };
    }
    case "query_fill": {
      const { explanation: _explanation, ...rest } = task;
      return {
        ...rest,
        blanks: task.blanks.map(({ answers: _answers, ...b }) => b),
      };
    }
    case "reading": {
      if (!task.checkpoint) return task;
      const { answer: _answer, explanation: _explanation, ...checkpointRest } = task.checkpoint;
      return { ...task, checkpoint: checkpointRest };
    }
    case "matching": {
      const { pairs, explanation: _explanation, ...rest } = task;
      return {
        ...rest,
        left: pairs.map(p => ({ id: p.id, text: p.left })),
        // Each answer once: several left items may share one right (e.g. three
        // techniques of the same tactic). Listing it once per pair showed identical
        // buttons; grading is by text, so one button serves every pair that uses it.
        right: shuffled([...new Set(pairs.map(p => p.right))]),
      };
    }
    case "ordering": {
      const { correct_order: _order, explanation: _explanation, ...rest } = task;
      return { ...rest, items: shuffled(task.items) };
    }
    case "written_report": {
      const { referenceIocs: _iocs, explanation: _explanation, ...rest } = task;
      return rest;
    }
    case "mission":
      return sanitizeMission(task);
  }
}

export function sanitizeRoom(room: Room): SanitizedRoom {
  return { ...room, tasks: room.tasks.map(sanitizeTask) };
}

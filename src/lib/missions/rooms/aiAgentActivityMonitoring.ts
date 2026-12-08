/**
 * ai-agent-activity-monitoring, wave 2 signature: rebuild the complaint runs from the span export.
 * The learner filters a shuffled export by conversation and trace, finds the roots, rebuilds each run,
 * finds the failed step that made the customer ask again, and writes the finding with the control
 * change for the service owner. Applies agmon-r1 (An Agent Run Is a Tree of Spans) and agmon-r3.
 */
import type { MissionTask } from "../types";

const span = (o: Record<string, string>) => JSON.stringify(o);

const EXPORT = [
  "# Trace store export · service tripdesk-api · 2026-11-17 08:40 to 08:46 UTC · one span per line, in the order the store returned them",
  span({ name: "execute_tool rebook_ticket", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "0d6a3f8c2b7e1594", parent_id: "9e4b7c2a1d6f3058", start_time: "2026-11-17T08:44:33.850Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "c2e8a5f17b4d9036", parent_id: "a41c7e9b2d5f6083", start_time: "2026-11-17T08:42:12.160Z", status: "Error", "error.type": "timeout", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_workflow rebook-trip", trace_id: "7f1b2c9e4a6d4f0383e5b6a1c2d7f904", span_id: "3a9f6e2d8c1b5047", parent_id: "", start_time: "2026-11-17T08:43:05.110Z", status: "Unset", "gen_ai.conversation.id": "sess-2a90e6b1" }),
  span({ name: "execute_tool search_flights", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "8b3d0e6f2a7c1945", parent_id: "a41c7e9b2d5f6083", start_time: "2026-11-17T08:42:10.020Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_workflow rebook-trip", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "9e4b7c2a1d6f3058", parent_id: "", start_time: "2026-11-17T08:44:31.200Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "execute_tool rebook_ticket", trace_id: "7f1b2c9e4a6d4f0383e5b6a1c2d7f904", span_id: "e5c1a7d3f9b20864", parent_id: "3a9f6e2d8c1b5047", start_time: "2026-11-17T08:43:08.420Z", status: "Unset", "gen_ai.conversation.id": "sess-2a90e6b1" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "5f7a1c3e9d2b8064", parent_id: "a41c7e9b2d5f6083", start_time: "2026-11-17T08:42:08.960Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "4b8e2d6a0c9f1375", parent_id: "9e4b7c2a1d6f3058", start_time: "2026-11-17T08:44:34.700Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "execute_tool rebook_ticket", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "6b2f9d1c4e7a8035", parent_id: "a41c7e9b2d5f6083", start_time: "2026-11-17T08:42:11.402Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_workflow rebook-trip", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "a41c7e9b2d5f6083", parent_id: "", start_time: "2026-11-17T08:42:08.900Z", status: "Error", "error.type": "timeout", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "execute_tool search_flights", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "2c7f4a9e1b6d3085", parent_id: "9e4b7c2a1d6f3058", start_time: "2026-11-17T08:44:32.400Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "d793a4e5ff414da43355370e052c1071", span_id: "7d0c4b8f2e6a1593", parent_id: "a41c7e9b2d5f6083", start_time: "2026-11-17T08:42:10.480Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "1e9a5c7f3d0b2846", parent_id: "9e4b7c2a1d6f3058", start_time: "2026-11-17T08:44:31.260Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
  span({ name: "invoke_agent trip-rebooker", trace_id: "5c3e9a0d7b2f41e8a6d4c1f09e7b3a52", span_id: "8f2d6b0a4c1e7359", parent_id: "9e4b7c2a1d6f3058", start_time: "2026-11-17T08:44:32.900Z", status: "Unset", "gen_ai.conversation.id": "sess-7f21c9d4" }),
].join("\n");

const COMPLAINT = [
  "Complaint ref CX-88213, 17 November: \"My flight was changed twice this morning. The chat said something went wrong, so I asked again, and now I have two new tickets.\"",
  "Customer chat session (from the help desk): sess-7f21c9d4.",
].join("\n");

const FAILED = ["search_flights", "rebook_ticket", "the final invoke_agent call", "the root workflow only"];
const CAUSES = [
  "The first run rebooked, then its final answer timed out, so the customer asked again and a second full run rebooked again",
  "The application retried rebook_ticket after a timeout inside one run",
  "One run looped and called rebook_ticket repeatedly",
  "Someone outside the application ran the agent a second time",
];

export const AGMON_REBUILD: MissionTask = {
  type: "mission",
  id: "agmon-mx1",
  heading: "Rebuild the Complaint Runs",
  mentor: "Milena Dvorak, SOC Lead, Ostrava Travel",
  story: "The customer complaint from 17 November has come back with a reference number, and the platform team has exported every span the trace store holds for those minutes, shuffled as the store returned them. Milena wants the runs rebuilt from the export and a finding the service owner can act on.",
  objective: "Rebuild the runs of the complaint's conversation, find why the flight changed twice, and write the finding with the fix.",
  artifacts: [
    { id: "complaint", title: "The complaint", format: "text", body: COMPLAINT },
    { id: "export", title: "Span export (JSON lines)", format: "mono", body: EXPORT },
  ],
  steps: [
    {
      kind: "fields",
      id: "rebuild",
      xp: 35,
      prompt: "1. Keep only the spans of the complaint's conversation, then group them by trace_id: each trace is one run.\n2. In each run, find the root (no parent) and order its children by start_time.\n3. Read the status of every span and decide why the flight was changed twice.",
      artifactIds: ["complaint", "export"],
      fields: [
        {
          id: "runs", label: "Runs in the complaint's conversation that executed rebook_ticket", format: "int", accept: ["2"],
          coach: "Filter on gen_ai.conversation.id first, then count the distinct trace_id values that hold a rebook_ticket span.",
          traps: [{ value: "3", say: "One of the three runs with rebook_ticket belongs to another conversation, another customer." }],
        },
        {
          id: "root2", label: "span_id of the root of the second run", format: "text", accept: ["9e4b7c2a1d6f3058"],
          coach: "The root is the span with an empty parent_id. The second run starts later.",
          traps: [
            { value: "a41c7e9b2d5f6083", say: "That is the root of the first run, at 08:42:08." },
            { value: "3a9f6e2d8c1b5047", say: "That root belongs to another conversation." },
          ],
        },
        {
          id: "failed", label: "The step that failed in the first run", format: "choice", options: FAILED, accept: ["the final invoke_agent call"],
          coach: "Read the status of each child of the first run's root, in start_time order.",
        },
        {
          id: "cause", label: "Why the flight was changed twice", format: "choice", options: CAUSES, accept: [CAUSES[0]],
          coach: "Count the rebook_ticket spans per run and read their status, then read the complaint again.",
        },
      ],
      hint: "Conversation, then trace, then root, then children by time. Status tells you what failed.",
      where: "gen_ai.conversation.id and trace_id on each line, parent_id empty for the roots, then status and error.type.",
      worked: "sess-7f21c9d4 has **2** runs: d793... (root a41c7e9b2d5f6083, 08:42:08) and 5c3e... (root **9e4b7c2a1d6f3058**, 08:44:31). The third run, 7f1b..., is sess-2a90e6b1. Run 1: invoke_agent, search_flights, invoke_agent, rebook_ticket (Unset), then **the final invoke_agent call** with Error timeout, so the root ended in Error and the chat showed a failure. The customer asked again and run 2 did the whole rebooking again: **the first run rebooked, then its final answer timed out**. One rebook per run: not a loop, not a retry.",
      debrief: "Rebuilding the tree from a shuffled export is how you answer \"what did the agent do\" without the developers: conversation, trace, root, children by time. Here every tool succeeded; the harm came from a failed final answer after a successful write, which no single span shows on its own.",
    },
    {
      kind: "report",
      id: "finding",
      xp: 30,
      prompt: "Write the finding for Tomas Hruby, the service owner. One slot per part.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Two runs, what failed, why the customer asked again",
          checks: [
            { label: "Two runs in the same conversation", anyOf: ["two runs", "2 runs", "second run", "two traces"] },
            { label: "The first run's final agent call timed out after rebook_ticket succeeded", anyOf: ["timeout", "timed out"] },
          ],
          forbidden: [
            { pattern: "re:\\bloop", say: "Each run called rebook_ticket once. A loop is the same tool succeeding again and again inside one trace." },
            { pattern: "re:\\b(attacker|compromis|malicious)", say: "Both runs came from tripdesk-api through the customer's own chat. Nothing points to an outside actor." },
          ],
        },
        {
          id: "evidence", label: "Evidence", maxWords: 50, placeholder: "The ids and fields that prove it",
          checks: [
            { label: "Cites the conversation id", anyOf: ["sess-7f21c9d4"] },
            { label: "Cites the status or error.type", anyOf: ["status", "error.type", "error"] },
          ],
        },
        {
          id: "fix", label: "The control change", maxWords: 50, placeholder: "What stops a second rebooking next time",
          checks: [
            { label: "A check before rebooking (idempotency or an existing-change check), or an honest partial-success message", anyOf: ["idempot", "already", "existing", "check the booking", "before rebooking", "duplicate", "partial", "succeeded"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "Two runs in the same conversation. In the first, rebook_ticket succeeded, then the final agent call timed out, so the chat showed an error and the customer asked again; the second run rebooked again.",
          evidence: "Conversation sess-7f21c9d4; run 1 root a41c7e9b2d5f6083 with status Error, error.type timeout on the last invoke_agent span; run 2 root 9e4b7c2a1d6f3058, all Unset.",
          fix: "rebook_ticket should check whether the booking was already changed in this conversation (idempotency), and the app should tell the customer the rebooking succeeded even if the final answer failed.",
        },
      },
      hint: "What happened, the ids that prove it, and the one change that prevents it.",
      where: "Your step 1 answers and the status fields of the two runs.",
      worked: "What: two runs in one conversation; run 1 rebooked, then its final agent call timed out, the customer retried.\nEvidence: sess-7f21c9d4, root a41c7e9b2d5f6083 with Error timeout on the last invoke_agent, root 9e4b7c2a1d6f3058.\nFix: an idempotency check in rebook_ticket per conversation, and a partial-success message.",
      debrief: "Not every agent finding is an attack. A control change that comes out of a span tree (here, make the write tool idempotent) is the lessons-learned step that stops the next complaint, and it is only credible when the evidence names the ids someone else can pull.",
    },
  ],
};

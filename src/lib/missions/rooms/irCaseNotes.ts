/**
 * Room "ir-case-notes-documentation" (Marlowe Architects): two practical missions.
 *
 *   irdoc-mx1  rebuild Tomasz's first three notes for counsel: UTC times, labels, the record
 *              each entry rests on, then write the split 12:05 entries          (fields, report)
 *   irdoc-mx2  before the verdict on the Corvane collection: find the action-log row and the
 *              decision that cover it, with near misses on host and executor   (fields)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Imogen Hartree, IR Lead, Marlowe Architects";

const LABELS = ["Fact from a cited record", "Reported statement, attributed", "Hypothesis with its test", "Assumption, flagged for checking", "Judgment with its basis"];

export const IRDOC_REBUILD: MissionTask = {
  type: "mission",
  id: "irdoc-mx1",
  heading: "Rebuild Tomasz's Notes for Counsel",
  mentor: MENTOR,
  story: "Counsel sent Tomasz's notes back: mixed time zones, conclusions written as facts, actions with no record behind them. Imogen keeps his original lines and asks you to write the correction entries for the first three, using the records the SOC already holds. Tomasz read every time from a Chicago screen on Tuesday 17 November.",
  objective: "Give each of Tomasz's first three entries a UTC time, a label and the record it rests on, then write the two entries that replace his 12:05 line.",
  artifacts: [
    {
      id: "notes", title: "Tomasz Wierzba's original notes, 17 November (as written)", format: "mono",
      body: ["11:42  isolated 0417, full, done", "12:05  Lena installed the plugin, that's how they got in", "12:20  file server fine"].join("\n"),
    },
    {
      id: "teams", title: "Teams call summary, written by Tomasz at 18:20Z", format: "text",
      body: "Call with Lena Vos, 18:05Z to 18:14Z. Lena says that on Monday afternoon she downloaded and ran an installer for a rendering plugin a colleague had mentioned. She does not remember the website. She did not see any warning.",
    },
    {
      id: "fs", title: "Case record, open tasks at 18:30Z", format: "text",
      body: "T-07 Review MAR-FS-01 audit and SMB session logs for mar-ws-0417 sessions since Monday. Owner: Corvane. Status: not started.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "entries", xp: 35,
      prompt: "1. Convert each Chicago time to UTC (Chicago is six hours behind UTC in November).\n2. Label each entry with one of Marlowe's five labels.\n3. For entry 11:42, choose the record a correction entry must cite (you will read that record later in the room).",
      artifactIds: ["notes", "teams", "fs"],
      fields: [
        {
          id: "t1", label: "11:42 entry in UTC", format: "utc", placeholder: "hh:mm", accept: ["17:42"], tolerance: 0,
          coach: "Chicago runs on Central Standard Time in November: add six hours.",
          traps: [
            { value: "16:42", say: "That is UTC-5, Central Daylight Time. Daylight time ended on 1 November, so Chicago is UTC-6 on 17 November." },
            { value: "11:42", say: "That is the Chicago screen time. Counsel's first complaint was exactly this: a local time written without its zone." },
          ],
        },
        {
          id: "src1", label: "Record the 11:42 correction entry cites", format: "choice",
          options: ["The Defender machine action record for the isolation, by its ID", "Tomasz's own 11:42 note", "The Teams call summary"],
          accept: ["The Defender machine action record for the isolation, by its ID"],
          coach: "A note cannot be its own source. Which record would show the isolation was requested, by whom, and whether it finished?",
          traps: [{ value: "Tomasz's own 11:42 note", say: "The note is what counsel doubts. The correction entry must point to a record outside it: the isolation's machine action, by its ID." }],
        },
        {
          id: "l1", label: "Label for the rebuilt 11:42 entry", format: "choice", options: LABELS, accept: ["Fact from a cited record"],
          coach: "Once it cites the tool's own record of the action, what is it?",
        },
        {
          id: "l2a", label: "Label for 'Lena installed the plugin'", format: "choice", options: LABELS, accept: ["Reported statement, attributed"],
          coach: "Who is the source of this, and did anyone observe it in a record?",
          traps: [{ value: "Fact from a cited record", say: "Nobody has seen the installer in a log yet. Lena said it on a call: it proves what she said, not what happened." }],
        },
        {
          id: "l2b", label: "Label for 'that's how they got in'", format: "choice", options: LABELS, accept: ["Hypothesis with its test"],
          coach: "Is this observed, said by someone, or a proposed explanation that still needs a test?",
          traps: [{ value: "Judgment with its basis", say: "A judgment needs a basis in facts. Nothing yet links the plugin to the intrusion: it is a hypothesis until a record tests it." }],
        },
        {
          id: "l3", label: "Label for 'file server fine'", format: "choice", options: LABELS, accept: ["Assumption, flagged for checking"],
          coach: "Has anyone looked at the file server's logs? Read the open tasks.",
          traps: [{ value: "Fact from a cited record", say: "Task T-07, the file server log review, has not started. Nobody has observed that the server is fine." }],
        },
      ],
      hint: "For each line ask: who saw it, in which record, and has anyone checked it?",
      where: "The machine action, the call summary and the open task T-07 are the only records you have.",
      worked: "11:42 CST is 17:42Z; the correction cites the isolation's Defender machine action by its ID and is a fact from a cited record (what that record says about the scope is a later task's question). 'Lena installed the plugin' is her reported statement on the 18:05Z call; 'that's how they got in' is a hypothesis. 'File server fine' is an assumption, because T-07 has not started.",
      debrief: "Rebuilding notes is not rewriting history: the original lines stay, and each correction entry adds the UTC time, a label and the record behind it. Counsel can then test every statement against its source, which is what makes the record defensible.",
    },
    {
      kind: "report", id: "split", xp: 20,
      prompt: "Write the two correction entries that replace Tomasz's 12:05 line. Each starts with its UTC time, carries its label and names its source or test.",
      slots: [
        {
          id: "stmt", label: "Entry 1: the reported statement", maxWords: 45, placeholder: "UTC time, label, who said what, how",
          checks: [
            { label: "Gives the call time in UTC", anyOf: ["18:05"] },
            { label: "Attributes it to Lena Vos", anyOf: ["lena"] },
            { label: "Names the channel (Teams call)", anyOf: ["teams", "call"] },
            { label: "Labels it a reported statement", anyOf: ["reported", "statement", "said", "says"] },
          ],
          forbidden: [{ pattern: "re:that'?s how they got in", say: "The conclusion belongs in the second entry, as a hypothesis, not in the statement." }],
        },
        {
          id: "hyp", label: "Entry 2: the hypothesis and its test", maxWords: 50, placeholder: "The proposed cause and the record that would confirm or refute it",
          checks: [
            { label: "Labels it a hypothesis", anyOf: ["hypothes"] },
            { label: "Names a test in a record (proxy, download, process or file events)", anyOf: ["proxy", "download", "process", "deviceprocessevents", "devicefileevents", "file event", "installer hash", "browser history", "re:\\blogs?\\b"] },
          ],
          forbidden: [{ pattern: "re:\\b(confirmed|proven|proved)\\b", say: "Nothing has confirmed the plugin as the way in. A hypothesis stays open until its test is run." }],
        },
      ],
      solution: { slots: { stmt: "18:05Z Reported statement: on a Teams call Lena Vos said she ran a rendering plugin installer on Monday afternoon. Source: Teams call summary.", hyp: "18:25Z Hypothesis: the plugin installer was the way in. Test: proxy log and DeviceProcessEvents on mar-ws-0417 for the installer download and run on Monday." } },
      hint: "One entry for what Lena said, one for what it might mean and how you would check it.",
      where: "The Teams call summary gives the time and the words.",
      worked: "18:05Z, reported statement: on a Teams call Lena Vos said she ran a rendering plugin installer on Monday afternoon (source: call summary, TW). Then: hypothesis, the plugin installer was the initial access; test: the proxy log and DeviceProcessEvents on mar-ws-0417 for Monday's download and run.",
      debrief: "Splitting a mixed line keeps the statement true as a statement while the conclusion waits for evidence. The test written beside a hypothesis tells the next analyst exactly what would settle it.",
    },
  ],
};

export const IRDOC_ACTION_CHECK: MissionTask = {
  type: "mission",
  id: "irdoc-mx2",
  heading: "Before the Verdict: Which Row Covers the Collection?",
  mentor: MENTOR,
  story: "19:15Z on 17 November. A Sentinel rule for machine actions requested outside the SOC group fires: j.ferro@corvane.example ran CollectInvestigationPackage on mar-fs-01, created 19:10:22Z, finished 19:14:48Z. Before deciding, Imogen opens the incident's action log and decision log.",
  objective: "Name the action-log row and the decision that cover this collection, or say none does.",
  artifacts: [
    {
      id: "alog", title: "INC0049182 action log (excerpt)", format: "mono",
      body: [
        "row   | action                                   | target      | approved | executed by        | time (UTC)",
        "A-03  | Isolate device                           | MAR-WS-0417 | D-02     | T. Wierzba (SOC)   | 17:42Z",
        "A-04  | Collect investigation package            | MAR-FS-02   | D-03     | Corvane (retainer) | 18:40Z",
        "A-05  | Collect investigation package            | MAR-FS-01   | D-04     | Corvane (retainer) | 19:10Z",
        "A-06  | Collect investigation package            | MAR-FS-01   | D-05     | T. Wierzba (SOC)   | planned 18 Nov",
      ].join("\n"),
    },
    {
      id: "dlog", title: "INC0049182 decision log (excerpt)", format: "mono",
      body: [
        "D-02  17:40Z  I. Hartree  Isolate MAR-WS-0417 before collection: active beaconing every minute.",
        "D-03  18:31Z  I. Hartree  Corvane to collect a package from MAR-FS-02.",
        "D-04  19:02Z  I. Hartree  Corvane to collect a package from MAR-FS-01 tonight.",
        "D-05  19:30Z  I. Hartree  SOC to repeat the MAR-FS-01 package tomorrow after the backup window.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Match the alert's host, executor and time to the action log.\n2. Type the covering row and the decision it rests on, or none.\n3. Check that the decision came before the request.",
      artifactIds: ["alog", "dlog"],
      fields: [
        {
          id: "row", label: "Covering action-log row", format: "text", placeholder: "A-0n, or none", accept: ["A-05", "A05"],
          coach: "Three things must match: the host mar-fs-01, the executor Corvane, and tonight's time.",
          traps: [
            { value: "A-04", say: "A-04 is Corvane's package from MAR-FS-02, a different server." },
            { value: "A-06", say: "A-06 is the same server, but the SOC runs it tomorrow. The alert is Corvane tonight." },
            { value: "none", say: "One row matches the host, the executor and the time. Read the rows for MAR-FS-01 again." },
          ],
        },
        {
          id: "dec", label: "Decision it rests on", format: "text", placeholder: "D-0n", accept: ["D-04", "D04"],
          coach: "Read the approved column of the covering row, then find that decision.",
          traps: [{ value: "D-05", say: "D-05 approves tomorrow's SOC repeat, and it was written at 19:30Z, after the collection started." }],
        },
        {
          id: "before", label: "Was the decision made before the request?", format: "choice",
          options: ["Yes: 19:02Z, before the 19:10:22Z request", "No: it was made after the package finished"],
          accept: ["Yes: 19:02Z, before the 19:10:22Z request"],
          coach: "Compare the decision time with creationDateTimeUtc.",
        },
      ],
      hint: "Host, executor, time: one row has all three.",
      where: "The alert names mar-fs-01, j.ferro@corvane.example and 19:10:22Z.",
      worked: "A-05 covers it: MAR-FS-01, Corvane, 19:10Z, approved by D-04 at 19:02Z, eight minutes before the request. A-04 is another server; A-06 is the SOC tomorrow.",
      debrief: "An action log is evidence only when a row matches the host, the person and the time, and rests on a decision made before the act. Naming the row and the decision in the closing comment lets a reviewer re-check the closure.",
    },
  ],
};

showArtifactsOnReports(IRDOC_REBUILD);

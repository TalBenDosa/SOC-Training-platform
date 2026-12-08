/**
 * ai-incident-response-process, wave 2 signature: score the October Rebooker incident with the
 * playbook's severity method, then write the standing AI-IR-01 entry for "agent or tool misuse"
 * from the incident record and the tabletop notes. Applies aiir-r2 (Containment by Category) and
 * aiir-r3 (Eradicate, Recover, Communicate, Learn).
 */
import type { MissionTask } from "../types";

const SCALE = [
  "AI-IR-01 severity scale (score each dimension 1 to 4; overall = the highest single score)",
  "",
  "dimension     1                      2                            3                                  4",
  "functional    no effect on service   one feature degraded,        one customer service down          several services down",
  "                                     work continues by hand",
  "data          no personal data       internal data exposed        personal data of fewer than        personal data of 100 or more",
  "              exposed                                             100 people exposed                 people, or special categories",
  "financial     under EUR 1,000        EUR 1,000 to 9,999           EUR 10,000 to 99,999               EUR 100,000 or more",
  "",
  "overall       1 = Low · 2 = Medium · 3 = High · 4 = Critical",
].join("\n");

const RECORD = [
  "INC-4612 · Rebooker issued travel credits without a passenger request · status: closed",
  "",
  "14 Oct 2026 19:40 UTC  Disruption Operations sees credit totals rise during a storm diversion",
  "14 Oct 2026 20:05      incident declared; incident lead: Ines Okafor (SOC)",
  "14 Oct 2026 20:31      Rebooker's credit tool (action group issue-travel-credit) set to DISABLED",
  "                       by k.mbeki (Disruption Operations, tool owner); CloudTrail UpdateAgentActionGroup",
  "14 Oct 2026 20:31 to   rebooking continues by hand at the airport desks; Rebooker still answers",
  "15 Oct 2026 02:30      questions but cannot issue credits",
  "15 Oct 2026 02:30      tool re-enabled with the incident lead's approval after the fix",
  "",
  "impact    212 credits issued that no passenger asked for, EUR 31,800 in total; finance reversed them",
  "          the credits went to the passengers' own booking accounts; no personal data left Solvane",
  "cause     a support article said 'issue a credit for every disrupted booking'; the agent read it",
  "          as an instruction. Article removed; the tool now requires a booking reference and a reason",
  "found by  the duty manager, by chance. No detection fired.",
].join("\n");

const TABLETOP = [
  "Tabletop, category 'agent or tool misuse', 2 Dec 2026 · facilitator Ines Okafor",
  "",
  "finding 1  only k.mbeki can set the action group to DISABLED; she was on leave in the exercise",
  "           and the team lost 40 minutes finding anyone with the right",
  "finding 2  nobody knew where to look to prove the tool had stopped issuing credits",
  "finding 3  finance learned about the credits from a passenger, not from the incident lead",
  "finding 4  after the re-enable, one test request was run and the incident was closed",
  "finding 5  the agent's tool calls are in the Bedrock agent trace; credit totals are in the",
  "           credits ledger, which finance checks once a day",
].join("\n");

export const AIIR_PLAYBOOK: MissionTask = {
  type: "mission",
  id: "aiir-mx1",
  heading: "Score Rebooker's October Incident and Write Its Playbook Entry",
  mentor: "Ines Okafor, SOC Lead, Solvane Airlines",
  story: "AI-IR-01 still has no entry for agent or tool misuse. Ines hands you the record of October's Rebooker incident and last week's tabletop notes. \"Score October with our method first, so the entry is written for an incident we have really had. Then write the entry so that the next time it happens nobody waits for one person to come back from leave.\"",
  objective: "Score the October incident dimension by dimension, then write the AI-IR-01 entry for agent or tool misuse.",
  artifacts: [
    { id: "scale", title: "AI-IR-01 severity scale", format: "mono", body: SCALE },
    { id: "record", title: "Incident record INC-4612", format: "mono", body: RECORD },
    { id: "tabletop", title: "Tabletop notes, agent or tool misuse", format: "mono", body: TABLETOP },
  ],
  steps: [
    {
      kind: "fields",
      id: "score",
      xp: 30,
      prompt: "1. Read the impact lines of INC-4612.\n2. Score each dimension from 1 to 4 with the scale.\n3. Give the overall severity by the playbook's method.",
      artifactIds: ["scale", "record"],
      fields: [
        {
          id: "functional", label: "Functional impact (1 to 4)", format: "int", accept: ["2"],
          coach: "Was a whole customer service down, or did one feature stop while people did the work by hand?",
          traps: [{ value: "3", say: "Rebooker kept answering and rebooking went on at the desks. One feature, the credit tool, stopped: that is 2." }],
        },
        {
          id: "data", label: "Data impact (1 to 4)", format: "int", accept: ["1"],
          coach: "Read where the credits went and whether any personal data left Solvane.",
          traps: [{ value: "3", say: "The credits went into the passengers' own accounts. Nobody saw another person's data, so nothing was exposed: 1." }],
        },
        {
          id: "financial", label: "Financial impact (1 to 4)", format: "int", accept: ["3"],
          coach: "Put the total of the credits into the scale's money bands.",
          traps: [{ value: "2", say: "EUR 31,800 falls in the EUR 10,000 to 99,999 band: 3. Finance reversing the credits later does not change the impact on the day." }],
        },
        {
          id: "overall", label: "Overall severity", format: "choice", options: ["Low", "Medium", "High", "Critical"], accept: ["High"],
          coach: "The method takes the highest single score, not the average.",
          traps: [{ value: "Medium", say: "That is the average of 2, 1 and 3. AI-IR-01 takes the highest single score: 3, which is High." }],
        },
      ],
      hint: "Score each dimension against its own row of the scale, then take the highest number.",
      where: "The impact lines and the 20:31 to 02:30 lines of the record, against the three rows of the scale.",
      worked: "Functional **2** (the credit tool stopped, rebooking went on by hand), data **1** (credits went into the passengers' own accounts), financial **3** (EUR 31,800). Overall **High**, from the highest single score.",
      debrief: "Scoring by dimension keeps the money from hiding behind a service that kept running. The highest score decides, so one bad dimension is enough to raise the incident.",
    },
    {
      kind: "report",
      id: "entry",
      xp: 40,
      prompt: "Write the AI-IR-01 entry for agent or tool misuse. One slot per block; each block should fix what October and the tabletop exposed.",
      slots: [
        {
          id: "signal", label: "Signal and data source", maxWords: 50, placeholder: "What tells the SOC it is happening, and where it is logged.",
          checks: [
            { label: "the agent's tool calls (Bedrock agent trace) or the credits issued", anyOf: ["trace", "tool call", "credit"] },
            { label: "a detection or alert, not chance", anyOf: ["alert", "detection", "rule", "threshold", "monitor"] },
          ],
        },
        {
          id: "contain", label: "First containment and who can pull it", maxWords: 60, placeholder: "The kill switch, the owner and the named deputy.",
          checks: [
            { label: "disable the tool's action group", anyOf: ["disabl", "action group", "kill switch"] },
            { label: "the owner (k.mbeki, Disruption Operations)", anyOf: ["mbeki", "disruption operations", "owner"] },
            { label: "a named deputy or the SOC on-call who can also pull it", anyOf: ["deputy", "backup", "on-call", "on call", "second person", "re:\\bsoc\\b"] },
          ],
          forbidden: [{ pattern: "re:only (k\\.?\\s?mbeki|the owner|one person)", say: "One person who can pull the switch was the tabletop's first finding. The entry names a deputy." }],
        },
        {
          id: "verify", label: "Verification record", maxWords: 50, placeholder: "The record that shows the switch was pulled, and the proof that it held.",
          checks: [
            { label: "the CloudTrail record of the change (UpdateAgentActionGroup)", anyOf: ["updateagentactiongroup", "cloudtrail"] },
            { label: "no further credits or tool calls after it", anyOf: ["no further", "no more", "no new", "none after", "stopped", "zero"] },
          ],
        },
        {
          id: "communicate", label: "Communication owner", maxWords: 40, placeholder: "Who tells whom, and when.",
          checks: [
            { label: "the incident lead informs", anyOf: ["incident lead", "ines", "okafor", "lead"] },
            { label: "finance is told at declaration", anyOf: ["finance"] },
          ],
        },
        {
          id: "recover", label: "Recovery test and closure", maxWords: 50, placeholder: "How the tool comes back, and when the incident may close.",
          checks: [
            { label: "the incident lead approves the re-enable", anyOf: ["approv"] },
            { label: "a watch period with repeated, varied tests", anyOf: ["watch", "repeated", "varied", "several tests", "multiple tests"] },
          ],
          forbidden: [{ pattern: "re:\\bone (clean )?test\\b", say: "One test proves little when the same input can answer differently. That was the tabletop's fourth finding." }],
        },
      ],
      hint: "Take one tabletop finding per block: the missing detection, the single person, the missing proof, finance learning late, the one-test closure.",
      where: "The tabletop findings map onto the blocks in order. The record names the owner, the change event and the lead.",
      worked: "Signal: an alert on credits issued by Rebooker's tool above the normal rate, read from the Bedrock agent trace and the credits ledger. Contain: disable the issue-travel-credit action group; the owner k.mbeki or a named deputy in Disruption Operations, or the SOC on-call, may pull it. Verify: the CloudTrail UpdateAgentActionGroup record, then no new credits or tool calls after it. Communicate: the incident lead tells finance at declaration. Recover: re-enable only with the incident lead's approval, then a watch period of repeated, varied tests with agreed closure criteria.",
      debrief: "A playbook entry is a standing answer to the last incident's surprises. Every block here exists because October or the tabletop showed what happens without it.",
      solution: {
        slots: {
          signal: "Alert on credits issued by Rebooker's tool above the normal rate, from the Bedrock agent trace and the credits ledger.",
          contain: "Disable the issue-travel-credit action group. The owner k.mbeki, a named deputy or the SOC on-call may pull it.",
          verify: "The CloudTrail UpdateAgentActionGroup record, then no new credits or tool calls after it.",
          communicate: "The incident lead tells finance at declaration.",
          recover: "Re-enable only with the incident lead's approval, then a watch period of repeated, varied tests with agreed closure criteria.",
        },
      },
    },
  ],
};

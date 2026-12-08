/**
 * Room "incident-command-coordination" (Duneholm Foods): two practical missions.
 *
 *   ircmd-mx1  before the verdict on the mailbox permission: find the decision-log entry
 *              that covers it, checking action, executor and time            (fields)
 *   ircmd-mx2  write the 04:00 SITREP for leadership on Duneholm's template    (report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Bea Achterberg, Incident Commander, Duneholm Foods";

export const IRCMD_DECISION_CHECK: MissionTask = {
  type: "mission",
  id: "ircmd-mx1",
  heading: "Before the Verdict: Which Decision Covers the Grant?",
  mentor: MENTOR,
  story: "02:43 UTC. An alert fires: FullAccess granted on Karin Lindqvist's mailbox, which is under investigation in INC0081357. The audit record shows f.adebayo@duneholmfoods.example (UserType 2) ran Add-MailboxPermission at 02:41:19 from 198.51.100.20, giving n.petrova@duneholmfoods.example FullAccess with AutoMapping False. The mailbox incident keeps its own decision log.",
  objective: "Name the decision-log entry that covers this grant, or say none does.",
  artifacts: [
    {
      id: "mlog", title: "INC0081357 decision log at 02:43 UTC", format: "mono",
      body: [
        "M-01 | 01:41 | Revoke Karin's sessions and reset her password.",
        "       Decided: J. Brecht (IC). Executor: Identity SME. Status: executed 01:52.",
        "M-02 | 01:44 | Export, then disable, the hiding rule in k.lindqvist's mailbox.",
        "       Decided: J. Brecht (IC). Executor: F. Adebayo (messaging SME). Status: executed 02:05.",
        "M-03 | 02:35 | Grant N. Petrova (incident response analyst) FullAccess, no automapping, to the",
        "       k.lindqvist mailbox, to list which incident messages the intruder could read.",
        "       Decided: J. Brecht (IC). Executor: F. Adebayo from admin workstation ADM-WS-04 at head office",
        "       (internet egress 198.51.100.20). Check: Petrova can open the mailbox. Reverse: remove at closure.",
        "       Status: approved.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Compare the audit record with each entry: the action, the named executor and where from, and the time.\n2. Type the entry that covers the grant, or none.\n3. Answer the two checks a reviewer will ask about.",
      artifactIds: ["mlog"],
      fields: [
        {
          id: "entry", label: "Covering decision", format: "text", placeholder: "M-0n, or none", accept: ["M-03", "M03"],
          coach: "The action is a FullAccess grant to n.petrova. Only one entry approves that.",
          traps: [
            { value: "M-02", say: "M-02 has the same executor and the same mailbox, but it approves exporting and disabling the hiding rule, not a permission grant." },
            { value: "M-01", say: "M-01 is the session revoke and password reset, done by the identity SME." },
            { value: "none", say: "One entry names this action, this executor and this egress address. Read M-03 again." },
          ],
        },
        {
          id: "ip", label: "Does the record's ClientIP match the egress named in the decision?", format: "choice",
          options: ["Yes: 198.51.100.20, head office", "No: the decision names a different address", "The decision names no address"],
          accept: ["Yes: 198.51.100.20, head office"],
          coach: "The decision names the workstation and its internet egress.",
        },
        {
          id: "auto", label: "Does AutoMapping in the record match the decision?", format: "choice",
          options: ["Yes: False, as 'no automapping' requires", "No: the record turns automapping on"],
          accept: ["Yes: False, as 'no automapping' requires"],
          coach: "Read the Parameters list in the audit record.",
        },
      ],
      hint: "Action, executor, time: all three must match one approved entry.",
      where: "The audit record's Operation, UserId, ClientIP, Parameters and CreationTime.",
      worked: "M-03 covers it: FullAccess for n.petrova with automapping off, executed by F. Adebayo from head office's egress 198.51.100.20 at 02:41, six minutes after the 02:35 approval. M-02 is the same executor on a different action.",
      debrief: "Your own team's actions fire alerts too. A decision log turns them into evidence only when the action, the named executor and the time all match an approved entry. Any mismatch, such as automapping on or another address, makes it hostile until someone owns it.",
    },
  ],
};

export const IRCMD_SITREP: MissionTask = {
  type: "mission",
  id: "ircmd-mx2",
  heading: "Write the 04:00 SITREP for Leadership",
  mentor: MENTOR,
  story: "03:55 UTC. Leadership gets a written situation report every two hours, and the 04:00 one is due. Imogen Shaw, the communications lead, is tied up with the site director, so Bea asks you to draft it from the record. Leadership reads the first two lines and decides on the rest.",
  objective: "Write the 04:00 SITREP for INC0081342 on Duneholm's template, every line from the record.",
  artifacts: [
    {
      id: "notes", title: "INC0081342 work notes, 02:12 to 03:55 UTC (newest first)", format: "mono",
      body: [
        "03:52 l.varga      Clean rebuild image for line PCs in progress, C. Mwangi, due 05:30.",
        "03:40 b.achterberg D-05 drafted: keep packing line 3 stopped until 08:00 so the rebuild can finish.",
        "                   Needs the Ridgemoor site director, M. Kowal. Status: awaiting leadership.",
        "03:31 t.wilk       No new EDR detections in VLAN 30 since 01:58. 14 line PCs remain isolated.",
        "03:10 c.mwangi     D-03 executed: memory of RDG-LINE-07 captured and hashed (SHA-256 in E-04).",
        "02:58 i.shaw       MES-RDG-01 confirmed running; packing lines 2 and 3 stopped since 00:40.",
        "02:31 b.achterberg D-04 approved: remove the 02:04 core switch ACL; MES traffic restored 02:36.",
        "02:12 t.wilk       Unapproved ACL raised to IC; owner found (network SME), reversed under D-04.",
      ].join("\n"),
    },
    {
      id: "obj", title: "Objectives and roster", format: "mono",
      body: [
        "O1 stop spread beyond VLAN 30   O2 keep MES-RDG-01 running   O3 keep RDG-LINE-07 on for memory capture",
        "IC B. Achterberg | technical lead L. Varga | SMEs C. Mwangi, R. Oyelaran | scribe T. Wilk | comms I. Shaw",
        "Severity: high. Previous SITREP 02:00. Rhythm: SITREP every two hours.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "report", id: "sitrep", xp: 45,
      prompt: "Fill in each part of the template. Short lines, times in UTC, and nothing the record does not show.",
      slots: [
        {
          id: "status", label: "1. Status line", maxWords: 20, placeholder: "Incident, severity, IC, time issued",
          checks: [
            { label: "Incident number", anyOf: ["INC0081342"] },
            { label: "Severity", anyOf: ["high"] },
            { label: "IC", anyOf: ["achterberg"] },
            { label: "Time issued", anyOf: ["04:00"] },
          ],
        },
        {
          id: "bottom", label: "2. Bottom line and impact now", maxWords: 50, placeholder: "Where things stand; which services are affected",
          checks: [
            { label: "Spread is stopped (no new detections since 01:58)", anyOf: ["01:58", "no new", "stopped spread", "spread stopped", "contained"] },
            { label: "Packing lines 2 and 3 are stopped", anyOf: ["re:lines? 2 and 3", "line 2 and 3", "lines two and three"] },
            { label: "MES-RDG-01 is running", anyOf: ["mes-rdg-01", "mes"] },
          ],
        },
        {
          id: "done", label: "3. Done since 02:00", maxWords: 50, placeholder: "With times and results",
          checks: [
            { label: "Memory capture of RDG-LINE-07 at 03:10", anyOf: ["03:10"] },
            { label: "Unapproved ACL removed, MES traffic restored", anyOf: ["acl", "02:36", "d-04"] },
          ],
        },
        {
          id: "doing", label: "4. Doing now", maxWords: 35, placeholder: "With owners and due times",
          checks: [
            { label: "The rebuild image", anyOf: ["rebuild", "image"] },
            { label: "Its owner and due time", anyOf: ["05:30"] },
          ],
        },
        {
          id: "decide", label: "5. Decision needed from leadership", maxWords: 35, placeholder: "What, by whom, by when",
          checks: [
            { label: "Keep line 3 stopped until 08:00", anyOf: ["re:line 3[^.]{0,40}08:00", "re:08:00[^.]{0,40}line 3"] },
            { label: "Names who must decide (M. Kowal)", anyOf: ["kowal", "site director"] },
          ],
        },
        {
          id: "next", label: "6. Next update", maxWords: 10, placeholder: "Time",
          checks: [{ label: "Next SITREP at 06:00", anyOf: ["06:00"] }],
        },
      ],
      solution: {
        slots: {
          status: "INC0081342, severity high, IC B. Achterberg, issued 04:00 UTC.",
          bottom: "Spread stopped at 14 isolated line PCs, no new detections since 01:58. Packing lines 2 and 3 stopped; MES-RDG-01 running.",
          done: "03:10 memory of RDG-LINE-07 captured and hashed. 02:31 unapproved core switch ACL removed under D-04, MES traffic restored 02:36.",
          doing: "Clean rebuild image for line PCs, C. Mwangi, due 05:30.",
          decide: "Approve keeping line 3 stopped until 08:00 so the rebuild can finish; needs M. Kowal, site director.",
          next: "Next SITREP 06:00 UTC.",
        },
      },
      hint: "Leadership may read only the first two parts. Put the state of the incident and the business impact there.",
      where: "The work notes since 02:00 and the roster.",
      worked: "Status: INC0081342, high, IC B. Achterberg, 04:00 UTC. Bottom line: spread stopped at 14 isolated line PCs, nothing new since 01:58; lines 2 and 3 stopped, MES-RDG-01 running. Done: 03:10 memory of RDG-LINE-07 captured and hashed; unapproved ACL removed under D-04, MES traffic back at 02:36. Doing: rebuild image, C. Mwangi, due 05:30. Decision: keep line 3 stopped until 08:00, M. Kowal (site director). Next update 06:00.",
      debrief: "A SITREP is written for people who will not read the record: status and bottom line first, a decision request they can answer, and a next-update time the team then keeps even if nothing changes. Anything not in the record, such as who is behind the attack or whether data left, stays out until it is.",
    },
  ],
};

// Claims the record does not support: added to every SITREP slot.
const UNSUPPORTED = [
  { pattern: "re:\\b(exfiltrat|data (was )?(stolen|leaked|taken))", say: "Nothing in the record shows data leaving. A SITREP states only what the record shows." },
  { pattern: "re:\\b(ransomware gang|nation[- ]state|apt\\d*|threat actor group)\\b", say: "Nobody has attributed the attack. Attribution in a SITREP becomes a fact in leadership's mind." },
  { pattern: "re:\\bmerged?\\b[^.]{0,40}INC0081357|INC0081357[^.]{0,40}\\bmerged?\\b", say: "The mailbox incident is related, not merged: they share no device, account, file or address." },
];
for (const step of IRCMD_SITREP.steps) {
  if (step.kind === "report") for (const slot of step.slots) slot.forbidden = [...(slot.forbidden ?? []), ...UNSUPPORTED];
}

showArtifactsOnReports(IRCMD_SITREP);

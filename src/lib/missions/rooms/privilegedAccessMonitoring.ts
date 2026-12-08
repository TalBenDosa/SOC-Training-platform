/**
 * Room "privileged-access-monitoring": reconcile a day of privileged group changes against the
 * change calendar ("permitted" is not "authorized", priv-r1b).
 *
 *   priv-mx1  the record that covers the one authorized add, the adds no record covers, the
 *             account behind the night change, and the first action                     (fields)
 *
 * Rows are Microsoft Sentinel SecurityEvent columns from the domain controllers plus a change
 * calendar export. Answers are server-side.
 */
import type { MissionTask } from "../types";

const EVENTS = [
  "SecurityEvent, Computer in (IB-DC01, IB-DC02), EventID in (4720, 4728, 4729, 4732, 4756), 2026-11-27",
  "TimeGenerated  Computer  EventID  Activity                                                   SubjectUserName  MemberName / TargetUserName   TargetUserName (group)",
  "09:12:40  IB-DC01  4728  A member was added to a security-enabled global group          it.rhee          adm.okonjo                    Domain Admins",
  "11:52:03  IB-DC01  4729  A member was removed from a security-enabled global group      it.rhee          adm.okonjo                    Domain Admins",
  "13:05:18  IB-DC02  4728  A member was added to a security-enabled global group          it.rhee          svc-patchmgr                  Domain Admins",
  "15:40:09  IB-DC01  4732  A member was added to a security-enabled local group           it.voss          adm.lindahl                   Backup Operators",
  "22:47:31  IB-DC02  4720  A user account was created                                     svc-sqlagent     hd.temp02                     -",
  "22:48:02  IB-DC02  4728  A member was added to a security-enabled global group          svc-sqlagent     hd.temp02                     Domain Admins",
].join("\n");

const CHANGES = [
  "Change calendar export (ServiceNow change_request), approved changes touching privileged groups, 2026-11-27",
  "number      state        planned window (UTC)   requested_by  short_description",
  "CHG-55120   Implement    09:00 to 12:00          it.rhee       Add adm.okonjo to Domain Admins for the IB-DC03 in-place upgrade; remove after",
  "CHG-55131   Implement    13:00 to 14:00          it.rhee       Add svc-patchmgr to Server Operators for the patch agent rollout",
  "CHG-55137   Scheduled    2026-11-28 15:00 to 16:00  it.voss    Add adm.lindahl to Backup Operators for the tape library migration",
].join("\n");

const FIRST = [
  "Disable hd.temp02 and reset svc-sqlagent's password, then escalate",
  "Remove svc-patchmgr from Domain Admins and close the case",
  "Ask it.voss to raise a change for adm.lindahl",
  "Remove adm.okonjo from Domain Admins",
];

export const PRIV_MX1: MissionTask = {
  type: "mission",
  id: "priv-mx1",
  heading: "Every Privileged Add Needs a Record",
  mentor: "Wanjiru Castellan, PAM Security Lead",
  story: "Ironbridge Trust Bank's morning review: every add to a privileged group yesterday, from the domain controllers, beside the approved changes. Wanjiru: \"Each of these was permitted, or Windows would have refused it. Your job is authorized. Match each add to a record that names the same account, group and window, or flag it.\"",
  objective: "Reconcile each privileged group change with the change calendar, then pick the first action.",
  artifacts: [
    { id: "events", title: "Domain controller group changes (SecurityEvent)", format: "mono", body: EVENTS },
    { id: "changes", title: "Change calendar export", format: "mono", body: CHANGES },
  ],
  steps: [
    {
      kind: "fields", id: "reconcile", xp: 50,
      prompt: "1. For each add, look for a change record with the same account, the same group and a window that contains the time.\n2. Name the record that covers the one fully authorized add.\n3. List the accounts whose add no record covers.\n4. Name the account that made the night change.",
      artifactIds: ["events", "changes"],
      fields: [
        {
          id: "covering", label: "Change record that covers an add exactly", format: "text", accept: ["CHG-55120"],
          coach: "Account, group and window must all match.",
          traps: [
            { value: "CHG-55131", say: "CHG-55131 approves svc-patchmgr for Server Operators. The add went to Domain Admins: right account and window, wrong group." },
            { value: "CHG-55137", say: "CHG-55137 is scheduled for tomorrow, 15:00 to 16:00. The add happened today, a day early: right account and group, wrong window." },
          ],
        },
        {
          id: "uncovered", label: "Accounts added with no covering record (comma separated)", format: "set", item: "account",
          accept: ["svc-patchmgr", "adm.lindahl", "hd.temp02"],
          coach: "A near match is not a match: check the group and the date as well as the name.",
          traps: [{ value: "adm.okonjo", item: true, say: "adm.okonjo's add matches CHG-55120 in account, group and window, and the removal at 11:52 matches 'remove after'." }],
        },
        {
          id: "actor", label: "Account that made the night change", format: "account", accept: ["svc-sqlagent"],
          coach: "SubjectUserName on the 22:47 and 22:48 events.",
          traps: [{ value: "hd.temp02", say: "hd.temp02 is the account that was created and added. The subject, the account that did it, is the one to chase." }],
        },
      ],
      hint: "Three things must match for a record to cover an add: who, which group, and when.",
      where: "MemberName and the group column in the events; short_description and the planned window in the calendar.",
      worked: "**CHG-55120** covers adm.okonjo: Domain Admins, inside 09:00 to 12:00, removed at 11:52. Not covered: **svc-patchmgr** (approved for Server Operators, added to Domain Admins), **adm.lindahl** (approved for tomorrow, done today) and **hd.temp02** (no record at all). The night change was made by **svc-sqlagent**, a service account that should never create users.",
      debrief: "The two near misses are process failures to raise with IT: the wrong group is a privilege the change board never approved, and an early change skipped its window. The third is an attack: a service account creating a user and making it a Domain Admin at 22:47 is persistence, step 6 of the kill chain.",
    },
    {
      kind: "fields", id: "act", xp: 25,
      prompt: "Choose the first action.",
      artifactIds: ["events", "changes"],
      fields: [
        {
          id: "first", label: "First action", format: "choice", options: FIRST, accept: [FIRST[0]],
          coach: "Which of the three uncovered adds is an attacker, not a process slip?",
          traps: [
            { value: FIRST[1], say: "svc-patchmgr's add needs fixing, but it is IT's mistake with a record behind it. The night change has no record and was made by a service account." },
            { value: FIRST[3], say: "adm.okonjo's add was authorized and is already removed." },
          ],
        },
      ],
      hint: "Contain the attacker first; correct the process slips next.",
      where: "The 22:47 and 22:48 events.",
      worked: "Disable **hd.temp02**, reset **svc-sqlagent** and find how it was compromised (the SQL server it runs on is the place to start), then escalate. Afterwards: move svc-patchmgr to Server Operators as approved, and have IT explain the early Backup Operators change.",
      debrief: "Reconciling privileged changes against the change calendar every day is what turns 'permitted' into 'authorized'. A rule can do the matching; a person decides what a near miss means.",
    },
  ],
};

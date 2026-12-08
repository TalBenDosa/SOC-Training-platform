/**
 * Room "soc-structure", signature exercise (room review wave 2): the 07:00 shift
 * handover. The learner reads the night queue export and the Tier-2 engineer's last
 * work note, lists what is still open, then writes the four-part handover the reading
 * on shift work describes: open items with owners, what waits on whom, the SLA at risk,
 * and the first thing the day shift must do.
 */
import type { MissionTask } from "../types";

const QUEUE = [
  "GlobalBank SOC queue export, night shift 23:00-07:00 UTC, exported 06:50 UTC",
  "",
  "number      priority     state                   assigned_to        short_description                                                   resp_sla_due",
  "INC0045101  3-Moderate   Resolved                A. Kim (T1)        Impossible travel: k.lam signed in from Lisbon and Toronto           -",
  "INC0045104  4-Low        Resolved                A. Kim (T1)        Defender: EICAR test file on LAB-PC-03                              -",
  "INC0045107  2-High       In Progress             R. Haddad (T2)     EDR: encoded PowerShell from Excel on FIN-WS-022                    -",
  "INC0045110  3-Moderate   On Hold (Awaiting Caller) A. Kim (T1)      Phishing report: 'Payroll update' email, d.mensah clicked the link  -",
  "INC0045112  2-High       New                     (unassigned)       svc-backup added to Domain Admins on GB-DC02                        2026-03-11 07:20",
  "INC0045115  3-Moderate   New                     (unassigned)       DLP: 340 customer records emailed to a personal address             2026-03-11 10:41",
].join("\n");

const NOTES = [
  "Work notes (latest first)",
  "",
  "INC0045107  05:58  R. Haddad (T2): FIN-WS-022 isolated at 04:30. Found a scheduled task 'ExcelUpdate' and removed nothing yet. Persistence review continues on day shift with T. Ivers (T2). Do NOT release isolation.",
  "INC0045110  05:10  A. Kim (T1): Called d.mensah, no answer. She starts at 08:00. Need to know whether she typed her password on the page. Mail purge done for all 14 recipients.",
  "INC0045101  02:15  A. Kim (T1): Resolved as benign. k.lam's manager confirms the Toronto sign-in is his phone on roaming; the Lisbon sign-in is the laptop at the conference. Both devices are registered.",
  "INC0045104  01:40  A. Kim (T1): Resolved as benign. IT testing Defender on the lab PC, change CHG0031187.",
].join("\n");

export const SOC_STRUCT_HANDOVER: MissionTask = {
  type: "mission",
  id: "soc-struct-handover",
  heading: "The 07:00 Handover",
  mentor: "Alex Kim, Tier-1 Analyst, GlobalBank SOC (night shift)",
  story: "It is 06:50 and you have the night shift's queue. At 07:00 the day shift sits down and you go home. Whatever you do not hand over is lost: an escalated case nobody follows, a user nobody calls back, an SLA that breaches at 07:20 while everyone reads email. The reading's handoff list is your checklist: open incidents, escalated tickets waiting on someone, and what changed.",
  objective: "List what is still open, then write the four-part handover note for the day shift.",
  artifacts: [
    { id: "queue", title: "Night queue export (ServiceNow incident list)", format: "mono", body: QUEUE },
    { id: "notes", title: "Last work notes on each ticket", format: "mono", body: NOTES },
  ],
  steps: [
    {
      kind: "fields", id: "open", xp: 30,
      prompt: "1. Read the **state** of every ticket in the export.\n2. List the tickets the day shift **inherits** (anything not Resolved), one per line.\n3. Name the ticket whose response SLA **breaches first** if nobody picks it up.\n4. Name who owns the escalated EDR case **on the day shift**.",
      artifactIds: ["queue", "notes"],
      fields: [
        {
          id: "open", label: "Tickets still open (one per line)", format: "set", item: "text",
          accept: ["INC0045107", "INC0045110", "INC0045112", "INC0045115"],
          coach: "Resolved tickets are done and explained in their notes. Every other state (New, In Progress, On Hold) is work someone must carry.",
          traps: [
            { value: "INC0045101", item: true, say: "INC0045101 is Resolved, with the manager's confirmation in the note. It goes in no handover." },
            { value: "INC0045104", item: true, say: "INC0045104 is Resolved: IT's own Defender test under a change record." },
          ],
        },
        {
          id: "sla", label: "Breaches its response SLA first", format: "text", accept: ["INC0045112"],
          coach: "Only the New tickets have a response SLA still running. Compare their resp_sla_due times with 07:00.",
          traps: [{ value: "INC0045115", say: "INC0045115 is due at 10:41. The other New ticket is due 20 minutes after the shift change." }],
        },
        {
          id: "owner", label: "Day-shift owner of the EDR case", format: "text", accept: ["T. Ivers", "re:^(t\\.?\\s*)?ivers$"],
          coach: "The Tier-2 work note says who carries the persistence review on day shift.",
          traps: [{ value: "R. Haddad", say: "R. Haddad worked it overnight, but the note hands the review to a day-shift Tier-2 colleague." }],
        },
      ],
      hint: "State column first: Resolved is closed work, everything else is open work.",
      where: "Four tickets are not Resolved. Of the two New ones, compare resp_sla_due. The 05:58 note on the EDR case names the day-shift owner.",
      worked: "Open: **INC0045107** (T2, isolated host), **INC0045110** (waiting on the user), **INC0045112** and **INC0045115** (New, unassigned). **INC0045112** breaches first, at 07:20. The EDR case passes to **T. Ivers** (T2).",
      debrief: "A queue export shows states; the work notes show the story. The handover needs both: the state tells the day shift what is theirs, the note tells them what was already done and what must not be undone.",
    },
    {
      kind: "report", id: "note", xp: 40,
      prompt: "Write the handover note for the day shift, one slot at a time. Short lines, ticket numbers in every slot, nothing the evidence does not show.",
      slots: [
        {
          id: "open", label: "1. Open items and owners", maxWords: 80, placeholder: "Each open ticket, its state and who owns it",
          checks: [
            { label: "Names the EDR case", anyOf: ["INC0045107"] },
            { label: "Says Tier 2 owns it", anyOf: ["Ivers", "Haddad", "T2", "Tier 2", "tier-2"] },
            { label: "Names the phishing case", anyOf: ["INC0045110"] },
            { label: "Names the Domain Admins ticket", anyOf: ["INC0045112"] },
            { label: "Names the DLP ticket", anyOf: ["INC0045115"] },
          ],
          forbidden: [
            { pattern: "re:inc0045107[^.]{0,60}\\b(is|was|now|as|been)\\s+(closed|resolved)\\b", say: "INC0045107 is In Progress: the host is isolated and the persistence review is not finished." },
            { pattern: "re:(?<!(not|never|n't|no) )\\b(release|lift)\\b[^.]{0,30}\\bisolat", say: "The Tier-2 note says do not release isolation. A handover must never invite that." },
          ],
        },
        {
          id: "waiting", label: "2. Waiting on whom", maxWords: 50, placeholder: "Which ticket waits on which person, and for what",
          checks: [
            { label: "Names the ticket on hold", anyOf: ["INC0045110"] },
            { label: "Names the user it waits on", anyOf: ["d.mensah", "mensah"] },
            { label: "Says what is needed: whether she entered her password", anyOf: ["password", "credential", "typed", "entered"] },
          ],
        },
        {
          id: "sla", label: "3. SLA at risk", maxWords: 40, placeholder: "Which ticket, and when it breaches",
          checks: [
            { label: "Names the ticket", anyOf: ["INC0045112"] },
            { label: "Gives the breach time", anyOf: ["07:20", "7:20"] },
          ],
          forbidden: [{ pattern: "re:inc0045115[^.]{0,40}(07:|breach)", say: "INC0045115 is due at 10:41; the ticket that breaches at 07:20 is the Domain Admins change." }],
        },
        {
          id: "first", label: "4. First thing the day shift does", maxWords: 40, placeholder: "One action, and why it comes first",
          checks: [
            { label: "Picks up the Domain Admins ticket first", anyOf: ["INC0045112", "svc-backup", "Domain Admins"] },
            { label: "Says why: SLA, privilege or both", anyOf: ["sla", "07:20", "7:20", "privilege", "domain admin", "admin rights"] },
          ],
        },
      ],
      solution: {
        slots: {
          open: "INC0045107 In Progress, Tier 2 (T. Ivers from 07:00, R. Haddad overnight): FIN-WS-022 isolated, persistence review continues, keep isolation. INC0045110 On Hold with A. Kim's queue. INC0045112 and INC0045115 New, unassigned.",
          waiting: "INC0045110 waits on the user d.mensah (starts 08:00): call her and ask whether she entered her password on the page. Purge already done.",
          sla: "INC0045112 breaches its response SLA at 07:20.",
          first: "Pick up INC0045112 first: svc-backup added to Domain Admins, response SLA at 07:20 and a privilege change on a DC.",
        },
      },
      hint: "Write for someone who has not seen the night. Ticket number, state, owner, next action.",
      where: "Open items from step 1; the waiting ticket and what is needed from the 05:10 note; the SLA from resp_sla_due; the first action is the ticket that breaches first.",
      worked: "1. INC0045107 (T2, T. Ivers on day shift): FIN-WS-022 isolated, persistence review continues, keep isolation. INC0045110 On Hold. INC0045112 and INC0045115 New, unassigned.\n2. INC0045110 waits on d.mensah from 08:00: did she enter her password?\n3. INC0045112 breaches at 07:20.\n4. Take INC0045112 now: svc-backup in Domain Admins, SLA 07:20.",
      debrief: "That is a handover the day shift can act on in the first minute: what is theirs, who is waiting, what breaches next. Most missed incidents at shift change are not technical failures; they are a line that was not written.",
    },
  ],
};

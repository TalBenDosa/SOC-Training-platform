/**
 * incident-scoping-and-spread (IR track): the room's practical missions.
 *
 *  - irscope-mx1 (SIGNATURE) "Keep the Register After Pass 3": the learner sorts every host and
 *    account of pass 3 into Sorrelstone's statuses (sets with item traps), then writes the dated
 *    scope statement for the containment call.
 *  - irscope-mx2 "What Covers the Jump Host Logon?": before the verdict on the jump-host logon the
 *    learner matches it to the change records and the session recording index (one near miss).
 */
import type { MissionTask } from "../types";

const MENTOR = "Milosz Dunleavy";

export const IRSCOPE_MX1: MissionTask = {
  type: "mission",
  id: "irscope-mx1",
  heading: "Keep the Register After Pass 3",
  mentor: MENTOR,
  story: "24 November, 20:00 UTC. Pass 3 is done. Milosz needs the register and the scope statement for the 21:00 containment call, where each status turns into an action: isolate, reset, keep watching. \"Every row with the status its evidence supports. Not more, not less.\"",
  objective: "Sort every host and account from pass 3 into the register's statuses, then write the scope statement as of 20:00.",
  artifacts: [
    {
      id: "hosts",
      title: "Pass 3 evidence by host (10.40.30.88 identified from DHCP leases as SOR-SURV-PC03)",
      format: "text",
      body: [
        "SOR-SURV-PC03 (no sensor; logs collected by hand): System 7045, service GSyncSvc installed 20 Nov 22:10, path C:\\Windows\\gsyncsvc.exe.",
        "SOR-GEO-WS14: gsyncsvc.exe written over SMB on 21 Nov, then run (DeviceProcessEvents).",
        "SOR-ENG-WS07: gsyncsvc.exe written over SMB from WS14 by adm.quarrie on 23 Nov, then run.",
        "SOR-PAY01: LocalSessionManager 21, Remote Desktop session by adm.quarrie from WS14, 23 Nov 02:14.",
        "SOR-FS02: service started C:\\Windows\\gsyncsvc.exe (the alert), 24 Nov 01:51.",
        "SOR-LAB03 (no sensor; log collected): 4624 type 3 by adm.quarrie from WS14 and 5145 reads on the Assays share; no new process or service.",
        "SOR-DC02: 4769 for SOR-DC02$ from WS14; its Security log export is still running.",
        "SOR-BKP01: nightly network logons by svc_backup into WS14, FS02 and PAY01; sweeps find no hash, no process, no logon from scoped hosts or accounts.",
        "SOR-JMP01: network logon by adm.fenwyck into FS02 under an approved change; sweeps back to 25 October clean.",
        "Device inventory: 9 survey-office devices listed as \"Can be onboarded\" (no sensor).",
      ].join("\n"),
    },
    {
      id: "logons",
      title: "Logons on compromised hosts after each host's earliest compromise (Security 4624)",
      format: "mono",
      body: [
        "Host          Time (UTC)        Account            LogonType",
        "SOR-GEO-WS14  22 Nov 10:02      adm.quarrie        10",
        "SOR-PAY01     23 Nov 02:14      adm.quarrie        10",
        "SOR-PAY01     23 Nov 08:31      k.marsh            2",
        "SOR-PAY01     23 Nov 09:15      svc_backup         3",
        "SOR-FS02      24 Nov 02:30      adm.fenwyck        3",
        "SOR-FS02      24 Nov 03:00      svc_licmon         5",
        "SOR-FS02      24 Nov 03:10      svc_backup         3",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "register", xp: 45,
      prompt: "Use the five statuses from the first reading and the logon-type rule from the third.\n1. Hosts: compromised (code ran or a session was held), accessed, under investigation, cleared.\n2. Accounts: which accounts are newly credentials exposed? adm.quarrie is already compromised.\nSeparate names with commas.",
      artifactIds: ["hosts", "logons"],
      fields: [
        {
          id: "comp", label: "Compromised hosts", format: "set", item: "host",
          accept: ["SOR-SURV-PC03", "SOR-GEO-WS14", "SOR-ENG-WS07", "SOR-PAY01", "SOR-FS02"],
          coach: "Code ran or the intruder held a session. A share read, a ticket request and routine traffic are other statuses.",
          traps: [
            { value: "SOR-LAB03", item: true, say: "LAB03 shows a network logon and share reads with no new process or service: accessed, not compromised." },
            { value: "SOR-DC02", item: true, say: "A ticket request for DC02 from WS14 is an open pivot until its log export is read: under investigation." },
            { value: "SOR-JMP01", item: true, say: "The jump host's sweeps are clean and its logon is covered by a change: cleared, with that evidence." },
            { value: "SOR-BKP01", item: true, say: "Routine backup logons with clean sweeps: cleared, with that evidence." },
          ],
        },
        {
          id: "acc", label: "Accessed hosts", format: "set", item: "host",
          accept: ["SOR-LAB03"],
          coach: "Reached, with no execution.",
        },
        {
          id: "inv", label: "Hosts under investigation", format: "set", item: "host",
          accept: ["SOR-DC02"],
          coach: "A pivot points at it and the evidence that would settle it is not in yet.",
        },
        {
          id: "clr", label: "Cleared hosts", format: "set", item: "host",
          accept: ["SOR-JMP01", "SOR-BKP01"],
          coach: "Checked, with evidence named, and nothing found.",
        },
        {
          id: "exp", label: "Accounts newly credentials exposed", format: "set", item: "account",
          accept: ["k.marsh", "svc_licmon"],
          coach: "Logon types 2, 4, 5, 8, 9 and 10 leave reusable credentials; type 3 does not (without delegation).",
          traps: [
            { value: "adm.fenwyck", item: true, say: "adm.fenwyck logged on to FS02 with type 3, a network logon: no reusable credentials stay behind." },
            { value: "svc_backup", item: true, say: "svc_backup's logons are type 3, network logons: no reusable credentials stay behind." },
            { value: "adm.quarrie", item: true, say: "adm.quarrie is already compromised, a stronger status than exposed." },
          ],
        },
      ],
      hint: "Each status has a test. Apply the test to each host's evidence, not to how close the host sits to the alert.",
      where: "Host evidence: what happened on each host and whether it was run, read, requested or swept. Logon table: the logon type of each account on a compromised host.",
      worked: "Compromised: SOR-SURV-PC03, SOR-GEO-WS14, SOR-ENG-WS07, SOR-PAY01, SOR-FS02. Accessed: SOR-LAB03 (type 3 and share reads, no execution). Under investigation: SOR-DC02 (4769, export running). Cleared: SOR-JMP01 and SOR-BKP01, each with its clean sweeps. Credentials exposed: k.marsh (type 2 on PAY01 after 02:14) and svc_licmon (type 5 on FS02); adm.fenwyck and svc_backup used type 3.",
      debrief: "Each status turns into a different action at 21:00: compromised hosts are isolated, exposed accounts are reset, the DC stays under watch until its export is read, and the cleared hosts are named with the sweeps that cleared them.",
    },
    {
      kind: "report", id: "statement", xp: 30,
      prompt: "Write the scope statement for the 21:00 call, in the parts the third reading lists.",
      slots: [
        {
          id: "known", label: "As of, compromised, accessed, credentials exposed, cleared", maxWords: 90, placeholder: "As of 20:00 UTC 24 November: ...",
          checks: [
            { label: "As-of time", anyOf: ["20:00"] },
            { label: "Names compromised hosts", anyOf: ["SOR-FS02", "FS02"] },
            { label: "Names the accessed host", anyOf: ["SOR-LAB03", "LAB03"] },
            { label: "Names exposed accounts", anyOf: ["k.marsh", "svc_licmon"] },
            { label: "Says what clearing was based on", anyOf: ["sweep", "no evidence found"] },
          ],
          forbidden: [{ pattern: "re:\\bnot compromised\\b", say: "Write where you looked and what you found, not \"not compromised\": a log cannot prove that much." }],
        },
        {
          id: "open", label: "Under investigation, known unknowns, confidence, next update", maxWords: 70, placeholder: "DC02 ..., 9 devices ..., confidence ...",
          checks: [
            { label: "DC02 under investigation", anyOf: ["DC02"] },
            { label: "The devices without a sensor", anyOf: ["9", "nine", "Can be onboarded", "without a sensor", "no sensor", "unsensored"] },
            { label: "Confidence level", anyOf: ["medium"] },
            { label: "Next update time", anyOf: ["re:\\b([01]\\d|2[0-3]):[0-5]\\d\\b"] },
          ],
          forbidden: [{ pattern: "re:\\bhigh confidence\\b|confidence[^.]{0,20}\\bhigh\\b", say: "High confidence needs every host covered and a clean last pass. Named gaps under collection make it medium." }],
        },
      ],
      solution: {
        slots: {
          known: "As of 20:00 UTC 24 November. Compromised: SOR-SURV-PC03, SOR-GEO-WS14, SOR-ENG-WS07, SOR-PAY01, SOR-FS02, and adm.quarrie. Accessed: SOR-LAB03. Credentials exposed: k.marsh, svc_licmon. Cleared: SOR-JMP01 and SOR-BKP01, no evidence found in sweeps back to 25 October.",
          open: "Under investigation: SOR-DC02, its Security log export still running. Known unknowns: 9 survey-office devices without a sensor. Confidence medium: named gaps with collection under way. Next update 22:00 UTC.",
        },
      },
      hint: "Fixed time, every status, named gaps, a confidence with its reason, and when the next one comes.",
      where: "Your register from the previous step and the parts of a scope statement in the third reading.",
      worked: "As of 20:00 UTC: compromised SOR-SURV-PC03, WS14, WS07, PAY01, FS02 and adm.quarrie; accessed LAB03; exposed k.marsh, svc_licmon; cleared JMP01 and BKP01 (sweeps clean back to 25 Oct). Under investigation DC02 (export running). Known unknowns: 9 devices without a sensor. Confidence medium. Next update 22:00.",
      debrief: "The statement is honest about its edges: the DC export and the unsensored devices could still change the picture, and the confidence says so. A statement that waited for certainty would arrive after the containment call.",
    },
  ],
};

export const IRSCOPE_MX2: MissionTask = {
  type: "mission",
  id: "irscope-mx2",
  heading: "What Covers the Jump Host Logon?",
  mentor: MENTOR,
  story: "At 18:07 UTC on 24 November, Ysolde's hunt \"Logons into scoped hosts from sources not in the register\" returns a network logon by adm.fenwyck from SOR-JMP01 into SOR-FS02 at 18:06:41. Tobiah Fenwyck says he was doing something for the IR team. Milosz: \"For the IR team is not a record. Find the change for this host, this account and this hour, and check the jump host's own recording.\"",
  objective: "Match the jump-host logon to a change record and to the jump host's session recording.",
  artifacts: [
    {
      id: "chg",
      title: "Change records, 24 November (times UTC)",
      format: "text",
      body: "CHG0052301. Approved by the service desk manager. Implementer: adm.fenwyck. Restore deleted project files on SOR-FS01 from backup. Window 14:00 to 15:00.\n\nCHG0052317. Approved by Milosz Dunleavy. Implementer: adm.fenwyck, through SOR-JMP01. Export the share permissions of SOR-FS02 for the IR team. Window 18:00 to 19:00.\n\nCHG0052322. Approved by Milosz Dunleavy. Implementer: adm.quarrie. Rotate the service account password on SOR-FS02. Window 19:00 to 19:30. State: cancelled (account in scope).",
    },
    {
      id: "rec",
      title: "SOR-JMP01 session recording index, 24 November (UTC)",
      format: "mono",
      body: [
        "Start     End       Account       Target      Recording",
        "14:02:10  14:41:55  adm.fenwyck   SOR-FS01    rec-0f3a91",
        "17:58:20  18:31:07  adm.fenwyck   SOR-FS02    rec-0f3b27",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the change whose host, account and window cover a logon into SOR-FS02 at 18:06:41.\n2. Find the jump host recording that contains that minute.",
      artifactIds: ["chg", "rec"],
      fields: [
        {
          id: "chg", label: "The change that covers the logon (number, or none)", format: "text",
          accept: ["CHG0052317"],
          coach: "Host, account and window must all fit 18:06:41 into SOR-FS02.",
          traps: [
            { value: "CHG0052301", say: "Same administrator, but that change was a restore on SOR-FS01 between 14:00 and 15:00." },
            { value: "CHG0052322", say: "That change named another account and was cancelled." },
          ],
        },
        {
          id: "rec", label: "The recording that holds the session (recording ID)", format: "text",
          accept: ["rec-0f3b27"],
          coach: "The recording whose target is SOR-FS02 and whose start and end bracket 18:06:41.",
          traps: [{ value: "rec-0f3a91", say: "That recording is the afternoon restore on SOR-FS01." }],
        },
      ],
      hint: "Same administrator, three changes. Only one fits this host and this hour.",
      where: "Change records: implementer, host, window, state. Recording index: start, end, target.",
      worked: "CHG0052317 covers adm.fenwyck through SOR-JMP01 into SOR-FS02 between 18:00 and 19:00, and recording rec-0f3b27 (17:58:20 to 18:31:07, target SOR-FS02) contains the logon. CHG0052301 is the afternoon restore on SOR-FS01; CHG0052322 is another account and was cancelled.",
      debrief: "The change and the jump host's own recording agree on host, account and hour, so the logon is authorized work, and the recording can be reviewed if anyone doubts what was done in it.",
    },
  ],
};

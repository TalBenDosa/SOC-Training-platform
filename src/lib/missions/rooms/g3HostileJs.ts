/**
 * hostile-javascript-analysis (room review wave 2): the change record check before the
 * 04:00 cscript.exe verdict (hja-ac1). The learner names the deployment change that covers this
 * host, script path and schedule; a pilot change for the same script on other hosts is the near miss.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const HJA_CC1: MissionTask = changeCheck({
  id: "hja-cc1",
  heading: "Before the Verdict: Which Change Covers cscript.exe on TW-POS-07?",
  story: "Thursday 19 November, 04:00 UTC. The broad script-host rule fires on TW-POS-07, a store point-of-sale PC: cscript.exe runs a .js file as SYSTEM. Before you call it IT's job, check the endpoint-management change list: more than one change deploys inventory scripts this month.",
  alert: {
    title: "TW-POS-07: Sysmon event 1 (trimmed)",
    body: [
      "UtcTime: 2026-11-19 04:00:03.127",
      "Computer: TW-POS-07.tidewateroutfitters.local",
      "Image: C:\Windows\System32\cscript.exe",
      "CommandLine: cscript.exe //Nologo //B \"C:\ProgramData\TidewaterIT\Inventory\collect_inventory.js\"",
      "ParentImage: C:\Windows\System32\svchost.exe   ParentCommandLine: C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule",
      "User: NT AUTHORITY\SYSTEM",
    ].join("\n"),
  },
  calendar: {
    title: "Endpoint-management changes, November 2026",
    body: [
      "Change     | What is deployed                                                       | Targets                    | How it runs                         | State",
      "CHG-20918  | Retire inventory.vbs (old weekly inventory)                            | all store PCs TW-POS-*      | task removed                        | Closed",
      "CHG-20931  | Weekly hardware inventory: C:\ProgramData\TidewaterIT\Inventory\collect_inventory.js | all store PCs TW-POS-* | Task Scheduler, SYSTEM, Thu 04:00 UTC | Approved, live",
      "CHG-20944  | Pilot: inventory with software list, same script path                  | back-office PCs TW-BO-01 to TW-BO-06 | Task Scheduler, SYSTEM, Thu 04:00 UTC | Approved, pilot",
      "CHG-20950  | Browser update to the store build                                      | all store PCs TW-POS-*      | endpoint-management agent           | Scheduled 26 Nov",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG-20931", "CHG20931", "20931"],
  coachRecord: "Two changes run collect_inventory.js at 04:00 on Thursdays. Which one targets this kind of PC?",
  nearMiss: {
    id: "CHG-20944",
    reason: "It covers other hosts",
    say: "CHG-20944 runs the same script path at the same time, but only on the back-office PCs TW-BO-01 to TW-BO-06. TW-POS-07 is a store PC.",
  },
  otherTraps: [
    { value: "CHG-20918", say: "CHG-20918 removed the old inventory.vbs task; it runs nothing." },
    { value: "CHG-20950", say: "CHG-20950 is a browser update next week, through the agent, not a script task." },
  ],
  reasonOptions: ["It covers other hosts", "It runs at a different time", "It runs a different script", "Nothing, it covers the alert as well"],
  coachReason: "CHG-20944 has the same path and schedule. Compare its targets with the alert's computer name.",
  hint: "A deployment change covers a process only for the hosts, file and schedule it names.",
  where: "The alert's Computer, CommandLine and ParentCommandLine; the Targets and How it runs columns.",
  worked: "CHG-20931 covers it: the exact script path, all store PCs (TW-POS-07 is one), Task Scheduler as SYSTEM on Thursdays at 04:00 UTC; the parent is svchost.exe running the Schedule service. CHG-20944 runs the same file at the same time but only on TW-BO-01 to TW-BO-06.",
  debrief: "The file name alone proves nothing: an intruder can drop collect_inventory.js anywhere. What the change ties together is host group, path, account, parent and schedule. Close with the change number, and scope any exclusion to that path and that parent, never to cscript.exe.",
});

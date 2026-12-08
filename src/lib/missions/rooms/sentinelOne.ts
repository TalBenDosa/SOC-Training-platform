/**
 * Room "sentinelone": close out a half-finished mitigation.
 *
 *   s1-mx1  read the threat's mitigation state (API threat record), the Storyline's file events and
 *           a Deep Visibility hunt for the hash; decide what is still to do and the status   (fields)
 *
 * Field names follow the SentinelOne management API threat object (threatInfo, agentRealtimeInfo,
 * mitigationStatus). Answers are server-side.
 */
import type { MissionTask } from "../types";

const THREAT = `{
  "id": "1873350091442210813",
  "agentRealtimeInfo": {
    "agentComputerName": "LT-OPS-07",
    "agentMachineType": "laptop",
    "agentOsName": "Windows 11 Enterprise",
    "networkStatus": "connected",
    "agentMitigationMode": "protect"
  },
  "threatInfo": {
    "threatName": "PDFConvert.exe",
    "classification": "Trojan",
    "confidenceLevel": "malicious",
    "sha1": "3b5e9c0d7a41f2e86b0c9d1e2f3a4b5c6d7e8f90",
    "filePath": "\\\\Device\\\\HarddiskVolume3\\\\Users\\\\d.okafor\\\\Downloads\\\\PDFConvert.exe",
    "storyline": "C41E07A9D2B35F68",
    "createdAt": "2026-03-09T13:02:44.118Z",
    "mitigationStatus": "not_mitigated",
    "incidentStatus": "unresolved",
    "analystVerdict": "undefined"
  },
  "mitigationStatus": [
    { "action": "kill", "status": "success", "mitigationStartedAt": "2026-03-09T13:02:45.020Z" },
    { "action": "quarantine", "status": "success", "mitigationStartedAt": "2026-03-09T13:02:45.310Z" },
    { "action": "remediate", "status": "failed", "mitigationStartedAt": "2026-03-09T13:02:46.002Z",
      "description": "1 of 2 items could not be remediated" }
  ]
}`;

const STORYLINE = [
  "Deep Visibility, events with Storyline C41E07A9D2B35F68 on LT-OPS-07",
  "EventTime (UTC)           EventType        TgtFilePath / TaskName / DstIp",
  "2026-03-09 13:02:31.4     Process Creation PDFConvert.exe (parent chrome.exe)",
  "2026-03-09 13:02:33.9     File Creation    C:\\ProgramData\\SyncHelper\\sh.dll",
  "2026-03-09 13:02:34.2     Task Register    \\SyncHelperUpdate  (runs rundll32.exe C:\\ProgramData\\SyncHelper\\sh.dll,Run at logon)",
  "2026-03-09 13:02:36.7     IP Connect       198.51.100.61:443",
  "2026-03-09 13:02:44.1     (threat detected; kill and quarantine follow)",
  "",
  "File Modification events on user documents in this Storyline: 0",
  "Remediation report: removed registry value 0 of 0; scheduled task \\SyncHelperUpdate: FAILED (access denied); file sh.dll: not in the threat's scope",
].join("\n");

const DV_HUNT = [
  "Deep Visibility query: TgtFileSha1 = \"3b5e9c0d7a41f2e86b0c9d1e2f3a4b5c6d7e8f90\" OR TgtFilePath ContainsCIS \"SyncHelper\\sh.dll\"   (last 14 days, all sites)",
  "EventTime (UTC)           Endpoint      AgentMode   EventType         Path",
  "2026-03-09 13:02:31.4     LT-OPS-07     protect     Process Creation  C:\\Users\\d.okafor\\Downloads\\PDFConvert.exe",
  "2026-03-09 13:02:33.9     LT-OPS-07     protect     File Creation     C:\\ProgramData\\SyncHelper\\sh.dll",
  "2026-03-06 10:17:52.0     WS-YARD-03    detect      Process Creation  C:\\Users\\m.lind\\Downloads\\PDFConvert.exe",
  "2026-03-06 10:17:54.6     WS-YARD-03    detect      File Creation     C:\\ProgramData\\SyncHelper\\sh.dll",
  "",
  "Threats page: no threat card for WS-YARD-03.",
].join("\n");

const NEED = ["Needed", "Not needed"];
const STATUS = ["Resolved", "In progress", "Unresolved"];

export const S1_MX1: MissionTask = {
  type: "mission",
  id: "s1-mx1",
  heading: "What Is Left After Mitigation?",
  mentor: "Ingrid Solberg, Endpoint Security Lead",
  story: "A Trojan on LT-OPS-07 at Corran Freight. The threat card shows a green kill and a green quarantine, and a colleague wants to mark it resolved and move on. Ingrid: \"Green on two lines is not done. Read every action's status, read what the Storyline really left on disk, and hunt the hash before anyone closes anything.\"",
  objective: "Decide which actions are still needed, whether to cut the laptop off, which other endpoint has it, and the status to set.",
  artifacts: [
    { id: "threat", title: "Threat record (management API, threats endpoint)", format: "mono", body: THREAT },
    { id: "story", title: "Storyline events and remediation report", format: "mono", body: STORYLINE },
    { id: "hunt", title: "Deep Visibility hunt across all endpoints", format: "mono", body: DV_HUNT },
  ],
  steps: [
    {
      kind: "fields", id: "close", xp: 45,
      prompt: "1. Read each line of mitigationStatus and the remediation report.\n2. Read what the Storyline created and changed.\n3. Read the fleet-wide hunt.\n4. Decide each remaining action and the incident status.",
      artifactIds: ["threat", "story", "hunt"],
      fields: [
        {
          id: "remediate", label: "Remediate again (after fixing the cause of the failure)", format: "choice", options: NEED, accept: ["Needed"],
          coach: "Read the remediate action's status and the remediation report's FAILED line.",
          traps: [{ value: "Not needed", say: "The scheduled task failed to remediate, and it still runs sh.dll at every logon. Kill and quarantine removed the dropper only." }],
        },
        {
          id: "rollback", label: "Rollback to restore user files", format: "choice", options: NEED, accept: ["Not needed"],
          coach: "Rollback undoes file changes. How many user documents did this Storyline modify?",
          traps: [{ value: "Needed", say: "Rollback restores files the threat changed. This Storyline modified 0 user documents: there is nothing to restore, and rollback would not remove the task or the DLL." }],
        },
        {
          id: "network", label: "Disconnect LT-OPS-07 from the network now?", format: "choice",
          options: ["Yes, until the task and the DLL are removed", "No, the threat is killed and quarantined"],
          accept: ["Yes, until the task and the DLL are removed"],
          coach: "networkStatus is connected, and something set to run at the next logon is still on disk, with an address it already called.",
        },
        {
          id: "other", label: "Other endpoint with the same file", format: "host", accept: ["WS-YARD-03"],
          coach: "The hunt searches the hash and the dropped DLL across every site.",
        },
        {
          id: "status", label: "Incident status to set on the threat", format: "choice", options: STATUS, accept: ["In progress"],
          coach: "Work is still open on this threat.",
          traps: [{ value: "Resolved", say: "Resolved tells the next shift nothing is left. The task, the DLL and a second endpoint are still open." }],
        },
      ],
      hint: "Check each action's status, not the colour of the card. Then ask what the Storyline left behind that the threat's scope did not cover.",
      where: "mitigationStatus: remediate failed. Remediation report: the task failed and sh.dll was not in scope. File Modification events: 0. The hunt's rows from another endpoint in detect mode, and the line under them.",
      worked: "**Remediate: needed**: the scheduled task \\SyncHelperUpdate failed (access denied) and sh.dll was never in scope. **Rollback: not needed**: 0 user documents changed. **Disconnect LT-OPS-07** until the task and DLL are gone: it is connected and the task runs at the next logon. **WS-YARD-03** ran the same file three days earlier, in Detect mode, so nothing was blocked and no threat card exists. Set the threat **In progress**, and open a threat for WS-YARD-03.",
      debrief: "A half-finished mitigation is common: the agent kills and quarantines what it detected, and the persistence the dropper set up sits outside that scope. Deep Visibility shows what the threat card cannot: a machine in Detect mode that ran the same file with no alert at all.",
    },
  ],
};

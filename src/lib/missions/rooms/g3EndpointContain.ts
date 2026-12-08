/**
 * endpoint-containment (room review wave 2).
 *  - IRECON_CC1: the exclusion-rule check before the isolated-device verdict (irecon-ac1).
 *  - IRECON_MX1 (signature): fill the isolation request for tpa-qc-ws07 from the investigation
 *    package: mode, the one exclusion rule crane 7 needs, the action comment, and the follow-up
 *    action for the file on every device that saw it. (The XDR console has no isolation form for
 *    rooms yet, so the request is filled as fields.)
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRECON_CC1: MissionTask = changeCheck({
  id: "irecon-cc1",
  heading: "Before the Verdict: Which Exclusion Rule Covers the 02:47 Connection?",
  story: "02:47 UTC. Tidewater's custom detection Network connection from an isolated device fires on tpa-qc-ws07. Isolation was requested at 02:30:14 and Succeeded at 02:31:47. The organization's exclusion rules list has two CraneLink rules. Match the connection to the rule that actually applies to this isolation before you classify it.",
  alert: {
    title: "DeviceNetworkEvents row behind the detection (trimmed)",
    body: [
      "Timestamp: 2026-11-26T02:47:12.4410000Z   DeviceName: tpa-qc-ws07.tidewaterports.example   ActionType: ConnectionSuccess",
      "LocalIP: 10.40.12.37  LocalPort: 51734   RemoteIP: 10.40.20.15  RemotePort: 8443  Protocol: Tcp",
      "InitiatingProcessFolderPath: C:\\Program Files\\CraneLink\\CraneLinkAgent.exe   InitiatingProcessParentFileName: services.exe",
    ].join("\n"),
  },
  calendar: {
    title: "Defender settings: isolation exclusion rules (organization-wide)",
    body: [
      "ID     | Rule               | Process path                                      | Service | Direction | Remote IPs               | Last saved (UTC)      | By",
      "EXR-01 | GATE-OCR           | C:\\Program Files\\GateVision\\ocrsvc.exe             | (any)   | Outbound  | 10.40.30.8               | 2026-10-02 14:10      | r.brannagh",
      "EXR-03 | CRANE-TELEMETRY    | C:\\Program Files\\CraneLink\\CraneLinkAgent.exe      | (any)   | Outbound  | 10.40.20.15              | 2026-11-26 02:22      | a.thorsby (D-03)",
      "EXR-05 | CRANE-TELEMETRY-2  | C:\\Program Files\\CraneLink\\CraneLinkAgent.exe      | (any)   | Outbound  | 10.40.20.15, 10.40.20.16 | 2026-11-26 02:41      | r.brannagh",
      "",
      "Isolation request for tpa-qc-ws07: created 2026-11-26 02:30:14, scope Selective.",
    ].join("\n"),
  },
  recordNoun: "exclusion rule",
  record: ["EXR-03", "EXR03"],
  coachRecord: "Two rules match the process, direction and address. Which one existed when the isolation was requested? Type its ID.",
  nearMiss: {
    id: "EXR-05",
    reason: "It was saved after the isolation request",
    say: "EXR-05 (CRANE-TELEMETRY-2) matches the connection, but it was saved at 02:41, after the 02:30:14 request. Rule changes affect only new isolation requests, so it does not apply to this one.",
  },
  otherTraps: [{ value: "EXR-01", say: "GATE-OCR names ocrsvc.exe and 10.40.30.8. The connection is CraneLinkAgent.exe to 10.40.20.15." }],
  reasonOptions: ["It was saved after the isolation request", "It names a different process", "It names a different remote address", "Nothing, it covers the alert as well"],
  coachReason: "Same process, direction and address. Compare the saved time with the request time.",
  hint: "Process path, direction, remote IP, and when the rule was saved compared with when isolation was requested.",
  where: "InitiatingProcessFolderPath and RemoteIP in the row; every column of the rules list; the request time under it.",
  worked: "EXR-03, CRANE-TELEMETRY, covers it: CraneLinkAgent.exe at the rule's exact path (not a child process), outbound, to 10.40.20.15, saved at 02:22 before the 02:30:14 request. EXR-05, CRANE-TELEMETRY-2, matches too, but it was saved at 02:41, so this isolation never received it.",
  debrief: "The saved time is the column people skip. If the connection had gone to 10.40.20.16, only EXR-05 would match it, and that rule does not apply to this isolation: a connection the isolation should have blocked, and a real finding.",
});

const PACKAGE = [
  "Investigation package, tpa-qc-ws07, collected 02:24:51 UTC: ActiveNetConnections.txt (netstat -anob, trimmed)",
  "",
  "  Proto  Local Address          Foreign Address        State           PID",
  "  TCP    10.40.12.37:51702      10.40.20.15:8443       ESTABLISHED     3316",
  " [CraneLinkAgent.exe]",
  "  TCP    127.0.0.1:5150         127.0.0.1:51688        ESTABLISHED     3316",
  " [CraneLinkAgent.exe]",
  "  TCP    127.0.0.1:51688        127.0.0.1:5150         ESTABLISHED     6044",
  " [CraneLinkUI.exe]",
  "  TCP    10.40.12.37:51711      203.0.113.47:443       ESTABLISHED     7720",
  " [chartsync.exe]",
  "  TCP    10.40.12.37:51690      10.40.8.20:445         ESTABLISHED     4",
  " Can not obtain ownership information",
  "",
  "Processes.csv (trimmed): 3316 CraneLinkAgent.exe  parent services.exe  path C:\\Program Files\\CraneLink\\CraneLinkAgent.exe",
  "                         6044 CraneLinkUI.exe     parent explorer.exe  path C:\\Program Files\\CraneLink\\CraneLinkUI.exe",
  "                         7720 chartsync.exe       parent explorer.exe  path C:\\Users\\qc-shift\\AppData\\Roaming\\ChartSync\\chartsync.exe",
].join("\n");

const FILEPAGE = [
  "Defender file page: chartsync.exe (collected 02:28:40, A-03)",
  "SHA-256  4c1f0e9a7b2d63e85f10c9a4be7d2210f6a8c3e95b7d104e2a6f81c0d3b9e572",
  "Signer   (unsigned)",
  "Devices that observed this file in the last 30 days: tpa-qc-ws07 (first seen 2026-11-24 22:03), tpa-gate-kiosk03 (first seen 2026-11-25 06:47)",
  "",
  "Decision D-03 (Folarin Adeyemo, 02:20): isolate tpa-qc-ws07 keeping CraneLink to the crane 7 gateway; case INC0071264.",
].join("\n");

export const IRECON_MX1: MissionTask = {
  type: "mission",
  id: "irecon-mx1",
  heading: "Fill the Isolation Request for tpa-qc-ws07",
  story: "02:28 UTC. The package and the file are collected and the memory image has reached tpa-ev-01. Folarin has approved D-03: cut tpa-qc-ws07 off without stopping crane 7. Aveline asks you to fill the request before she presses the button: the mode, the one exclusion rule, the comment, and what happens to the file afterwards.",
  objective: "From the investigation package, define the isolation and its single exclusion rule, write the action comment, and choose the follow-up action for chartsync.exe.",
  artifacts: [
    { id: "package", title: "Investigation package, connections and processes", format: "mono", body: PACKAGE },
    { id: "file", title: "File page and decision D-03", format: "mono", body: FILEPAGE },
  ],
  steps: [
    {
      kind: "fields",
      id: "rule",
      prompt: [
        "1. Pick the isolation mode that lets one program keep working.",
        "2. In the connections, find the process that talks to the crane gateway. Type its full path from Processes.csv.",
        "3. Type the remote IP the rule allows, and pick the direction.",
      ].join("\n"),
      artifactIds: ["package"],
      fields: [
        { id: "mode", label: "Isolation mode", format: "choice", options: ["Full", "Selective"], accept: ["Selective"],
          coach: "Which mode applies exclusion rules at all?",
          traps: [{ value: "Full", say: "Full isolation applies no exclusions. Crane 7 would stop mid-load." }] },
        { id: "path", label: "Process path for the rule", format: "text", accept: ["C:\\Program Files\\CraneLink\\CraneLinkAgent.exe"],
          coach: "Which PID holds the connection to 8443?",
          traps: [{ value: "C:\\Program Files\\CraneLink\\CraneLinkUI.exe", say: "CraneLinkUI.exe talks only to the agent on 127.0.0.1:5150. The agent, PID 3316, holds the connection to the gateway." }] },
        { id: "ip", label: "Remote IP the rule allows", format: "ip", accept: ["10.40.20.15"],
          coach: "The foreign address of PID 3316's outside connection.",
          traps: [{ value: "10.40.8.20", say: "10.40.8.20:445 is a file share connection from System, PID 4. It is not crane traffic." }] },
        { id: "dir", label: "Direction", format: "choice", options: ["Outbound", "Inbound"], accept: ["Outbound"],
          coach: "Who opens the connection: the local port is the giveaway.",
          traps: [{ value: "Inbound", say: "The workstation starts this connection: a high local port to the gateway's 8443. That is outbound." }] },
      ],
      xp: 35,
      hint: "Match the PID on the line to port 8443 with Processes.csv.",
      where: "ActiveNetConnections.txt and Processes.csv in the package.",
      worked: "Selective isolation with one rule: process path C:\\Program Files\\CraneLink\\CraneLinkAgent.exe (PID 3316, parent services.exe), Outbound, remote IP 10.40.20.15. The UI talks to the agent over loopback, and the 445 session belongs to System. Nothing else gets an exclusion.",
      debrief: "The narrowest rule keeps the crane working and nothing else: one executable, one direction, one address. An exclusion does not cover child processes, so the path must be the program that holds the socket.",
    },
    {
      kind: "fields",
      id: "after",
      prompt: [
        "1. Type the action comment for the isolation. It must carry the case number and the decision that approved it.",
        "2. Pick what happens to chartsync.exe once tpa-qc-ws07 is isolated.",
      ].join("\n"),
      artifactIds: ["file"],
      fields: [
        { id: "comment", label: "Action comment", format: "text", accept: ["re:(?=.*inc0071264)(?=.*d-?03)"],
          coach: "Every action carries the case number and the approval behind it." },
        { id: "next", label: "Action for chartsync.exe", format: "choice",
          options: [
            "Stop and quarantine the file on every device that saw it, then a file indicator set to Block and remediate",
            "Live response remediate on tpa-qc-ws07 only",
            "A file indicator set to Audit, to watch where it runs",
            "Restrict app execution on tpa-qc-ws07",
          ],
          accept: ["Stop and quarantine the file on every device that saw it, then a file indicator set to Block and remediate"],
          coach: "How many devices saw the file?",
          traps: [
            { value: "Live response remediate on tpa-qc-ws07 only", say: "The file page shows a second device, tpa-gate-kiosk03. One-device remediation leaves it running there." },
            { value: "A file indicator set to Audit, to watch where it runs", say: "Audit only records. The file is unsigned, beaconing and approved for removal." },
          ] },
      ],
      xp: 25,
      hint: "Read the devices line on the file page.",
      where: "Decision D-03 and the devices line on the file page.",
      worked: "Comment: INC0071264 A-04 isolate per D-03 F. Adeyemo. Then stop and quarantine chartsync.exe on every device that saw it, tpa-qc-ws07 and tpa-gate-kiosk03, and add a file indicator for its SHA-256 set to Block and remediate so it stays blocked afterwards.",
      debrief: "The comment makes the action traceable to its approval in the machine action record. The file page widens the scope: a gate kiosk ran the same file, which is where the next beacon will come from if only one device is cleaned.",
      solution: { values: {
        comment: "INC0071264 A-04 isolate per D-03 F. Adeyemo",
        next: "Stop and quarantine the file on every device that saw it, then a file indicator set to Block and remediate",
      } },
    },
  ],
};

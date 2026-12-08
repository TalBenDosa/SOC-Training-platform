/**
 * Room "av-vs-edr-masterclass": one intrusion, two product layers.
 *
 *   edr-mx1  the Microsoft Defender Antivirus Operational log and the CrowdStrike Falcon telemetry
 *            of the same intrusion on WS-FIN-014: which steps each layer holds, the first one only
 *            EDR saw, the LSASS handle request decoded, and what actually acted          (fields)
 *
 * Answers are server-side.
 */
import type { MissionTask } from "../types";

const AV_LOG = [
  "Log Name: Microsoft-Windows-Windows Defender/Operational   Computer: WS-FIN-014.wrenfield.local",
  "",
  "Event ID 1116  2026-02-17T10:41:52Z  Level: Warning",
  "  Microsoft Defender Antivirus has detected malware or other potentially unwanted software.",
  "  Name: HackTool:Win32/Mimikatz.D   Severity: High   Category: Tool",
  "  Path: file:_C:\\ProgramData\\Help\\helper.exe",
  "  Detection Origin: Local machine   Detection Type: Concrete   Detection Source: Real-Time Protection",
  "  Process Name: C:\\Windows\\System32\\rundll32.exe   User: WRENFIELD\\m.ortiz",
  "",
  "Event ID 1117  2026-02-17T10:41:53Z  Level: Information",
  "  Microsoft Defender Antivirus has taken action to protect this machine from malware or other potentially unwanted software.",
  "  Name: HackTool:Win32/Mimikatz.D   Action: Quarantine   Action Status: No additional actions required",
  "  Path: file:_C:\\ProgramData\\Help\\helper.exe",
  "",
  "(no other 1116, 1117 or 1006 events on 2026-02-17)",
].join("\n");

const FALCON = [
  "Falcon event search, aid 4f1c...e20b (WS-FIN-014), 2026-02-17, selected fields",
  "",
  "S1  10:41:07Z  ProcessRollup2              ImageFileName=\\Device\\HarddiskVolume3\\Windows\\System32\\rundll32.exe  TargetProcessId=7716",
  "               CommandLine=rundll32.exe \\\\198.51.100.40@SSL\\DavWWWRoot\\print.dll,DllRegisterServer",
  "               ParentBaseFileName=explorer.exe  UserName=m.ortiz",
  "S2  10:41:31Z  FalconProcessHandleOpDetectInfo  ContextProcessId=7716  TargetProcessId=664 (lsass.exe)  DesiredAccess=4112",
  "S3  10:41:33Z  NewExecutableWritten       TargetFileName=\\Device\\HarddiskVolume3\\ProgramData\\Help\\helper.exe  ContextProcessId=7716",
  "S4  10:41:52Z  (no Falcon prevention on helper.exe; file removed at 10:41:53 by another process: MsMpEng.exe)",
  "S5  10:42:04Z  NetworkConnectIP4          ContextProcessId=7716  RemoteAddressIP4=198.51.100.40  RemotePort=443",
  "",
  "Detection: 'Credential Access via LSASS handle' (Medium)   PatternDispositionDescription: Detection, standard detection.",
].join("\n");

const MASKS = [
  "Process access rights (winnt.h)",
  "  0x0010  PROCESS_VM_READ                    read the process's memory",
  "  0x0020  PROCESS_VM_WRITE                   write the process's memory",
  "  0x0400  PROCESS_QUERY_INFORMATION          read token, priority, exit code",
  "  0x1000  PROCESS_QUERY_LIMITED_INFORMATION  read a limited subset (name, path)",
  "  0x1FFFFF PROCESS_ALL_ACCESS                every right",
].join("\n");

const STEPS = ["S1", "S2", "S3", "S4", "S5"];
const DECODES = [
  "0x1010: PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_VM_READ (enough to read LSASS memory)",
  "0x1FFFFF: PROCESS_ALL_ACCESS",
  "0x0410: PROCESS_QUERY_INFORMATION and PROCESS_VM_READ",
  "0x1000: PROCESS_QUERY_LIMITED_INFORMATION only (cannot read memory)",
];
const ACTED = [
  "The antivirus quarantined helper.exe; nothing blocked the DLL, the LSASS read or the connection",
  "Falcon prevented the LSASS read; the antivirus missed everything",
  "Both layers blocked the whole chain",
  "Neither layer took any action",
];

export const EDR_MX1: MissionTask = {
  type: "mission",
  id: "edr-mx1",
  heading: "What Did Each Layer See?",
  mentor: "Beatriz Monteiro, Head of IT Security",
  story: "WS-FIN-014 at Wrenfield Veterinary Group runs both Microsoft Defender Antivirus and the Falcon sensor in detect-only mode. The AV console says 'threat quarantined, no action needed'. Beatriz puts both logs side by side. \"The AV log is not wrong. It is just one line of a story. Tell me which lines each product has, and what was really stopped.\"",
  objective: "Map each step to the layer that recorded it, decode the LSASS handle request, and say what acted.",
  artifacts: [
    { id: "av", title: "Microsoft Defender Antivirus Operational log", format: "mono", body: AV_LOG },
    { id: "falcon", title: "CrowdStrike Falcon telemetry, same host and morning", format: "mono", body: FALCON },
    { id: "masks", title: "Access rights reference", format: "mono", body: MASKS },
  ],
  steps: [
    {
      kind: "fields", id: "layers", xp: 45,
      prompt: "1. Line up the two logs by time.\n2. Mark which steps (S1 to S5) the antivirus log holds.\n3. Find the first step only the EDR recorded.\n4. Decode the handle request on LSASS (DesiredAccess is decimal).\n5. Say what acted to stop anything.",
      artifactIds: ["av", "falcon", "masks"],
      fields: [
        {
          id: "avsteps", label: "Steps the antivirus log holds (comma separated)", format: "set", item: "text", accept: ["S4"],
          coach: "1116 and 1117 name one file, at 10:41:52. Which step is that?",
          traps: [{ value: "S3, S4", say: "S3 is the file being written, which Falcon recorded at 10:41:33. Defender's real-time protection reported it at 10:41:52 (S4): one detection on one file." }],
        },
        {
          id: "first", label: "First step only the EDR recorded", format: "choice", options: STEPS, accept: ["S1"],
          coach: "Which is the earliest step with no matching antivirus event?",
        },
        {
          id: "pid", label: "Process ID the handle request targeted", format: "int", accept: ["664"],
          coach: "TargetProcessId in the handle-operation event.",
          traps: [{ value: "7716", say: "7716 is rundll32.exe, the process asking for the handle (ContextProcessId). The target is LSASS." }],
        },
        {
          id: "mask", label: "DesiredAccess decoded", format: "choice", options: DECODES, accept: [DECODES[0]],
          coach: "4112 in hex is 0x1010. Split it into the rights in the reference.",
          traps: [{ value: DECODES[3], say: "0x1000 is only part of 0x1010. The remaining 0x0010 is PROCESS_VM_READ, which is what a memory dump needs." }],
        },
        {
          id: "acted", label: "What acted", format: "choice", options: ACTED, accept: [ACTED[0]],
          coach: "Read Falcon's PatternDispositionDescription, and the 1117 Action line.",
          traps: [{ value: ACTED[1], say: "Falcon's disposition is 'Detection, standard detection': it recorded and alerted, it did not prevent. The sensor is in detect-only mode." }],
        },
      ],
      hint: "An antivirus log lists files it judged; an EDR log lists everything that happened. Line them up by time.",
      where: "AV: 1116/1117 at 10:41:52-53 on helper.exe. Falcon: S1 rundll32 from a WebDAV share, S2 the handle op with DesiredAccess=4112, the disposition line.",
      worked: "The AV log holds **S4** only: it quarantined helper.exe (HackTool:Win32/Mimikatz.D) at 10:41:52. The first step only EDR saw is **S1**: signed rundll32.exe loading print.dll from a WebDAV share at 198.51.100.40, which no file scan sees on the local disk. S2: rundll32 (7716) opened **PID 664**, lsass.exe, with 4112 = **0x1010**, PROCESS_QUERY_LIMITED_INFORMATION plus PROCESS_VM_READ, enough to read credentials from memory. **The antivirus quarantined helper.exe; nothing blocked the DLL, the LSASS read or the connection** to 198.51.100.40 at 10:42:04.",
      debrief: "The AV console's 'quarantined, no action needed' is true for one file and silent about the rest: the loader ran from a signed Windows binary, read LSASS memory without writing a tool to disk, and called home. That is the room's point in one case: prevention acts on what it can judge, detection records what it cannot. Treat m.ortiz's credentials as exposed and hunt 198.51.100.40 across the fleet.",
    },
  ],
};

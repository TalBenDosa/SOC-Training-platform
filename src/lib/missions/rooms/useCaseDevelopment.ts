/**
 * Room "use-case-development": the signature deliverable, a use case that ships.
 *
 *   ucd-mx1  write the Sigma rule for "encoded PowerShell from an unexpected parent", test it on
 *            good and bad process events (the patch tool must stay quiet, filtered by parent and
 *            folder, never by user), then write the use-case card            (rule, report)
 */
import type { MissionEvent, MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const P = String.raw;
const MENTOR = "Noa Brenner, Detection Engineering Lead";
const DAY = "2026-07-08";
const DOM = "CORP";
const PS = P`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
const PATCH = P`C:\Program Files\NexPatch\Agent\nxagent.exe`;

interface W { host: string; user: string; time: string; parent: string; cmd: string; cwd: string; parentCmd?: string }
function ev(id: string, label: "bad" | "good", w: W, pid: number, note?: string): MissionEvent {
  return {
    id, label, note,
    fields: {
      EventID: 1,
      UtcTime: `${DAY} ${w.time}`,
      ProcessId: pid,
      Image: PS,
      OriginalFileName: "PowerShell.EXE",
      CommandLine: w.cmd,
      CurrentDirectory: w.cwd,
      User: w.user.includes("\\") ? w.user : `${DOM}\\${w.user}`,
      ParentImage: w.parent,
      ParentCommandLine: w.parentCmd ?? `"${w.parent}"`,
      Computer: `${w.host}.corp.example`,
    },
  };
}

const VISIBLE: MissionEvent[] = [
  ev("b1", "bad", { host: "WS-HR-017", user: "l.bennett", time: "08:41:12.334", parent: P`C:\Windows\System32\cmd.exe`, parentCmd: P`cmd.exe /c C:\Windows\Temp\upd.cmd`,
    cmd: "powershell.exe -nop -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA", cwd: "C:\\Windows\\Temp\\" }, 7120,
    "cmd.exe running a batch file from Windows\\Temp, which starts hidden encoded PowerShell."),
  ev("b2", "bad", { host: "WS-OPS-033", user: "k.mori", time: "09:05:47.019", parent: P`C:\Windows\System32\wscript.exe`, parentCmd: P`wscript.exe C:\Users\k.mori\AppData\Local\Temp\invoice_0708.js`,
    cmd: "powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAEkAbgB2AG8AawBlAC0AVwBlAGIAUgBlAHEAdQBlAHMAdAAp", cwd: "C:\\Users\\k.mori\\AppData\\Local\\Temp\\" }, 6604,
    "A script from a mail attachment, run by wscript, hands an encoded command to PowerShell."),
  ev("g1", "good", { host: "WS-FIN-021", user: P`NT AUTHORITY\SYSTEM`, time: "02:00:03.551", parent: PATCH,
    cmd: "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand UwB0AGEAcgB0AC0AUwBlAHIAdgBpAGMAZQAgAHcAdQBhAHUAcwBlAHIAdgA=", cwd: "C:\\Program Files\\NexPatch\\Scripts\\" }, 4412,
    "The NexPatch agent's nightly patch script: encoded on purpose, so it survives the agent's command quoting."),
  ev("g2", "good", { host: "WS-IT-004", user: "adm-jkeane", time: "10:12:40.208", parent: P`C:\Windows\explorer.exe`,
    cmd: P`powershell.exe -File \\corp-fs01\it$\scripts\Get-DiskReport.ps1`, cwd: "C:\\Users\\adm-jkeane\\" }, 9932,
    "An administrator running a signed report script from the IT share."),
  ev("g3", "good", { host: "WS-DEV-011", user: "s.okoro", time: "11:30:22.870", parent: P`C:\Users\s.okoro\AppData\Local\Programs\Microsoft VS Code\Code.exe`,
    cmd: "powershell.exe -NoLogo -NoProfile -Command Get-ChildItem", cwd: "C:\\src\\billing\\" }, 10288,
    "A developer's editor terminal."),
];

const HIDDEN: MissionEvent[] = [
  ev("hb1", "bad", { host: "SRV-APP-03", user: P`NT AUTHORITY\SYSTEM`, time: "13:02:09.114", parent: P`C:\Windows\System32\cmd.exe`, parentCmd: P`cmd.exe /c C:\ProgramData\svc\run.bat`,
    cmd: "powershell.exe -w hidden -ENC JABwAD0AJwBoAHQAdABwADoALwAvADEAOQA4AC4ANQAxAC4AMQAwADAALgA2ADYALwBhACcA", cwd: "C:\\ProgramData\\svc\\" }, 3304, "Malicious, and it runs as SYSTEM: a rule that excludes SYSTEM to quiet the patch agent misses it. Filter on the agent's parent image and folder instead."),
  ev("hb2", "bad", { host: "WS-LEG-009", user: "r.alvarez", time: "14:47:51.660", parent: P`C:\Windows\System32\rundll32.exe`,
    cmd: "powershell -EncodedCommand JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=", cwd: "C:\\Users\\r.alvarez\\Downloads\\" }, 8016, "Malicious: rundll32 starting encoded PowerShell from a Downloads folder. The full -EncodedCommand flag still contains -enc, and Sigma matching ignores case."),
  ev("hg1", "good", { host: "SRV-SQL-02", user: P`NT AUTHORITY\SYSTEM`, time: "02:00:05.002", parent: PATCH,
    cmd: "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand SQBuAHMAdABhAGwAbAAtAEgAbwB0AGYAaQB4AA==", cwd: "C:\\Program Files\\NexPatch\\Scripts\\" }, 2208, "Clean: the NexPatch agent on another server, same parent image and folder as the known patch run. Your filter must cover it."),
  ev("hg2", "good", { host: "WS-HR-002", user: "a.pires", time: "15:20:11.430", parent: P`C:\Windows\explorer.exe`,
    cmd: "powershell.exe -NoProfile -Command Get-Printer", cwd: "C:\\Users\\a.pires\\" }, 11520, "Clean: interactive PowerShell with no encoded command. The -enc condition keeps it out."),
];

const STARTER = P`title: Encoded PowerShell From an Unexpected Parent
id: 5b1d7c2e-8f3a-4c61-9e2b-7a0d4f6c1e93
status: experimental
description: Write what the rule detects.
tags:
  - attack.execution
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
  condition: selection
falsepositives:
  - Unknown
level: medium
`;

const SOLUTION = P`title: Encoded PowerShell From an Unexpected Parent
id: 5b1d7c2e-8f3a-4c61-9e2b-7a0d4f6c1e93
status: test
description: PowerShell started with an encoded command by anything other than the NexPatch agent running from its own folder.
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense-evasion
  - attack.t1027.010
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-enc'
  filter_nexpatch:
    ParentImage: 'C:\Program Files\NexPatch\Agent\nxagent.exe'
    CurrentDirectory|startswith: 'C:\Program Files\NexPatch\'
  condition: selection and not filter_nexpatch
falsepositives:
  - NexPatch agent patch scripts, filtered by parent image and folder
level: medium
`;

export const UCD_SHIP: MissionTask = {
  type: "mission",
  id: "ucd-mx1",
  heading: "Ship a Use Case: Rule, Test and Card",
  mentor: MENTOR,
  story: "The SOC wants a use case for encoded PowerShell. Last quarter's version was switched off after it fired every night at 02:00 on the patch tool, and nobody had written down what it was for. Noa gives you a test set of process events and one rule: it ships only with a passing test and a card the next analyst can work from.",
  objective: "Write the Sigma rule, make it pass on the test set and the hidden set, then write the use-case card.",
  events: VISIBLE,
  steps: [
    {
      kind: "rule", id: "rule", xp: 60, language: "sigma", fpBudget: 0,
      prompt: "1. Run the starter: it matches every PowerShell start.\n2. Add the encoded-command condition.\n3. Keep the NexPatch agent quiet with a filter on its parent image and its folder. **Never filter on a user:** an attacker can run as SYSTEM too.\n4. Every malicious event must match, here and in the hidden set; no clean event may match.",
      starter: STARTER,
      hidden: { events: HIDDEN },
      hint: "-enc is a prefix of -EncodedCommand, so one contains value catches both spellings.",
      where: "A filter block with ParentImage (the full agent path) and CurrentDirectory|startswith the NexPatch folder, then `selection and not filter_...`.",
      worked: "```yaml\n" + SOLUTION + "```\nThe selection catches -enc and -EncodedCommand in any letter case. The filter needs the NexPatch agent as parent and the NexPatch folder together, so a malicious command that only borrows one of them still fires. A filter on NT AUTHORITY\\SYSTEM would have hidden the hidden-set event on SRV-APP-03, where an attacker's batch file runs as SYSTEM.",
      debrief: "A use case ships with its test: known-bad events that must fire and known-good events that must not. Excluding the patch tool by what it is (its parent and folder) keeps the rule alive at 02:00 without blinding it to an attacker who runs as the same account.",
      solution: { source: SOLUTION },
    },
    {
      kind: "report", id: "card", xp: 40,
      prompt: "Write the use-case card for the registry. Short lines; the analyst who meets the first alert reads it.",
      slots: [
        {
          id: "goal", label: "Goal and ATT&CK", maxWords: 40, placeholder: "What it detects and the technique tags",
          checks: [
            { label: "What it detects (encoded PowerShell)", anyOf: ["encoded", "-enc", "base64"] },
            { label: "An ATT&CK tag (T1059.001 or T1027.010)", anyOf: ["t1059.001", "t1027.010"] },
          ],
        },
        {
          id: "data", label: "Data source", maxWords: 25, placeholder: "Which log and event",
          checks: [{ label: "Process creation (Sysmon event 1 or 4688)", anyOf: ["process creation", "process_creation", "sysmon", "event 1", "4688"] }],
        },
        {
          id: "fp", label: "Known false positives and how they are handled", maxWords: 40, placeholder: "What fires by design, and what you did",
          checks: [
            { label: "Names the patch tool", anyOf: ["nexpatch", "nxagent", "patch"] },
            { label: "Says how it is filtered (parent and folder)", anyOf: ["parent", "folder", "path", "currentdirectory"] },
          ],
          forbidden: [{ pattern: "re:(filter|exclude|exclusion|whitelist|allowlist)[^.]{0,30}(system|user|account)", say: "The rule must not exclude a user or SYSTEM: an attacker's process can run under the same account." }],
        },
        {
          id: "triage", label: "Triage steps", maxWords: 50, placeholder: "What the analyst checks first",
          checks: [
            { label: "Decode the command", anyOf: ["decode", "base64"] },
            { label: "Check the parent or the folder", anyOf: ["parent", "folder", "temp", "where it ran", "currentdirectory"] },
          ],
        },
        {
          id: "owner", label: "Owner, test and review", maxWords: 30, placeholder: "Who maintains it, how it is tested, when reviewed",
          checks: [
            { label: "An owner", anyOf: ["owner", "detection engineering", "noa", "team"] },
            { label: "The test (good and bad events, or replay)", anyOf: ["test", "replay", "purple", "red team"] },
          ],
        },
      ],
      solution: { slots: {
        goal: "Detect PowerShell started with an encoded command by an unexpected parent. ATT&CK T1059.001 and T1027.010.",
        data: "Process creation events, Sysmon event 1.",
        fp: "NexPatch agent patch scripts at 02:00, filtered by parent nxagent.exe and the NexPatch folder together.",
        triage: "Decode the Base64 command, then check the parent process and the folder it ran from (Temp, AppData, Downloads).",
        owner: "Owner: Detection Engineering. Tested on the good and bad event set; replay test and review every quarter.",
      } },
      hint: "Goal, data, false positives, triage, owner and test: what the next analyst needs and the rule cannot say.",
      where: "Your rule and the second reading's Sigma sections.",
      worked: "Goal: PowerShell with an encoded command from an unexpected parent, T1059.001 and T1027.010. Data: Sysmon event 1. False positives: NexPatch at 02:00, filtered by parent and folder. Triage: decode the Base64, check the parent and the folder. Owner: Detection Engineering, tested on the event set, reviewed quarterly.",
      debrief: "The card is what keeps a rule alive after its author moves on: what it is for, what it reads, what fires by design, what to check first and who owns it. Last quarter's rule died because that card did not exist.",
    },
  ],
};

showArtifactsOnReports(UCD_SHIP);

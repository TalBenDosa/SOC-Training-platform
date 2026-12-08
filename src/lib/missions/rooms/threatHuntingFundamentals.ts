/**
 * threat-hunting-fundamentals, signature exercise (room review wave 2):
 * "Run the Hunt: Hypothesis, Stack, Rare End, Record".
 * The learner works a hypothesis hunt for LSASS dumping with a signed Windows binary: reads a
 * 30-day stack of rundll32 parents, drills into the rare end, separates the true hit from a
 * benign administrative pattern, and writes the hunt record.
 * Replaces threat-hunt-q1 (dwell-time argument), threat-hunt-q2 (what to hunt, as a pick),
 * threat-hunt-q4 (stack result described in text) and threat-hunt-flag1 (parent name recall).
 *
 * Engine note: the KQL version (the learner writes the stack query against a mission dataset
 * with a shadow copy) needs a dataset registered in src/lib/missions/datasets/index.ts, a shared
 * file. Until then the stack and drill-down results are shown as query output (READY fallback).
 *
 * Sources: SANS "Threat Hunting with Stacking" and the PEAK/TaHiTI hunt frameworks (hypothesis,
 * data, analysis, documented outcome including null results); MITRE ATT&CK T1003.001 (LSASS
 * Memory, comsvcs.dll MiniDump) and T1569.002 (Service Execution, PsExec); Microsoft Learn,
 * DeviceProcessEvents table schema.
 */
import type { MissionTask } from "../types";

export const HUNT_LSASS: MissionTask = {
  type: "mission",
  id: "threat-hunt-m1",
  heading: "Run the Hunt: Hypothesis, Stack, Rare End, Record",
  mentor: "Theresa Mwangi",
  story: "Last month's intelligence report says the intrusion set that hit two chip suppliers dumps LSASS with rundll32.exe and comsvcs.dll, never with a tool your EDR would block by name. The indicators you blocked will not help: they change every campaign. Theresa gives you the hunt. \"Hypothesis first, then the data that would prove it, then the rare end of the stack. And write it up even if you find nothing: a hunt nobody can repeat did not happen.\"",
  objective: "Work the hypothesis through a stack and a drill-down, name the true hit and the benign pattern, and write a hunt record someone else can repeat.",
  artifacts: [
    {
      id: "th-m1-stack", title: "Stack: rundll32.exe by parent, all 1,512 devices, last 30 days (Defender XDR advanced hunting)", format: "mono",
      body: [
        "DeviceProcessEvents",
        "| where Timestamp > ago(30d)",
        "| where FileName =~ \"rundll32.exe\"",
        "| summarize Hosts = dcount(DeviceName), Events = count() by InitiatingProcessFileName",
        "| order by Hosts asc",
        "",
        "InitiatingProcessFileName   Hosts   Events",
        "cmd.exe                     1       1",
        "wmiprvse.exe                2       3",
        "control.exe                 311     1,206",
        "msiexec.exe                 604     7,930",
        "explorer.exe                1,377   58,112",
        "svchost.exe                 1,482   211,904",
      ].join("\n"),
    },
    {
      id: "th-m1-drill", title: "Drill-down: the rare end (Hosts below 5), all columns", format: "mono",
      body: [
        "DeviceProcessEvents",
        "| where Timestamp > ago(30d) and FileName =~ \"rundll32.exe\"",
        "| where InitiatingProcessFileName in~ (\"cmd.exe\", \"wmiprvse.exe\")",
        "| project Timestamp, DeviceName, AccountName, InitiatingProcessParentFileName, InitiatingProcessFileName, ProcessCommandLine",
        "",
        "Timestamp             DeviceName    AccountName    InitiatingProcessParentFileName  InitiatingProcessFileName  ProcessCommandLine",
        "2026-05-12T02:10:44Z  ALD-SQL-02    SYSTEM         svchost.exe                      wmiprvse.exe               rundll32.exe printui.dll,PrintUIEntry /ia /m \"Kyocera TASKalfa 5054ci KX\" /f \"C:\\Windows\\ccmcache\\4f\\oemsetup.inf\"",
        "2026-05-12T02:14:19Z  ALD-SQL-03    SYSTEM         svchost.exe                      wmiprvse.exe               rundll32.exe printui.dll,PrintUIEntry /ia /m \"Kyocera TASKalfa 5054ci KX\" /f \"C:\\Windows\\ccmcache\\4f\\oemsetup.inf\"",
        "2026-05-26T02:12:51Z  ALD-SQL-02    SYSTEM         svchost.exe                      wmiprvse.exe               rundll32.exe printui.dll,PrintUIEntry /dd /m \"Kyocera TASKalfa 5054ci KX\"",
        "2026-05-19T23:41:07Z  ALD-FIN-LT07  svc_helpdesk   PSEXESVC.exe                     cmd.exe                    rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Users\\Public\\Music\\wer4812.tmp full",
      ].join("\n"),
    },
    {
      id: "th-m1-ctx", title: "Context the hunter pulled", format: "mono",
      body: [
        "ALD-FIN-LT07: finance laptop, user k.otieno. lsass.exe PID at 2026-05-19 23:41 UTC: 712.",
        "svc_helpdesk: service desk account, used by the remote-support tool, which does not use PsExec. No change record for ALD-FIN-LT07 on 19 May.",
        "Configuration Manager deployment DPL-0447: 'Kyocera print driver to SQL hosts', maintenance window 12 and 26 May, 02:00-03:00 UTC.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "stack", xp: 30,
      prompt: "1. Read the stack from the top: the rare end is where an operator's one-off action hides among thousands of routine launches.\n2. Open the drill-down for the rare parents and read each command line.\n3. Name the host where the hypothesis is confirmed, how the command was started there, and the account.\n4. Explain the other rare rows with the context, so they do not stay as open leads.",
      artifactIds: ["th-m1-stack", "th-m1-drill", "th-m1-ctx"],
      fields: [
        { id: "host", label: "Host where LSASS was dumped", format: "host", placeholder: "device name", accept: ["ALD-FIN-LT07"], coach: "Read each command line in the drill-down: which one calls comsvcs.dll MiniDump on the LSASS PID?", traps: [{ value: "ALD-SQL-02", say: "Those rows install and remove a printer driver with printui.dll during a planned deployment. Read the command line." }] },
        {
          id: "how", label: "How did the operator start the command on that host?", format: "choice",
          options: [
            "Remotely, through PsExec: cmd.exe was started by the PsExec service",
            "From a phishing document the user opened",
            "From a scheduled task created on the laptop",
            "Through an interactive RDP session",
          ],
          accept: ["Remotely, through PsExec: cmd.exe was started by the PsExec service"],
          coach: "Read InitiatingProcessParentFileName on the true hit: the process one level above cmd.exe.",
        },
        { id: "acct", label: "Account the dump ran as", format: "account", placeholder: "account", accept: ["svc_helpdesk"], coach: "AccountName on the true hit." },
        {
          id: "benign", label: "The wmiprvse.exe rows are...", format: "choice",
          options: [
            "Benign: a Configuration Manager print-driver deployment in its maintenance window (printui.dll, not comsvcs.dll)",
            "Suspicious: wmiprvse.exe launching rundll32 is always lateral movement",
            "The same attacker, preparing the SQL hosts",
            "Unknown, so they stay open in the hunt record",
          ],
          accept: ["Benign: a Configuration Manager print-driver deployment in its maintenance window (printui.dll, not comsvcs.dll)"],
          coach: "Compare their command lines and times with deployment DPL-0447.",
        },
      ],
      hint: "Four rows sit at the rare end. Only one of them names comsvcs.dll.",
      where: "ProcessCommandLine in the drill-down, then InitiatingProcessParentFileName and AccountName on that row; the context box for the others.",
      worked: "ALD-FIN-LT07 at 2026-05-19 23:41:07 UTC: rundll32.exe comsvcs.dll, MiniDump 712 (lsass.exe's PID) to C:\\Users\\Public\\Music\\wer4812.tmp, run as svc_helpdesk, launched by cmd.exe whose parent is PSEXESVC.exe: remote execution with PsExec. The wmiprvse.exe rows are the DPL-0447 print-driver deployment on the SQL hosts inside its window.",
      debrief: "Stacking turns 280,000 launches into six lines; the hunt lives in the one or two rows at the bottom. The rare end is not automatically bad: two of the three rare parents were a planned deployment, and the hunt record should say so with the evidence, so the next hunter does not chase them again. The true hit also tells you how the operator arrived: PsExec with a service desk account.",
    },
    {
      kind: "report", id: "record", xp: 35,
      prompt: "Write the hunt record. One short block per slot.\n1. Hypothesis: what you looked for and why.\n2. Data and method: the source, the time range and how you analyzed it.\n3. Result: what you found, with the evidence.\n4. Benign explained: what you ruled out and why.\n5. Next: the hand-off and the detection this hunt should leave behind.",
      slots: [
        {
          id: "hyp", label: "Hypothesis", maxWords: 45, placeholder: "An operator does X with Y because...",
          checks: [
            { label: "Names LSASS dumping (credential dumping, T1003.001)", anyOf: ["lsass", "t1003", "credential dump"] },
            { label: "Names the method (rundll32 or comsvcs MiniDump)", anyOf: ["rundll32", "comsvcs", "minidump"] },
          ],
        },
        {
          id: "data", label: "Data and method", maxWords: 45, placeholder: "Source, range, analysis",
          checks: [
            { label: "Names the data source", anyOf: ["DeviceProcessEvents", "process events", "process creation", "EDR", "Defender"] },
            { label: "States the time range (30 days)", anyOf: ["30 days", "30d", "thirty days", "30-day", "month"] },
            { label: "Says how: stacking by parent, then a drill-down", anyOf: ["stack", "dcount", "summarize", "rare", "least frequent", "frequency"] },
          ],
        },
        {
          id: "result", label: "Result", maxWords: 50, placeholder: "What you found",
          checks: [
            { label: "Names the host", anyOf: ["ALD-FIN-LT07", "FIN-LT07"] },
            { label: "Names the account or the PsExec launch", anyOf: ["svc_helpdesk", "psexec", "psexesvc"] },
          ],
          forbidden: [{ pattern: "re:\\b(no|nothing)\\s+(found|malicious|suspicious)\\b", say: "The hypothesis was confirmed on one host. A record that says nothing was found sends the next reader the wrong way." }],
        },
        {
          id: "benign", label: "Benign explained", maxWords: 45, placeholder: "What you ruled out",
          checks: [
            { label: "Rules out the print-driver rows (printui, DPL-0447 or the SQL hosts)", anyOf: ["printui", "print driver", "printer driver", "DPL-0447", "ALD-SQL", "SQL host", "configuration manager", "sccm", "deployment"] },
          ],
        },
        {
          id: "next", label: "Next", maxWords: 50, placeholder: "Hand-off and detection",
          checks: [
            { label: "Hands off to incident response or escalates", anyOf: ["escalat", "incident", "IR ", "hand", "open a case", "raise"] },
            { label: "Proposes a detection for the pattern", anyOf: ["detection", "rule", "analytic", "alert"] },
          ],
        },
      ],
      solution: {
        slots: {
          hyp: "An operator dumps LSASS (T1003.001) with signed binaries, rundll32.exe and comsvcs.dll MiniDump, as the intelligence report describes, so name-based blocking would not see it.",
          data: "DeviceProcessEvents for all 1,512 devices over 30 days; stacked rundll32.exe by parent with dcount of hosts, then drilled into the rare parents (under 5 hosts).",
          result: "Confirmed on ALD-FIN-LT07 at 2026-05-19 23:41 UTC: comsvcs.dll MiniDump of PID 712 (lsass) as svc_helpdesk, launched by cmd.exe from PSEXESVC.exe.",
          benign: "wmiprvse.exe launches on ALD-SQL-02 and ALD-SQL-03 were printui.dll driver installs from Configuration Manager deployment DPL-0447 inside its window.",
          next: "Escalate to incident response now: ALD-FIN-LT07 and svc_helpdesk credentials. Build a detection rule for rundll32 with comsvcs and MiniDump in the command line.",
        },
      },
      hint: "A record lets someone repeat the hunt: what, where, how, what came out, and what changes because of it.",
      where: "Everything you need is in the three artifacts and your answers to the previous step.",
      worked: "Hypothesis: an operator dumps LSASS (T1003.001) with rundll32.exe and comsvcs.dll MiniDump.\nData and method: DeviceProcessEvents, 1,512 devices, 30 days; stack rundll32.exe by parent with host counts, drill into parents seen on fewer than 5 hosts.\nResult: confirmed on ALD-FIN-LT07, 19 May 23:41 UTC, MiniDump of PID 712 as svc_helpdesk, launched via PSEXESVC.exe.\nBenign explained: wmiprvse.exe rows on ALD-SQL-02 and -03 are printui.dll installs from DPL-0447 in its window.\nNext: escalate to IR (host and account); create a detection for rundll32 command lines with comsvcs and MiniDump; review other PsExec use by svc_helpdesk.",
      debrief: "A hunt produces three things: a finding or a documented null result, a list of benign patterns with their evidence, and something that makes the next hunt unnecessary: here, a detection rule for the exact command-line pattern. Writing down the query and the range is what makes the result repeatable.",
    },
  ],
};

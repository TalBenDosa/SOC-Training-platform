/**
 * edr-evidence-collection (IR track): the room's practical missions.
 *
 *  - iredr-mx1 (SIGNATURE) "Walk the Rollup": the learner rebuilds the process lineage on CHQ-RN-03
 *    by hand from raw Falcon events (ProcessRollup2, NetworkConnectIP4), using the sensor keys, not
 *    Windows PIDs, and writes the lineage note with keys and times.
 *  - iredr-mx2 "Check the Plot Tool Before the Verdict": before the verdict on the PlotQueue shell the
 *    learner reads the certificate rows, the inventory and the change calendar (one near miss).
 */
import type { MissionTask } from "../types";

const MENTOR = "Ilaria Vartanian";
const AID = "df429ff3c23be1164c46f6bd2716f6c9";
const CID = "e70118a2f83300c607d6b085af164c3f";

const pr2 = (o: Record<string, string>) => JSON.stringify({ event_simpleName: "ProcessRollup2", aid: AID, cid: CID, ...o });

export const IREDR_MX1: MissionTask = {
  type: "mission",
  id: "iredr-mx1",
  heading: "Walk the Rollup",
  mentor: MENTOR,
  story: "12:10 UTC. The render farm team exports every Falcon event on CHQ-RN-03 between 23:52:40 and 23:52:55 last night, as JSON lines, one event per line. Ilaria: \"The alert shows one PowerShell. I want the whole family: who started it, what it started, and where that went. Sensor keys only; a Windows PID is not a key.\"",
  objective: "Rebuild the process lineage around the hidden PowerShell from raw Falcon events, then write the lineage note with keys and times.",
  artifacts: [
    {
      id: "fdr",
      title: "Falcon event export, CHQ-RN-03, 30 November 23:52:40 to 23:52:55 UTC (timestamp in epoch milliseconds)",
      format: "mono",
      body: [
        pr2({ timestamp: "1796082761902", RawProcessId: "5912", TargetProcessId: "6157993028", ParentProcessId: "6157810455", ParentBaseFileName: "RenderAgent.exe", ImageFileName: "\\Device\\HarddiskVolume2\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c \\\\chq-fs-02\\jobs\\P-2291\\job.cmd", UserSid: "S-1-5-21-3184260917-2264531208-1840975523-1187", IntegrityLevel: "12288" }),
        pr2({ timestamp: "1796082761950", RawProcessId: "5920", TargetProcessId: "6157995117", ParentProcessId: "6157993028", ParentBaseFileName: "cmd.exe", ImageFileName: "\\Device\\HarddiskVolume2\\Windows\\System32\\conhost.exe", CommandLine: "\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1", UserSid: "S-1-5-21-3184260917-2264531208-1840975523-1187", IntegrityLevel: "12288" }),
        pr2({ timestamp: "1796082763418", RawProcessId: "6316", TargetProcessId: "6158204471", ParentProcessId: "6157993028", ParentBaseFileName: "cmd.exe", ImageFileName: "\\Device\\HarddiskVolume2\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", CommandLine: "powershell.exe -NoProfile -WindowStyle Hidden -File \\\\chq-fs-02\\jobs\\P-2291\\post_render.ps1", UserSid: "S-1-5-21-3184260917-2264531208-1840975523-1187", IntegrityLevel: "12288" }),
        JSON.stringify({ event_simpleName: "NetworkConnectIP4", aid: AID, cid: CID, timestamp: "1796082763611", ContextProcessId: "6158204471", LocalAddressIP4: "10.60.4.23", LocalPort: "50211", RemoteAddressIP4: "10.60.2.12", RemotePort: "445", Protocol: "6", ConnectionDirection: "0" }),
        pr2({ timestamp: "1796082769120", RawProcessId: "2280", TargetProcessId: "6158377190", ParentProcessId: "6158204471", ParentBaseFileName: "powershell.exe", ImageFileName: "\\Device\\HarddiskVolume2\\ProgramData\\RenderCache\\rnhelper.exe", CommandLine: "\"C:\\ProgramData\\RenderCache\\rnhelper.exe\" --svc", SHA256HashData: "5c1e8a0b47d29f36e0b7a4c8d1f25e93a6b0c7d48e2f1a95b3c6d70e4f8a2b19", UserSid: "S-1-5-21-3184260917-2264531208-1840975523-1187", IntegrityLevel: "12288" }),
        JSON.stringify({ event_simpleName: "NetworkConnectIP4", aid: AID, cid: CID, timestamp: "1796082770004", ContextProcessId: "6158377190", LocalAddressIP4: "10.60.4.23", LocalPort: "50217", RemoteAddressIP4: "203.0.113.94", RemotePort: "443", Protocol: "6", ConnectionDirection: "0" }),
      ].join("\n"),
    },
    {
      id: "hosts",
      title: "Render farm notes",
      format: "text",
      body: "chq-fs-02 (10.60.2.12) is the job file share. RenderAgent.exe is the render farm's job service: it runs each job's job.cmd from the share. CHQ-RN-03 is 10.60.4.23.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "walk", xp: 40,
      prompt: "Start from the PowerShell event (RawProcessId 6316).\n1. Up: find the record whose TargetProcessId equals the PowerShell's ParentProcessId, and read who started that one.\n2. Down: find every record whose ParentProcessId equals the PowerShell's TargetProcessId.\n3. Out: match NetworkConnectIP4 events to a process by ContextProcessId.",
      artifactIds: ["fdr", "hosts"],
      fields: [
        {
          id: "top", label: "The program that started cmd.exe (file name)", format: "text",
          accept: ["RenderAgent.exe", "RenderAgent"],
          coach: "Read ParentBaseFileName on the cmd.exe record, or follow its ParentProcessId.",
        },
        {
          id: "child", label: "The sensor key (TargetProcessId) of the program the PowerShell started", format: "int",
          accept: ["6158377190"],
          coach: "Search ParentProcessId for the PowerShell's TargetProcessId. Ignore conhost.exe: its parent is cmd.exe, so it is the PowerShell's sibling.",
          traps: [
            { value: "2280", say: "2280 is RawProcessId, the Windows PID. Windows reuses PIDs; the sensor key is TargetProcessId." },
            { value: "6157995117", say: "That is conhost.exe. Its ParentProcessId is cmd.exe's key, so it is a sibling of the PowerShell, not its child." },
          ],
        },
        {
          id: "image", label: "That program's file name", format: "text",
          accept: ["rnhelper.exe", "C:\\ProgramData\\RenderCache\\rnhelper.exe"],
          coach: "Read ImageFileName on the record you just found.",
        },
        {
          id: "remote", label: "The outside address that program connected to", format: "ip",
          accept: ["203.0.113.94"],
          coach: "A NetworkConnectIP4 event belongs to the process whose TargetProcessId is in its ContextProcessId.",
          traps: [{ value: "10.60.2.12", say: "That connection's ContextProcessId is the PowerShell itself, fetching the script over SMB (port 445) from the job share chq-fs-02." }],
        },
      ],
      hint: "Two keys, two directions: a record's own key is TargetProcessId, and its link up is ParentProcessId. Network events use ContextProcessId for the same key.",
      where: "Every ProcessRollup2 line: TargetProcessId, ParentProcessId, RawProcessId, ImageFileName. Every NetworkConnectIP4 line: ContextProcessId and RemoteAddressIP4.",
      worked: "Up: PowerShell's ParentProcessId 6157993028 is cmd.exe (job.cmd from the share), whose parent is RenderAgent.exe (6157810455). Down: the only record with ParentProcessId 6158204471 is rnhelper.exe, TargetProcessId 6158377190 (Windows PID 2280), from C:\\ProgramData\\RenderCache, started 23:52:49.120. conhost.exe is cmd.exe's child, a sibling. Out: ContextProcessId 6158377190 connected to 203.0.113.94:443 at 23:52:50.004; the PowerShell's own connection is SMB to chq-fs-02.",
      debrief: "The lineage now runs job service, job script, hidden PowerShell, a program dropped in ProgramData, an outbound connection one second later. Each link rests on a sensor key that Windows never reuses, so anyone can rebuild it from the same export.",
    },
    {
      kind: "report", id: "note", xp: 25,
      prompt: "Write the lineage note for the case file. Each link names the child, the parent, both keys and the time (UTC).",
      slots: [
        {
          id: "lineage", label: "Lineage, top to bottom", maxWords: 90, placeholder: "RenderAgent.exe > cmd.exe > powershell.exe > ... with keys and times",
          checks: [
            { label: "Gives cmd.exe's key", anyOf: ["6157993028"] },
            { label: "Gives the PowerShell's key", anyOf: ["6158204471"] },
            { label: "Gives the child's key", anyOf: ["6158377190"] },
            { label: "Names the child program", anyOf: ["rnhelper.exe", "rnhelper"] },
            { label: "Gives the outside address", anyOf: ["203.0.113.94"] },
            { label: "Gives a UTC time", anyOf: ["23:52"] },
          ],
          forbidden: [{ pattern: "re:\\bconhost\\b[^.]*(child of|started by) (the )?powershell", say: "conhost.exe was started by cmd.exe, not by the PowerShell." }],
        },
      ],
      solution: {
        slots: {
          lineage: "RenderAgent.exe (6157810455) started cmd.exe (6157993028) at 23:52:41.902 UTC; cmd.exe started powershell.exe (6158204471, PID 6316) at 23:52:43.418; powershell.exe started rnhelper.exe (6158377190, PID 2280) at 23:52:49.120; rnhelper.exe connected to 203.0.113.94:443 at 23:52:50.004.",
        },
      },
      hint: "One line per link, child first: name, key, parent key, time.",
      where: "Your answers in the previous step and the timestamp of each event (epoch milliseconds, UTC).",
      worked: "RenderAgent.exe (6157810455) > cmd.exe (6157993028, 23:52:41.902 UTC) > powershell.exe (6158204471, 23:52:43.418) > rnhelper.exe (6158377190, 23:52:49.120) > 203.0.113.94:443 (23:52:50.004).",
      debrief: "Keys and times make the note checkable: a reviewer searches each key and lands on the same record. The next collection is rnhelper.exe itself, pulled with RTR get and matched to SHA256HashData on arrival.",
    },
  ],
};

export const IREDR_MX2: MissionTask = {
  type: "mission",
  id: "iredr-mx2",
  heading: "Check the Plot Tool Before the Verdict",
  mentor: MENTOR,
  story: "Ilaria asks Tancred to classify one more alert on chq-cad-07 before the timeline is closed: Coldharbour's own custom detection, Engineering application starts a command shell, fired on Monday 30 November at 14:02 UTC. Rhys Carrick, who owns PlotQueue, says on the phone that it is his tool. Ilaria: \"Good. Now show me it in the records: who signed the parent, which version is installed, and which change put it there.\"",
  objective: "Prove from the certificate rows, the inventory and the change calendar that PlotQueue on chq-cad-07 is the approved tool, and name the covering change.",
  artifacts: [
    {
      id: "row",
      title: "DeviceProcessEvents row behind the detection (extract)",
      format: "mono",
      body: "Timestamp=2026-11-30T14:02:09.1180000Z DeviceName=chq-cad-07.coldharbour.example FileName=cmd.exe ProcessCommandLine=cmd.exe /c \"C:\\Program Files\\Coldharbour\\PlotQueue\\scripts\\send_to_plotter.cmd\" P-2291-A1.pdf PLT-02 AccountName=l.holt InitiatingProcessFileName=PlotQueue.exe InitiatingProcessFolderPath=C:\\Program Files\\Coldharbour\\PlotQueue\\PlotQueue.exe InitiatingProcessSHA1=c27e7bbfaafe61a59fb28c891a30459c2363bbf1 ReportId=31877",
    },
    {
      id: "cert",
      title: "DeviceFileCertificateInfo, rows for two SHA1 values",
      format: "mono",
      body: [
        "SHA1                                      IsSigned IsTrusted Signer                          Issuer",
        "c27e7bbfaafe61a59fb28c891a30459c2363bbf1  true     true      Coldharbour Engineering Ltd     DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1",
        "9e04d1b6a3c7f2e85d10b4a9c6e3f7d2a8b5c1e0  false    false     ",
      ].join("\n"),
    },
    {
      id: "inv",
      title: "Software inventory, chq-cad-07 (extract)",
      format: "mono",
      body: "SoftwareName=PlotQueue SoftwareVendor=Coldharbour Engineering SoftwareVersion=3.2.0.418 InstallDate=2026-11-02 InstallPath=C:\\Program Files\\Coldharbour\\PlotQueue",
    },
    {
      id: "cal",
      title: "Change calendar, CAD platform (extract)",
      format: "mono",
      body: [
        "Number     | Short description                          | Configuration items          | Planned start     | State",
        "CHG0031874 | Deploy PlotQueue 3.2 to CAD workstations   | chq-cad-01 to chq-cad-12     | 2026-11-02 18:00  | Closed complete",
        "CHG0031902 | PlotQueue 3.3 pilot (new plot scripts)     | chq-cad-03                   | 2026-12-07 18:00  | Scheduled",
        "CHG0031855 | Plotter PLT-02 firmware update             | PLT-02                       | 2026-10-28 19:00  | Closed complete",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Join the parent's SHA1 from the row to the certificate rows and read the signer.\n2. Check the installed version and date in the inventory.\n3. Name the change whose configuration items, version and date cover this workstation. One record names the same tool but does not cover it.",
      artifactIds: ["row", "cert", "inv", "cal"],
      fields: [
        {
          id: "signer", label: "Signer of the parent process", format: "text",
          accept: ["Coldharbour Engineering Ltd", "Coldharbour Engineering"],
          coach: "Use InitiatingProcessSHA1, the parent's hash, not a file name. The ProcessVersionInfo columns would not show a signature.",
        },
        {
          id: "chg", label: "The change that covers PlotQueue on chq-cad-07 (number, or none)", format: "text",
          accept: ["CHG0031874"],
          coach: "Match the workstation to the configuration items, the version to the inventory and the date to the install.",
          traps: [
            { value: "CHG0031902", say: "The 3.3 pilot is for chq-cad-03 only and has not happened yet. chq-cad-07 runs 3.2.0.418, installed on 2 November." },
            { value: "CHG0031855", say: "That change updated the plotter's firmware. It does not cover software on a workstation." },
          ],
        },
      ],
      hint: "Approval is a chain of records: signer, installed version, change. The phone call confirms it; it does not replace it.",
      where: "Row: InitiatingProcessSHA1. Certificate rows: Signer. Inventory: SoftwareVersion and InstallDate. Calendar: Configuration items and Planned start.",
      worked: "InitiatingProcessSHA1 c27e7bbf... is signed and trusted, Signer Coldharbour Engineering Ltd. The inventory shows PlotQueue 3.2.0.418 installed on 2 November in its normal path. CHG0031874 deployed PlotQueue 3.2 to chq-cad-01 to chq-cad-12 on 2 November: it covers chq-cad-07. CHG0031902 is a future pilot on another workstation.",
      debrief: "Signer, version and change agree, and the owner's confirmation came on a channel the account cannot control. A record for the same tool on another device or in another week would have covered nothing.",
    },
  ],
};

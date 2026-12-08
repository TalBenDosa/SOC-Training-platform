/**
 * windows-fundamentals signature (variety audit P1): Spot the Impostors in a Process List.
 * A live process listing from one workstation (Get-CimInstance Win32_Process joined with
 * Get-Process -IncludeUserName). The learner rules on six rows against the baseline of
 * normal Windows taught in win-fund-r1 and win-fund-r3: right name, right folder, right
 * parent, right account. Replaces win-fund-q1 and win-fund-q3.
 */
import type { MissionTask } from "../types";

const CALL = ["Normal", "Wrong folder for its name", "Wrong parent", "Name imitates a system file"];

const PS = [
  "PS C:\\> Get-CimInstance Win32_Process | ... | Format-Table   (CORP-WS-0318, 2025-11-21 14:05 UTC)",
  "",
  "  PID  PPID Name           Sess User                         ExecutablePath",
  "  ---  ---- ----           ---- ----                         --------------",
  "    4     0 System            0 NT AUTHORITY\\SYSTEM",
  "  388     4 smss.exe          0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\smss.exe",
  "  512   500 csrss.exe         0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\csrss.exe",
  "  588   500 wininit.exe       0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\wininit.exe",
  "  600   580 csrss.exe         1 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\csrss.exe",
  "  664   580 winlogon.exe      1 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\winlogon.exe",
  "  708   588 services.exe      0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\services.exe",
  "  724   588 lsass.exe         0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\lsass.exe",
  "  860   708 svchost.exe       0 NT AUTHORITY\\SYSTEM          C:\\Windows\\System32\\svchost.exe",
  "  912   708 svchost.exe       0 NT AUTHORITY\\NETWORK SERVICE C:\\Windows\\System32\\svchost.exe",
  " 1240   708 svchost.exe       0 NT AUTHORITY\\LOCAL SERVICE   C:\\Windows\\System32\\svchost.exe",
  " 3012   708 scvhost.exe       0 NT AUTHORITY\\SYSTEM          C:\\Windows\\scvhost.exe",
  " 4120  4088 explorer.exe      1 CORP\\mlevi                   C:\\Windows\\explorer.exe",
  " 5012  4120 OneDrive.exe      1 CORP\\mlevi                   C:\\Users\\mlevi\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",
  " 5320  4120 chrome.exe        1 CORP\\mlevi                   C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  " 6188  4120 lsass.exe         1 CORP\\mlevi                   C:\\Users\\mlevi\\AppData\\Local\\Temp\\lsass.exe",
  " 6540  4120 svchost.exe       1 CORP\\mlevi                   C:\\Windows\\System32\\svchost.exe",
].join("\n");

export const WIN_FUND_IMPOSTORS: MissionTask = {
  type: "mission",
  id: "win-fund-m1",
  heading: "Spot the Impostors in a Process List",
  mentor: "Sam Whitlock, Incident Responder",
  story: "The help desk says CORP-WS-0318 is \"slow and odd\". Before anyone reimages it, Sam pulled the running processes with their parent, session, account and path. Malware hides by borrowing the names of Windows processes, so the first job is to compare each process with what normal looks like.",
  objective: "Rule on six rows of a live process list: normal, or which rule of normal Windows it breaks.",
  artifacts: [{ id: "ps", title: "Running processes on CORP-WS-0318 (PID, parent, session, account, path)", format: "mono", body: PS }],
  steps: [
    {
      kind: "fields", id: "rows", xp: 35,
      prompt: "**For each PID below, check four things against the reading:**\n1. Is the name spelled like the real Windows file?\n2. Is the path the folder that file lives in?\n3. Is the parent the process that starts it on a normal system?\n4. Does the account and session fit?\nThen pick Normal, or the first rule it breaks.",
      artifactIds: ["ps"],
      fields: [
        { id: "p724", label: "PID 724 (lsass.exe)", format: "choice", options: CALL, accept: ["Normal"], coach: "lsass.exe from System32, started by wininit.exe, as SYSTEM in session 0: this is the real one." },
        { id: "p6188", label: "PID 6188 (lsass.exe)", format: "choice", options: CALL, accept: ["Wrong folder for its name"], coach: "Read the ExecutablePath. Where does the genuine lsass.exe live?", traps: [{ value: "Wrong parent", say: "Its parent is wrong too, but the first thing that gives it away is the folder: the real lsass.exe never runs from a user's Temp folder." }] },
        { id: "p912", label: "PID 912 (svchost.exe)", format: "choice", options: CALL, accept: ["Normal"], coach: "Several svchost.exe instances are normal when each comes from System32 and is started by services.exe." },
        { id: "p6540", label: "PID 6540 (svchost.exe)", format: "choice", options: CALL, accept: ["Wrong parent"], coach: "The path is right. Read the PPID and look that PID up in the list: what started it?", traps: [{ value: "Normal", say: "The path is genuine, which is exactly the trick. Look up PPID 4120: it is explorer.exe, and a real svchost.exe is started by services.exe." }] },
        { id: "p3012", label: "PID 3012", format: "choice", options: CALL, accept: ["Name imitates a system file"], coach: "Read the name letter by letter.", traps: [{ value: "Normal", say: "Read the name letter by letter: scvhost, not svchost. Its parent and account look right because it was installed as a service." }] },
        { id: "p5012", label: "PID 5012 (OneDrive.exe)", format: "choice", options: CALL, accept: ["Normal"], coach: "Not every program in AppData is malware.", traps: [{ value: "Wrong folder for its name", say: "OneDrive installs per user into AppData\\Local\\Microsoft\\OneDrive by design. A user folder is a red flag for a Windows system file name, not for every program." }] },
      ],
      hint: "Look each PPID up in the PID column to name the parent.",
      where: "6188 is lsass.exe in a Temp folder; 6540 is a genuine svchost.exe path whose parent 4120 is explorer.exe; 3012 is spelled scvhost.",
      worked: "724 **Normal**. 6188 **Wrong folder for its name** (lsass.exe in a user's Temp, also started by explorer as the user). 912 **Normal**. 6540 **Wrong parent** (explorer.exe, not services.exe). 3012 **Name imitates a system file** (scvhost.exe in C:\\Windows). 5012 **Normal** (OneDrive installs per user).",
      debrief: "Knowing normal is the whole skill: the SANS Hunt Evil poster lists, for each core Windows process, its one image path, its parent and its account. An impostor breaks at least one of those, and the clever ones break only one: the right path with the wrong parent, or the right parent with a name one letter off. The three PIDs go into the ticket for the endpoint team; MITRE ATT&CK calls this T1036.005, Match Legitimate Name or Location.",
    },
  ],
};

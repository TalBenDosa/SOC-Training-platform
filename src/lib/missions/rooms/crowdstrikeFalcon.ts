/**
 * Room "crowdstrike-falcon": a Real Time Response session on a front-desk laptop.
 *
 *   cs-falcon-mx1  read the RTR output (ps, netstat, reg query, filehash): the process to stop, its
 *                  call-out, the Run value that restarts it                                (fields)
 *                  then the RTR commands in the order you would run them                   (fields)
 *
 * The transcript is Falcon RTR console output. Answers are server-side.
 */
import type { MissionTask } from "../types";

const BAD = "C:\\Users\\Public\\Libraries\\onedrivesync.exe";

const RTR = [
  "Real Time Response: BMH-VLC-FD03 (Windows 11, sensor online), session opened by t.wren",
  "",
  "C:\\> ps",
  "Name                     PID    ParentPID  Path",
  "explorer.exe             4120   4088       C:\\Windows\\explorer.exe",
  "OneDrive.exe             5212   4120       C:\\Users\\m.serrano\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",
  "msedge.exe               5630   4120       C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "Opera PMS Client.exe     5904   4120       C:\\Program Files\\Oracle Hospitality\\OPERA\\Opera PMS Client.exe",
  `onedrivesync.exe         6620   4120       ${BAD}`,
  "",
  "C:\\> netstat",
  "Proto  Local Address        Foreign Address       State         PID",
  "TCP    10.44.3.61:51022     192.0.2.30:443        ESTABLISHED   5630",
  "TCP    10.44.3.61:51040     10.44.0.15:443        ESTABLISHED   5904",
  "TCP    10.44.3.61:51077     203.0.113.233:443     ESTABLISHED   6620",
  "TCP    10.44.3.61:51081     192.0.2.61:443        ESTABLISHED   5212",
  "",
  "C:\\> reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "OneDrive        REG_SZ   \"C:\\Users\\m.serrano\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background",
  `OneDriveSync    REG_SZ   "${BAD}" -bg`,
  "",
  `C:\\> filehash ${BAD}`,
  "SHA256: 9f2c4e71a0b35d86e1f47c2a9d0b6e58c3a7f91d24e06b85a13c7d9f0e2b4a61",
  "",
  "10.44.0.15 is BMH-VLC-SRV1, the hotel's property management server.",
].join("\n");

const ORDER = [
  "get the file, kill the process, delete the Run value, remove the file",
  "kill the process, delete the Run value, remove the file, get the file",
  "delete the Run value, remove the file, kill the process, get the file",
  "kill the process, get the file, remove the file, delete the Run value",
];

export const CS_FALCON_MX1: MissionTask = {
  type: "mission",
  id: "cs-falcon-mx1",
  heading: "Real Time Response on the Front Desk",
  mentor: "Tobias Wren, EDR Lead",
  story: "Falcon raised a medium detection on BMH-VLC-FD03, a front-desk laptop at Brightmoor's Valencia hotel: an unsigned program in a Public folder starting at logon. The laptop is a three-hour flight away. Tobias opens a Real Time Response session. \"We work it from here. Read what the box tells you, keep a copy, then clean it so it stays clean.\"",
  objective: "Read the RTR output, name what to stop and what restarts it, then give the commands in order.",
  artifacts: [{ id: "rtr", title: "RTR session transcript", format: "mono", body: RTR }],
  steps: [
    {
      kind: "fields", id: "read", xp: 40,
      prompt: "1. In the ps output, find the process that does not belong.\n2. In netstat, find where it connects.\n3. In the Run key, find the value that starts it again at logon.",
      artifactIds: ["rtr"],
      fields: [
        {
          id: "pid", label: "PID of the process to stop", format: "int", accept: ["6620"],
          coach: "Compare each Path with where that program normally lives.",
          traps: [{ value: "5212", say: "PID 5212 is the real OneDrive, in the user's AppData\\Local\\Microsoft\\OneDrive folder." }],
        },
        {
          id: "remote", label: "Address it connects to", format: "ip", accept: ["203.0.113.233"],
          traps: [{ value: "10.44.0.15", say: "That is the hotel's property management server, reached by the Opera client (PID 5904)." }],
        },
        {
          id: "runvalue", label: "Run value that restarts it", format: "text", accept: ["OneDriveSync"],
          traps: [{ value: "OneDrive", say: "The OneDrive value points at the real OneDrive.exe in AppData. Delete it and the user loses OneDrive." }],
        },
      ],
      hint: "A familiar name in an unfamiliar folder is the oldest disguise on Windows.",
      where: "The Path column of ps; the PID column of netstat; the data of each Run value.",
      worked: "**PID 6620**, onedrivesync.exe in C:\\Users\\Public\\Libraries, not the real OneDrive (PID 5212 in AppData). It holds a connection to **203.0.113.233:443**, and the Run value **OneDriveSync** starts it at every logon.",
      debrief: "The real OneDrive sits beside the fake one in both ps and the Run key. Deleting by name alone would have broken the user's OneDrive and left the malware.",
    },
    {
      kind: "fields", id: "commands", xp: 40,
      prompt: "1. Write the RTR command that collects the program for analysis.\n2. Write the command that stops it.\n3. Choose the order for the whole cleanup.",
      artifactIds: ["rtr"],
      fields: [
        {
          id: "get", label: "Command to collect the file", format: "text",
          accept: [`get ${BAD}`, "re:^get\\s+\"?c:\\\\users\\\\public\\\\libraries\\\\onedrivesync\\.exe\"?$"],
          coach: "RTR's command to retrieve a file, followed by the full path.",
        },
        {
          id: "kill", label: "Command to stop it", format: "text", accept: ["kill 6620", "re:^kill\\s+6620$"],
          coach: "RTR's command to end a process, followed by its PID.",
        },
        {
          id: "order", label: "Cleanup order", format: "choice", options: ORDER, accept: [ORDER[0]],
          coach: "What do you lose if the file is gone before you collect it? What happens at the next logon if the Run value stays?",
          traps: [
            { value: ORDER[1], say: "You removed the file before collecting it: the sample for analysis and the intel team is gone." },
            { value: ORDER[2], say: "The process is still running while you remove things, and the file is gone before you collect it." },
          ],
        },
      ],
      hint: "Preserve first, then stop, then remove what would bring it back.",
      where: "The RTR command list in the reading; the path and PID from your first answers.",
      worked: "`get C:\\Users\\Public\\Libraries\\onedrivesync.exe`, then `kill 6620`, then `reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run OneDriveSync`, then `rm C:\\Users\\Public\\Libraries\\onedrivesync.exe`. Afterwards, add the SHA256 to a blocklist and hunt for it across the estate.",
      debrief: "Collect, stop, remove persistence, remove the file: the same order works on any EDR's live response. If the program had injected into another process, you would capture memory before the kill as well.",
    },
  ],
};

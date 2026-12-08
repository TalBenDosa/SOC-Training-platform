import type { RoomExperience } from "./types";

// "Operation Run Key Forge" for the "forge-run-keys" room: a Detection Forge. GlobalLogis (fictional),
// Sysmon Event ID 13 in Sigma's registry_set names, rule steps graded against the replay, a noise day
// and a server-only hidden set within a false-positive budget (src/lib/missions/rooms/forgeRunKeys.ts).
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (forge brief), r2 (Run keys in Sysmon) | r3 (writing and tuning Sigma), q1, mt1 |
// fx1 (read the replay) | fx2 (repair: the production rule) | fx3 (tune: the whole day) | fx4 (pull request: boss).
// The missions ARE the practice (mission rooms are exempt from the game mix, labIntegrity.test.ts);
// the two readings that teach a skill each get one field lab over a different host's evidence.
// Signature mechanic: the forge bench itself, the same rule replayed against the attack and a day.
// No films. Scene: its own island campus config (facilityforgerunkeys).

export const FORGE_RUN_KEYS: RoomExperience = {
  roomId: "forge-run-keys",
  codename: "Operation Run Key Forge",
  theme: "persistence",
  handler: { name: "Ines Varga", role: "Detection Engineer, GlobalLogis" },
  briefing: [
    "GlobalLogis. A logistics company whose Run key rule was muted in June: 1,900 alerts a day, all OneDrive, Edge and Spotify.",
    "In September an intruder came back after every reboot through a Run key. Nothing fired.",
    "This morning the purple team replayed five Run key methods on GLX-LAB-07, with Sysmon recording.",
    "Ines Varga wants a rule that catches all five, survives the next variant, and stays within budget on a real day.",
  ],
  mission: "On the forge bench: read the replay's Sysmon events, write a Sigma rule against a morning of noise, tune it against the whole day and a hidden set within a budget of one false hit, then sign it off.",
  estimate: "~75 min",
  look: { primary: "#fdba74", secondary: "#a78bfa", warn: "#fb7185" },
  scene: "facilityforgerunkeys",
  layout: "facility",
  stations: [
    {
      id: "brief",
      label: "Forge Brief and Run Keys",
      topic: "The forge's three sets and the budget · Run, RunOnce, WOW6432Node, policy Run · Sysmon 12, 13, 14 · Image, TargetObject, Details · what ordinary software writes",
      tagline: "Who wrote it, where, and what runs?",
      building: "reception",
      taskIds: ["forge-run-keys-r1", "forge-run-keys-r2"],
    },
    {
      id: "rule",
      label: "Writing the Rule",
      topic: "registry_set · blocks and brackets · |all fingerprints · the backslash trap · filter, accept or fix",
      tagline: "Ask where and what",
      building: "lab",
      taskIds: ["forge-run-keys-r3", "forge-run-keys-q1", "forge-run-keys-mt1"],
    },
    {
      id: "replay",
      label: "Read the Replay",
      topic: "Five Sysmon events · writers, hives, value names · launchers and dropped files",
      tagline: "Study before you write",
      building: "archive",
      taskIds: ["forge-run-keys-fx1"],
    },
    {
      id: "morning",
      label: "The Morning",
      topic: "The production rule · two defects · the key plus a launcher or a folder · budget: one false hit",
      tagline: "Repair the rule in production",
      building: "factory",
      taskIds: ["forge-run-keys-fx2"],
    },
    {
      id: "day",
      label: "The Whole Day",
      topic: "Logon scripts, installer resumes, a vendor helper · narrow filters · the hidden set",
      tagline: "Tune without going blind",
      building: "control",
      taskIds: ["forge-run-keys-fx3"],
    },
    {
      id: "signoff",
      label: "The Pull Request",
      topic: "What changed · the tests · the accepted false hit · why the filters are safe · T1547.001",
      tagline: "The description the reviewer and the next analyst read",
      building: "ticket",
      taskIds: ["forge-run-keys-fx4"],
      boss: true,
    },
  ],
  briefings: {
    "forge-run-keys-r2": [
      {
        kind: "reader",
        title: "Seven Run Key Writes on WS-44",
        hints: [
          "Read every line in three parts: the Image that wrote it, the end of TargetObject that names the value, and the Details it will start.",
          "Compare each writer with the program it starts: real software writes its own file from its own folder; a borrowed name or a variable in the data deserves a second look.",
        ],
        teaches: "Reading Sysmon Event ID 13 Run key writes as who wrote the value, where it lives and what it will start. It practices the reading on Run keys as Sysmon records them, including look-alike software and unexpanded variables. Analysts read these lines when a persistence alert fires, before deciding whether a value is an intruder or an updater.",
        primer: {
          title: "Who, Where, What",
          points: [
            "**Image** is the process that wrote the value: an installer, reg.exe, PowerShell.",
            "**TargetObject** is the key and, at its end, the value name: HKLM is machine-wide, HKU plus a SID is one user.",
            "**Details** is what will start at logon. It may keep variables such as %APPDATA% unexpanded.",
            "Value names can be borrowed from trusted products; judge the writer and the data, not the name.",
          ],
        },
        prompt: "A morning of Sysmon Event ID 13 on WS-44 (not the case), one write per line: the time, the writer, the key and value name, the data. Read each line as who, where and what.",
        source: "Microsoft-Windows-Sysmon/Operational · Event ID 13 · WS-44.corp.example",
        lines: [
          String.raw`07:58:02 Image=C:\Users\k.ono\AppData\Local\Microsoft\OneDrive\OneDrive.exe TargetObject=HKU\S-1-5-21-...-1288\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive Details="C:\Users\k.ono\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`,
          String.raw`07:58:31 Image=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe TargetObject=HKU\S-1-5-21-...-1288\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_8C1F5E0B2A7D4C3E9F06B1A2C3D4E5F6 Details="C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start /prefetch:5`,
          String.raw`09:12:44 Image=C:\Windows\System32\reg.exe TargetObject=HKU\S-1-5-21-...-1288\Software\Microsoft\Windows\CurrentVersion\Run\WindowsDefender Details=%PUBLIC%\Videos\wdsvc.exe`,
          String.raw`10:03:19 Image=C:\ProgramData\Package Cache\{4a7e2c10-93b1-4f55-8d2e-61c0b7a9e3d4}\VC_redist.x64.exe TargetObject=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\{4a7e2c10-93b1-4f55-8d2e-61c0b7a9e3d4} Details="C:\ProgramData\Package Cache\{4a7e2c10-93b1-4f55-8d2e-61c0b7a9e3d4}\VC_redist.x64.exe" /burn.runonce`,
          String.raw`10:47:56 Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe TargetObject=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\PrintSpoolerHelper Details=rundll32.exe C:\ProgramData\SpoolHelp\sph.dll,Start`,
          String.raw`11:20:08 Image=C:\Users\k.ono\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe TargetObject=HKU\S-1-5-21-...-1288\Software\Microsoft\Windows\CurrentVersion\RunOnce\Delete Cached Update Binary Details=C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\k.ono\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`,
          String.raw`13:02:37 Image=C:\Users\k.ono\AppData\Roaming\Spotify\Spotify.exe TargetObject=HKU\S-1-5-21-...-1288\Software\Microsoft\Windows\CurrentVersion\Run\Spotify Details="C:\Users\k.ono\AppData\Roaming\Spotify\Spotify.exe" --autostart --minimized`,
        ],
        notes: {
          0: "OneDrive writing its own value after an update: its own file, its own folder, its own switch.",
          1: "Edge's auto-launch value: a name with a hash, the browser from Program Files.",
          2: "reg.exe wrote it, the name borrows a security product, and the data is an expandable string: %PUBLIC% is not expanded.",
          3: "A Burn installer that needs a restart: RunOnce, Package Cache, /burn.runonce.",
          4: "PowerShell wrote a machine-wide value that starts a DLL from ProgramData through rundll32.",
          5: "OneDrive's clean-up: cmd only deletes OneDrive's own cached setup file.",
          6: "Spotify's own value: AppData\\Roaming, but its own file and its own switches.",
        },
        objectives: [
          { id: "borrowed", type: "line", task: "Tap the value whose name borrows a security product's name.", hint: "The value name is the last part of TargetObject.", answer: [2], why: "WindowsDefender is a name anyone can give a value. The data starts a file from Public, written by reg.exe: a borrowed name never makes a value safe." },
          { id: "hklm", type: "count", task: "How many writes went to a machine-wide hive?", hint: "Count the TargetObjects that start with HKLM.", answer: 2, match: "TargetObject=HKLM", why: "Two lines write under HKLM: the installer's RunOnce and PowerShell's Run value. The others are k.ono's own hive, HKU plus his SID." },
          { id: "cmd", type: "line", task: "Tap the line where cmd.exe is in the data but nothing is being persisted.", hint: "Read what cmd is asked to do.", answer: [5], why: "OneDrive's updater asks cmd to delete OneDrive's own cached setup file once. A launcher list that includes cmd.exe would fire on it every update." },
          { id: "variable", type: "value", task: "Type the unexpanded variable that a rule looking only for \\Users\\Public\\ would miss.", hint: "Look for a word between percent signs.", answer: ["%PUBLIC%"], why: "Data written as REG_EXPAND_SZ keeps its variables, and Sysmon prints it as written. A folder block needs both spellings." },
        ],
        lesson: "Read every Run key write as who (Image), where (TargetObject, name last) and what (Details). Names are borrowed, folders like AppData and ProgramData hold real software, and the data may keep its variables unexpanded.",
        fieldNote: "When a Run key alert lands, pivot on ProcessGuid to the writer's own process creation event: who started reg.exe or PowerShell tells you more than the value name ever will.",
      },
    ],
    "forge-run-keys-r3": [
      {
        kind: "worksheet",
        title: "Read a Draft's Bench Run",
        hints: [
          "Read the label column and the match column together for every row before answering anything.",
          "For the miss, compare how the folder is written in the data with how it is written in the rule. For the fix, ask which launcher in the rule starts nothing in that clean row.",
        ],
        teaches: "Reading a draft rule's bench run row by row: which clean events it hit, which malicious one it missed, and whether each fix belongs in the rule or in a filter. It practices the reading on writing and tuning the Sigma rule. Detection engineers read every bench run this way before a rule ships.",
        primer: {
          title: "Hits, Misses, and Where the Fix Goes",
          points: [
            "A clean row that matched is a false hit; a malicious row that did not match is a miss.",
            "A miss caused by an unexpanded variable means the folder list needs both spellings.",
            "If the rule matches something it should never ask about, fix the rule's logic; if a clean job genuinely looks like an attack, consider accepting it within the budget.",
          ],
        },
        prompt: "A colleague ran a first Run key draft on a test bench at another company (corp.example). Its launcher list is rundll32, mshta, powershell and cmd.exe; its folder list is \\Users\\Public\\ and \\ProgramData\\. Read the run the way the forge asks you to.",
        caption: "Bench run · draft rule 'Run Key Starts a Launcher or a User-Writable Path' · 7 events",
        columns: ["Event", "Set", "Result", "Details (the data written)", "Why it matched or not"],
        rows: [
          ["ws-01", "malicious", "match", String.raw`mshta.exe "C:\Users\Public\h.hta"`, "key yes, launcher yes"],
          ["ws-02", "malicious", "match", String.raw`C:\ProgramData\Sync\sync.exe`, "key yes, folder yes"],
          ["ws-03", "clean", "match", String.raw`C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\a.ruiz\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`, "key yes, launcher yes (cmd.exe)"],
          ["ws-04", "clean", "match", String.raw`"C:\ProgramData\Package Cache\{7c2e...}\setup.exe" /burn.runonce`, "key yes, folder yes"],
          ["ws-05", "clean", "no match", String.raw`"C:\Program Files\Zoom\bin\Zoom.exe" --autostart`, "key yes, launcher no, folder no"],
          ["ws-06", "clean", "match", String.raw`C:\Windows\system32\rundll32.exe C:\Windows\System32\VendorHelper.dll,Fetch`, "key yes, launcher yes"],
          ["ws-07", "malicious", "no match", String.raw`%TEMP%\upd\u.exe`, "key yes, launcher no, folder no"],
        ],
        questions: [
          { id: "fp", q: "How many false hits did the draft raise?", hint: "Count the clean rows that matched.", answer: ["3", "three"], why: "ws-03, ws-04 and ws-06 are clean and matched. ws-05 is clean and stayed quiet." },
          { id: "miss", q: "Which malicious event did it miss?", hint: "A malicious row with no match.", answer: ["ws-07"], why: "The data keeps %TEMP% unexpanded, and the folder list only has the expanded spellings. The fix is a list entry (%TEMP% and \\AppData\\Local\\Temp\\), not a filter." },
          { id: "fix", q: "Which clean event shows that the rule itself asks a wrong question, so the fix is in the rule and not a filter?", hint: "Which launcher in the list starts nothing here?", answer: ["ws-03"], why: "cmd.exe is in the launcher list, so OneDrive's clean-up fires on every update. Remove cmd.exe from the list rather than write a filter for OneDrive." },
          { id: "accept", q: "With a budget of one false hit, which clean event is the one to accept rather than filter?", hint: "ws-03 is a rule fix and ws-04 has a fingerprint to filter. Which one is left?", answer: ["ws-06"], why: "ws-06 is one fixed vendor value in System32, a folder only administrators can write: one known alert fits the budget, so accept it and name it under falsepositives (an exact-match filter on its full data would also be safe). ws-04 has a fingerprint (RunOnce, Package Cache, /burn.runonce) and gets a filter." },
        ],
      },
    ],
  },
};

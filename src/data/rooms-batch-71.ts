/**
 * Learning Rooms -- Batch 71: Detection Forge
 *
 * Rooms in this batch:
 *  1. forge-run-keys      -- Detection Forge: A Sigma Rule for Run Key Persistence
 *  2. forge-spray-morning -- Detection Forge: Catching a Password Spray on a Reset Morning
 *
 * The Detection Forge format: the learner writes a detection and the grader replays an attack
 * against it. Each rule or query runs against three sets: the recorded attack (labelled
 * malicious), a day of ordinary activity with real look-alikes (each match is a false hit), and a
 * hidden set that never leaves the server (more variants, more look-alikes) that punishes a rule
 * fitted to what the learner can see. It passes when it catches every malicious item and stays
 * within the stated false-positive budget. Order of work: study the attack telemetry, write, tune,
 * sign off. Missions: src/lib/missions/rooms/forgeRunKeys.ts and forgeSprayMorning.ts; dataset
 * src/lib/missions/datasets/forgeSprayMorning.ts.
 *
 * LOG RULES: Sysmon Event ID 13 in its own field names and order (Sigma registry_set names);
 * Entra ID sign-ins in Sentinel's own tables and columns. Readings use other hosts, tenants and
 * values for their examples, never the case's.
 */
import { FORGE_RUN_KEYS_STUDY, FORGE_RUN_KEYS_WRITE, FORGE_RUN_KEYS_TUNE, FORGE_RUN_KEYS_SIGNOFF } from "@/lib/missions/rooms/forgeRunKeys";
import { FORGE_SPRAY_STUDY, FORGE_SPRAY_WRITE, FORGE_SPRAY_TUNE, FORGE_SPRAY_SIGNOFF } from "@/lib/missions/rooms/forgeSprayMorning";

export const roomsBatch71 = [
  // ════════════════════════════════════════════════════════════════════════════
  // 1. forge-run-keys
  // ════════════════════════════════════════════════════════════════════════════
  {
    id: "forge-run-keys",
    title: "Detection Forge: A Sigma Rule for Run Key Persistence",
    description: "Write a Sigma rule for Registry Run key persistence and prove it on a forge bench: a purple team's replay of five Run key methods, a day of real look-alikes from OneDrive, Edge, Spotify, installers and IT's own scripts, and a hidden set that punishes a rule fitted to what you can see. Study the Sysmon telemetry, write, tune within a false-positive budget, and sign the rule off.",
    difficulty: "advanced" as const,
    category: "SIEM",
    estimatedMinutes: 75,
    xp: 430,
    icon: "⚒️",
    prerequisites: ["sigma-yara-rule-authoring", "persistence-mechanisms"],
    tasks: [
      {
        type: "reading" as const,
        id: "forge-run-keys-r1",
        heading: "The Forge Brief",
        content: `**What this room is.** A Detection Forge: you write a Sigma rule for one persistence technique, Registry Run keys (ATT&CK T1547.001), and a grader replays an attack against it. The goal is to leave able to turn recorded attack telemetry into a rule that fires on the attack, stays quiet on a real working day, and survives variants you have not seen.

**From:** Ines Varga, Detection Engineer, GlobalLogis
**To:** you
**Subject:** The Run key rule, again

In September an intruder on one of our dispatch PCs came back after every reboot through a Run key. Our Run key rule did not fire, because it had been muted since June: it asked one question, "was a Run key written?", and the answer was yes about 1,900 times a day. OneDrive, Edge and Spotify write Run keys every day, and the on-call analysts stopped reading the alert.

This morning the purple team replayed five Run key persistence methods on the lab machine GLX-LAB-07, under the account d.mensah, with Sysmon recording. I want a rule that fires on all five, stays near silent on the office floor, and still fires when the next intruder changes the names and the folders.

**How the forge works.** Your rule runs against three sets:

| Set | What it holds | What counts |
|---|---|---|
| The replay | The purple team's five events, labeled malicious | Every one must match |
| The noise day | Wednesday's ordinary Run writes on the office floor, labeled clean | Each match is a false hit |
| The hidden set | More variants and more look-alikes, server-only | Misses fail the rule; false hits count against the budget |

**The budget.** Each step states a false-positive budget: the most clean events the rule may match, the noise day and the hidden set together. A missed malicious event fails the rule whatever the budget.

**Order of work.**
1. Study the replay: read each event until you can say who wrote it, where, and what it will start.
2. Write: a first rule against the replay and a morning of noise.
3. Tune: the same rule against the whole day, filter by filter.
4. Sign it off: the note the next analyst reads when it fires.

**Time.** Sysmon writes UtcTime in UTC. Everything in this room is UTC.

**Rules of the house.** The replay's paths are names only: no payload exists. Do not fetch any address you find in the evidence.`,
      },
      {
        type: "reading" as const,
        id: "forge-run-keys-r2",
        heading: "Run Keys as Sysmon Records Them",
        content: `**What this reading covers.** The Run family of registry keys, how Sysmon records a value written to one, and what ordinary software writes there every day. After it you will be able to read a Sysmon Event ID 13 and say who wrote the value, where it lives, what it will start, and whether that looks like an installer or an intruder. The examples use other hosts (WS-31, WS-44) and other values than the case.

### The keys and when they run

A Run key holds values whose data is a command line. Windows starts each command when a user logs on. The keys sit under \`Software\\Microsoft\\Windows\\CurrentVersion\` in two hives:

| Key | Runs | Who can write it |
|---|---|---|
| \`HKLM\\SOFTWARE\\...\\Run\` | at every user's logon | administrators |
| \`HKLM\\SOFTWARE\\...\\RunOnce\` | once, at the next logon by an administrator, then the value is deleted | administrators |
| \`HKLM\\SOFTWARE\\WOW6432Node\\...\\Run\` and \`RunOnce\` | the same, for 32-bit programs on 64-bit Windows | administrators |
| \`HKCU\\Software\\...\\Run\` | at that user's logon | the user, no admin rights needed |
| \`HKCU\\Software\\...\\RunOnce\` | once, at that user's next logon | the user |
| \`...\\CurrentVersion\\Policies\\Explorer\\Run\` (HKLM or HKCU) | at logon, like Run; meant for Group Policy | as its hive |

Three details matter for detection:
- **RunOnce deletes the value before the command runs**, unless the value name starts with \`!\` (then it is deleted after the command runs). A name that starts with \`*\` also runs in Safe Mode. Installers use RunOnce to finish their work after a restart, so RunOnce is busy on patch days.
- **HKCU needs no rights.** Any program a user runs can persist for that user. That is why malware written by an ordinary user lands in HKCU, and why HKLM writes from a user's process mean the process was elevated.
- **The value name is chosen by the writer.** \`OneDrive\`, \`MicrosoftEdgeAutoLaunch_...\` and \`SecurityHealth\` are names anyone can give a value.

### How Sysmon records a write

Sysmon (System Monitor, Microsoft's free driver and service that logs process, file, network and registry activity) records registry activity as three events, all switched on together by the \`RegistryEvent\` rule group in its configuration:

| Event ID | Means |
|---|---|
| 12 | a key or value was created or deleted (\`EventType: CreateKey\`, \`DeleteKey\`, \`DeleteValue\`) |
| 13 | a value was set (\`EventType: SetValue\`): the one that carries the data |
| 14 | a key or value was renamed |

Sysmon only logs what its configuration includes. Community configurations include the Run family by default, but check yours: a key your configuration leaves out produces no event at all. The Windows Security log can record the same writes as Event 4657, but only for keys that carry an auditing entry (a SACL) and only with registry auditing turned on.

A Run key write as Event Viewer renders it:

\`\`\`
Registry value set:
RuleName: -
EventType: SetValue
UtcTime: 2026-10-02 08:41:17.204
ProcessGuid: {5e0a7c31-9b2f-66f1-3a04-000000002200}
ProcessId: 7712
Image: C:\\Windows\\System32\\reg.exe
TargetObject: HKU\\S-1-5-21-1004336348-1177238915-682003330-1310\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\CloudHelper
Details: mshta.exe "C:\\Users\\Public\\h.hta"
User: CORP\\r.ito
\`\`\`

Read it as three questions:
- **Who wrote it: \`Image\`.** The process that set the value. It is not the program the value starts. Here reg.exe wrote it, so someone ran \`reg add\`.
- **Where: \`TargetObject\`.** The hive comes first, the value name last. Sysmon writes HKCU as \`HKU\\<the user's SID>\`, because that is where the user's hive is loaded; \`HKLM\` stays \`HKLM\`. The key path keeps the case Windows stores: \`SOFTWARE\` under HKLM, \`Software\` under a user's hive. Sigma matching ignores case, so it does not matter to a rule.
- **What will run: \`Details\`.** The data that was written. For text it is the text; an empty string is \`(Empty)\`; a number is \`DWORD (0x00000001)\`; binary and multi-string data are only \`Binary Data\`. **Data of type REG_EXPAND_SZ keeps its variables unexpanded**: \`%PUBLIC%\\Libraries\\x.exe\` stays exactly that in Details, so a rule that looks for \`\\Users\\Public\\\` never sees it.

\`User\` names the account whose process wrote the value, and \`ProcessGuid\` lets you pivot to that process's own creation event (Event ID 1).

### What ordinary software writes, every day

These are real values written by real software. Each one would fire a rule that only asks "was a Run key written?":

| Software | Value | Details | Writer |
|---|---|---|---|
| OneDrive (per-user) | \`Run\\OneDrive\` | \`"C:\\Users\\<u>\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background\` | OneDrive.exe, after each update |
| OneDrive clean-up | \`RunOnce\\Delete Cached Update Binary\` (or \`Delete Cached Standalone Update Binary\`, which deletes from \`\\OneDrive\\StandaloneUpdater\\\` instead) | \`C:\\Windows\\system32\\cmd.exe /q /c del /q "C:\\Users\\<u>\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveSetup.exe"\` | OneDrive's updater, OneDriveSetup.exe, which cannot delete itself while it runs |
| Microsoft Edge | \`Run\\MicrosoftEdgeAutoLaunch_<32 hex>\` | \`"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --no-startup-window --win-session-start /prefetch:5\` | msedge.exe |
| Spotify | \`Run\\Spotify\` | \`"C:\\Users\\<u>\\AppData\\Roaming\\Spotify\\Spotify.exe" --autostart --minimized\` | Spotify.exe |
| Discord | \`Run\\Discord\` | \`"C:\\Users\\<u>\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe\` | Update.exe |
| An installer built with WiX Burn | \`RunOnce\\{bundle GUID}\` | \`"C:\\ProgramData\\Package Cache\\{GUID}\\setup.exe" /burn.runonce\` | the installer, when a restart is needed |
| Logitech device software | \`Run\\Logitech Download Assistant\` | \`C:\\Windows\\system32\\rundll32.exe C:\\Windows\\System32\\LogiLDA.dll,LogiFetch\` | the installer |

Notice how much of this looks like an attack at first glance: programs in AppData that update themselves, \`cmd.exe /c\` in RunOnce, an installer in ProgramData (a folder every user can write to), rundll32 starting a DLL. The SigmaHQ project's own Run key rules carry filters for most of these.

### What intruders write

Persistence through a Run key needs a command that starts the intruder's code. Two families cover nearly all of it:
- **A launcher that ships with Windows** starts the payload: \`rundll32.exe <dll>,<export>\`, \`regsvr32.exe /s <dll>\`, \`mshta.exe <hta or URL>\`, \`wscript.exe\` or \`cscript.exe <script>\`, \`powershell.exe ... -File <script>\` or \`-EncodedCommand ...\`. These are often called LOLBins (living-off-the-land binaries): signed Windows programs that run someone else's content.
- **The intruder's own file**, started directly, from a folder an ordinary user can write to: \`C:\\Users\\Public\\\`, \`C:\\ProgramData\\\`, \`%TEMP%\` (\`\\AppData\\Local\\Temp\\\`), \`C:\\Windows\\Temp\\\`, or a new folder under AppData.

The value name is usually borrowed from software that belongs there (\`EdgeUpdate\`, \`OneDriveSync\`, \`WindowsDefender\`), and the dropped file often writes a second value of its own once it runs, so one intrusion can leave several writers in the log: a shell, reg.exe, then the payload itself.

### The pitfalls, in one place

- A rule on the key alone fires on every program that starts with Windows.
- An allowlist of value names lets in anyone who borrows a name.
- \`\\AppData\\\` alone matches OneDrive, Discord and Spotify; \`\\ProgramData\\\` alone matches every Burn installer.
- \`\\Users\\Public\\\` alone misses \`%PUBLIC%\`.
- Image tells you the writer, not the payload: an attacker can write with reg.exe, and so can IT.`,
        image: {
          src: "/lesson-images/forge/run-key-event-anatomy.svg",
          alt: "A Sysmon Event ID 13 from example host WS-31 with its fields. Image (reg.exe) is labeled who wrote the value; TargetObject, with the hive HKU and a SID first and the value name CloudHelper last, is labeled where; Details (mshta.exe starting an .hta in C:\\Users\\Public) is labeled what will run. Below, the six autostart key paths with who can write them, and how Details prints REG_SZ, REG_EXPAND_SZ (unexpanded %PUBLIC%), REG_DWORD, binary and empty data, with a warning to match both spellings of a folder.",
          caption: "Image is the writer, TargetObject is where, Details is what will run.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On WS-44 a Sysmon Event ID 13 shows `Image: C:\\Users\\k.ono\\AppData\\Local\\Discord\\Update.exe`, `TargetObject: HKU\\S-1-5-21-...-1288\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Discord` and `Details: \"C:\\Users\\k.ono\\AppData\\Local\\Discord\\Update.exe\" --processStart Discord.exe`. What does it record?",
          options: [
            "Discord's updater registering itself to start at k.ono's logon, an ordinary write",
            "A write to the machine-wide Run key that needed administrator rights",
            "Discord.exe being started at logon by a process called Update.exe",
            "A value Windows deletes after Discord starts once",
          ],
          answer: 0,
          explanation: "Image is the writer (Discord's Update.exe), TargetObject is one user's hive (HKU plus a SID is that user's HKCU) and its Run key, and Details is Discord's own launcher with its --processStart switch: the value Discord writes for itself. HKU with a user SID is not HKLM, so no administrator rights were needed. Event 13 records a value being written, not anything starting. The key is Run, not RunOnce, so the value stays.",
        },
      },
      {
        type: "reading" as const,
        id: "forge-run-keys-r3",
        heading: "Writing and Tuning the Sigma Rule",
        content: `**What this reading covers.** How to express "a Run value that starts something suspicious" in Sigma, and how to tune the rule against real look-alikes without blinding it. After it you will be able to write a registry_set rule with several blocks and filters, escape paths correctly, and decide between filtering a false positive and accepting it. You know Sigma's structure already; this reading is about the parts a registry rule needs.

### The log source and the fields

Sigma splits the Sysmon registry events into log source categories: \`registry_add\` (Event 12, creations), \`registry_delete\` (Event 12, deletions), \`registry_set\` (Event 13) and \`registry_rename\` (Event 14), with \`registry_event\` covering all of them at once. A rule on the data written uses:

\`\`\`yaml
logsource:
  category: registry_set
  product: windows
\`\`\`

and the fields as Sysmon names them: \`TargetObject\` (where), \`Details\` (what), \`Image\` (who), \`EventType\` and \`User\`. Converted to Microsoft Defender for Endpoint, the same rule reads \`DeviceRegistryEvents\` with \`ActionType == "RegistryValueSet"\`, where TargetObject splits into \`RegistryKey\` and \`RegistryValueName\`, Details becomes \`RegistryValueData\` and Image becomes \`InitiatingProcessFolderPath\`.

### Blocks: AND inside, OR across a list

A rule asking three questions needs three blocks:
- **The key:** \`TargetObject|contains\` with a list of the autostart paths. A list under one field is OR. \`\\Microsoft\\Windows\\CurrentVersion\\Run\` also matches RunOnce and the WOW6432Node view, because both paths contain it; the policy key needs its own entry.
- **The launcher:** \`Details|contains\` with the launchers. Sigma's \`contains\` ignores case, so \`rundll32\` matches \`RUNDLL32.EXE\`.
- **The folder:** \`Details|contains\` with the user-writable folders, in both spellings (\`\\Users\\Public\\\` and \`%PUBLIC%\`).

The condition then combines them: \`selection_key and (selection_launcher or selection_folder)\`. Brackets matter: without them, \`and\` binds first, so the folder block stands alone and fires on every registry value whose data names one of those folders, Run key or not.

Inside ONE block, every field must match on the same event (AND). That is how a filter states a fingerprint:

\`\`\`yaml
  filter_contoso_agent_finish:
    TargetObject|contains: '\\CurrentVersion\\RunOnce\\'
    Image|endswith: '\\Contoso\\Agent\\agentsetup.exe'
    Details|contains|all:
      - ':\\Program Files\\Contoso\\Agent\\'
      - ' /finish'
\`\`\`

\`|all\` turns the list into AND: Details must contain both strings. Filters are subtracted with \`and not 1 of filter_*\`: if any one filter block matches, the event is dropped.

### Escaping: the backslash trap

Sigma (as pySigma reads it) gives a backslash special meaning in exactly three places: \`\\*\` is a literal asterisk, \`\\?\` a literal question mark, and \`\\\\\` (two backslashes) **one literal backslash**. Any other backslash is just a backslash. So \`'\\Users\\Public\\'\` means what it looks like, but a UNC path is a trap: to match \`\\\\fs01\\scripts\` you must write \`'\\\\\\\\fs01\\scripts'\`, four backslashes for two. Written with two, the rule looks for one backslash, the filter never matches, and the false positive you thought you had filtered keeps firing. In YAML, use single quotes: inside them a backslash is never an escape for YAML itself.

### Tuning: a filter per look-alike, or a written acceptance

Run the draft on a real day and read every clean event it matches. For each one there are three honest answers:

| Answer | When | Example |
|---|---|---|
| Filter it by its fingerprint | The software has something an intruder would not copy for free: its exact path on a share you control, its install folder plus its own switch, its key | an installer's resume: RunOnce, Package Cache folder and its \`/burn.runonce\` switch, all in one block |
| Accept it and write it down | One known alert costs less than a filter, and the false-positive budget has room for it | a vendor helper started by rundll32 from System32: one known alert, named under \`falsepositives\`. Its data is fixed and its DLL sits in a folder only administrators can write, so an exact-match filter on the full data and the value name would be equally safe; either choice is written down |
| Fix the rule | The match shows the rule asks the wrong question | \`cmd.exe\` in the launcher list fires on OneDrive's \`del\` clean-up: cmd is not how the replay started anything |

What never makes a safe filter:
- **A value name.** The writer chooses it; a fake \`OneDrive\` value walks through.
- **A whole folder.** ProgramData and AppData are writable by every user.
- **A user or a host.** The intruder is on that host, as that user.
- **Part of a path that does not end where the real one ends.** \`Details|contains: 'mapdrives.ps1'\` also matches the same script name on a stranger's share; \`|endswith\` with the full UNC path does not.

### The false-positive budget

A forge step states a budget: how many clean events the rule may match, on the visible day and the hidden set together. It is the analyst's time made explicit. A budget of one means one known alert a day is acceptable if removing it would cost coverage. Spend it on purpose, on an alert you have named under \`falsepositives\`, and never by accident.

### The hidden set

The grader keeps events you cannot see: the same look-alikes on other machines and attacker variants written to beat a rule that only fits the visible set (another launcher, an unexpanded variable, a borrowed name, a borrowed folder). A rule built on the behavior passes them. A rule built on the visible strings does not.`,
        image: {
          src: "/lesson-images/forge/filter-by-fingerprint.svg",
          alt: "Three filters for a WiX Burn installer's RunOnce resume value on example host WS-31. A filter on the value name (marked red) misses the next installer and hides a copied name. A filter on the Package Cache folder (red) hides anything an attacker drops there. A fingerprint filter (green) needs the RunOnce key, the Package Cache folder and the /burn.runonce switch together in one block. Below, the forge bench: the replay (every event must match), the noise day (each match is a false hit) and the hidden set (server-only, false hits count against the same budget).",
          caption: "Filter by the whole fingerprint; the hidden set checks the rest.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A filter must drop IT's logon script, whose Run value data is `powershell.exe -NoProfile -File \\\\corp.example\\NETLOGON\\drives.ps1`. Which Sigma filter matches it and only it?",
          options: [
            "Details|endswith: '-File \\\\\\\\corp.example\\NETLOGON\\drives.ps1'",
            "Details|endswith: '-File \\\\corp.example\\NETLOGON\\drives.ps1'",
            "Details|contains: 'drives.ps1'",
            "TargetObject|endswith: '\\Run\\MapDrives'",
          ],
          answer: 0,
          explanation: "In a Sigma value two backslashes stand for one literal backslash, so the UNC prefix needs four. The two-backslash version looks for a single backslash before corp.example and never matches, leaving the false positive in place. `contains: 'drives.ps1'` also matches a script of that name on any other share. A value-name filter lets in anyone who calls their value MapDrives.",
        },
      },
      {
        type: "question" as const,
        id: "forge-run-keys-q1",
        question: "On WS-31 Sysmon logs `Image: C:\\Windows\\System32\\reg.exe`, `TargetObject: HKU\\S-1-5-21-...-1502\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Sync` and `Details: %APPDATA%\\SyncSvc\\sync.exe`. A rule's folder block lists `'\\AppData\\Roaming\\'`. Why does it not fire?",
        options: [
          "The data was written as an expandable string, so Details keeps %APPDATA% unexpanded and never contains \\AppData\\Roaming\\",
          "Sysmon writes HKCU as HKU plus a SID, so the key block never matches a per-user Run key",
          "Sigma's contains is case-sensitive, and the folder is written Roaming with a capital R",
          "reg.exe is a Windows binary, so Sysmon does not record the data it writes",
        ],
        answer: 0,
        explanation: "REG_EXPAND_SZ data keeps its variables in Details exactly as written, so the folder block needs the %APPDATA% spelling as well. The key block matches because it looks for the path under Software\\Microsoft\\Windows\\CurrentVersion, which is the same under HKU\\SID. Sigma's contains ignores case unless the rule uses the cased modifier. Sysmon records the writer and the data whatever program writes them.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "forge-run-keys-mt1",
        heading: "Look-alike or Intruder: What Gives It Away?",
        instructions: "Match each Run key value to the detail that decides it.",
        pairs: [
          { id: "a", left: "RunOnce: cmd.exe /q /c del /q \"C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\Update\\OneDriveSetup.exe\"", right: "OneDrive deleting its own cached updater: cmd only runs del on OneDrive's folder" },
          { id: "b", left: "RunOnce\\{GUID}: \"C:\\ProgramData\\Package Cache\\{GUID}\\setup.exe\" /burn.runonce", right: "An installer resuming after a restart: Package Cache plus its own switch" },
          { id: "c", left: "Run\\OneDrive: \"C:\\Users\\Public\\OneDrive\\OneDrive.exe\" /background", right: "A borrowed name and switch with the file in a folder every user can write" },
          { id: "d", left: "Run\\Sync: regsvr32.exe /s C:\\ProgramData\\Sync\\s.dll", right: "A Windows launcher starting a DLL from a user-writable folder" },
          { id: "e", left: "Run\\MicrosoftEdgeAutoLaunch_3F...: \"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --no-startup-window", right: "The browser starting minimized from its own install folder" },
        ],
        explanation: "The decision is in Details, read whole. OneDrive's clean-up uses cmd only to delete its own cached setup file. A Burn installer resumes from the Package Cache with /burn.runonce. A value called OneDrive that starts a file in C:\\Users\\Public is a borrowed name: the real one lives in the user's AppData\\Local or Program Files. regsvr32 /s starting a DLL from ProgramData is a launcher running someone else's code. Edge starts from Program Files with its own switches.",
        xp: 40,
      },
      {
        type: "ordering" as const,
        id: "forge-run-keys-o1",
        heading: "The Forge, in Order",
        instructions: "Put the steps of building a detection on the forge in the order this room teaches.",
        items: [
          { id: "d", text: "Run the draft on the whole day and read every clean event it matches" },
          { id: "a", text: "Read the replay's events: who wrote each value, where, and what it starts" },
          { id: "f", text: "Write the sign-off note: what it catches, the accepted false hit, the filters, ATT&CK" },
          { id: "b", text: "Run the old rule to see why it was muted" },
          { id: "e", text: "Filter each look-alike by its fingerprint, or accept it within the budget" },
          { id: "c", text: "Write the first rule: the key, plus the launcher or the folder in Details" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f"],
        explanation: "Study comes first: a rule written before the telemetry is read encodes guesses. Running the old rule shows what question it asked wrongly. The first draft asks the right questions; only a run on the full day shows its look-alikes, and each of those gets a filter or a written acceptance. The sign-off note comes last because it describes the rule that ships.",
        xp: 30,
      },
      FORGE_RUN_KEYS_STUDY,
      FORGE_RUN_KEYS_WRITE,
      FORGE_RUN_KEYS_TUNE,
      FORGE_RUN_KEYS_SIGNOFF,
    ],
  },

  // ════════════════════════════════════════════════════════════════════════════
  // 2. forge-spray-morning
  // ════════════════════════════════════════════════════════════════════════════
  {
    id: "forge-spray-morning",
    title: "Detection Forge: Catching a Password Spray on a Reset Morning",
    description: "Write a KQL detection for password spraying over Entra ID sign-in logs and prove it on the noisiest day of the month: the helpdesk resets 64 passwords while the purple team replays a spray. Study the replay, turn the team's use case into a query, tune it to a false-positive budget of zero, and pass a hidden second day with slower and stranger sprays.",
    difficulty: "advanced" as const,
    category: "SIEM",
    estimatedMinutes: 75,
    xp: 440,
    icon: "🔥",
    prerequisites: ["detection-rules-tuning", "auth-identity-monitoring"],
    tasks: [
      {
        type: "reading" as const,
        id: "forge-spray-morning-r1",
        heading: "The Forge Brief",
        content: `**What this room is.** A Detection Forge: you write a KQL (Kusto Query Language) detection for password spraying (ATT&CK T1110.003) over Microsoft Entra ID sign-in logs, and a grader runs it on a recorded day and on a hidden day. The goal is to leave able to turn a written use case into a query that finds every spray source and nothing else, on a day full of failed sign-ins that are not attacks.

**From:** Callum Reyes, Detection Engineering Lead, NexaCorp
**To:** you
**Subject:** Rebuilding the spray rule

We switched our spray rule off in October. Once a month, on the morning our password-age policy catches up with a batch of accounts, a crowd calls the helpdesk, and the rule paged the on-call analyst forty times before nine. Nobody looked at the forty-first.

On Tuesday 17 November, this month's reset morning, the purple team replayed a password spray against 27 real accounts, with the change board's approval. It was the worst possible morning to do it: from 07:00 the helpdesk reset 64 passwords. I want the detection rebuilt on exactly this day. If it holds on a reset morning, it holds.

**How the forge works for a query.**

| Set | What it holds | What counts |
|---|---|---|
| The recorded day | Tuesday's sign-ins in our Sentinel workspace: the replay, and everything else | Every spray source must be in your result |
| The noise | The reset morning: offices, the VPN, phones | Each other address in your result is a false positive |
| The hidden day | A second day, server-only: other addresses, other people, other sprays | The same rules; your query runs there too |

**The budget.** Each step states how many addresses that are not spray sources your result may hold, on each day. A missing spray source fails the query whatever the budget.

**The tables.** \`SigninLogs\` (interactive sign-ins), \`AADNonInteractiveUserSignInLogs\` (sign-ins a client makes for the user, such as token refreshes) and \`AuditLogs\` (directory changes, including the resets). Times are UTC.

**Order of work.** Study the replay, write the detection to the use case, tune it to a budget of zero, sign it off.`,
      },
      {
        type: "reading" as const,
        id: "forge-spray-morning-r2",
        heading: "Sprays and Resets in the Sign-in Logs",
        content: `**What this reading covers.** What a password spray looks like in Entra ID sign-in logs, what a morning of password resets looks like in the same logs, and the codes that tell them apart. After it you will be able to read a source address's sign-ins and say whether it is guessing passwords or recovering from a reset. The examples come from another tenant (contoso-labs.example).

### Three attacks on passwords, three shapes

| Attack | Shape in the log | Why |
|---|---|---|
| Brute force | one account, many passwords | tries to guess one person's password |
| Credential stuffing | many accounts, one password each, usernames from a leak | replays pairs that worked elsewhere |
| **Password spray** | **many accounts, one or two common passwords each, from one source or a few** | stays under each account's lockout threshold |

A spray is wide and shallow. One source tries \`Winter2026!\` against every account it knows, waits, and tries the next password in the next round. Each account sees one or two failures, so no single account looks attacked; only the source sees the whole width.

### The tables

- **SigninLogs** holds interactive sign-ins: a user, or a tool acting as the user, presented a credential. A spray through the resource owner password credentials (ROPC) flow sends a username and password straight to the token endpoint, and it lands here.
- **AADNonInteractiveUserSignInLogs** holds sign-ins a client performs on the user's behalf without asking them: mostly token refreshes. One phone can write hundreds a day. In Sentinel some of its columns, such as DeviceDetail, are strings rather than dynamic objects.
- **AuditLogs** holds directory changes. An administrator's reset is \`OperationName == "Reset user password"\` (Core Directory); a self-service reset appears with LoggedByService \`Self-service Password Management\`.

The columns a spray detection uses: \`IPAddress\`, \`UserPrincipalName\`, \`ResultType\` (a string: \`"0"\` is success, anything else is an error code), \`ResultDescription\`, \`AppDisplayName\`, \`ClientAppUsed\`, \`UserAgent\` and \`Location\`.

### The codes that matter

| ResultType | Name | What produces it | For a spray detection |
|---|---|---|---|
| 0 | success | a sign-in that worked | the spray's success, if any: the most important row |
| 50126 | InvalidUserNameOrPassword | a wrong password for an account that exists | a guess: count it |
| 50053 | IdsLocked | the account is locked by smart lockout, **or** the sign-in came from an IP address Microsoft has flagged for malicious activity | part of the spray: count it |
| 50034 | UserAccountNotFound | a user name that does not exist in the tenant | a spray with a bad user list (count it if you see it) |
| 50133 | SsoArtifactRevoked | the session is invalid because the password expired or changed | a reset, not a guess |
| 50173 | (fresh token needed) | the refresh token was revoked; the user may have changed or reset their password | a reset, not a guess |
| 50055, 50144 | password expired (cloud, on-premises) | an expired password | the password policy, not a guess |
| 50076, 50074 | MFA required, MFA not passed | the password was RIGHT and a second factor was asked for | treat as a success of the password: it means a guess worked |

**Smart lockout** protects each account: by default Entra ID locks an account for one minute after 10 failed attempts (3 in Azure US Government), longer after repeated lockouts, and it does not count the same wrong password twice in a row (it tracks the last three bad password hashes). A spray stays under that, which is why lockouts alone do not find it. When Microsoft starts refusing the spray's source address, its later attempts come back as 50053 instead of 50126, so a detection that counts only 50126 loses the spray exactly when it gets loud.

### What a reset morning looks like

When an administrator resets a password in the Entra admin center, Entra ID revokes the refresh tokens and browser sessions that were issued on the strength of the old password. Then, for each reset user:
- **Their devices** keep trying to refresh revoked tokens. Outlook on the laptop and Outlook on the phone write \`50173\` to the non-interactive log, again and again, until the user signs in once more.
- **Their browser session** is rejected (\`50133\`), and they are asked to sign in.
- **They type the old password** (\`50126\`) once or twice, then the new one (\`0\`).

Seen per source address, an office on a reset morning is **wide**: dozens of accounts fail from its egress address, just like a spray. The difference is what happens next: from the same address, nearly every one of those accounts then gets in. A mobile carrier address is stranger. Phones of several reset users share it (carrier-grade NAT: many subscribers behind one public address), they fail with 50133, and their owners often finish signing in later on office Wi-Fi, so few successes ever come from the carrier address. It is wide, and it is not green, but none of its failures is a guess.

### Reading one source

For any address, three numbers tell the story:
- how many **different accounts** failed from it with a guess code (50126 or 50053);
- how many **different accounts** got in from it;
- the **codes** its failures carry.

A spray: many accounts, a handful or none getting in, guess codes. An office: many accounts, nearly all getting in. A phone mast after resets: many accounts, few getting in, only reset codes. The first two numbers are the use case; the third is the tuning.`,
        image: {
          src: "/lesson-images/forge/spray-vs-reset-shapes.svg",
          alt: "Three grids of accounts against attempts from example data. A password spray from one address: twelve accounts, one wrong-password attempt each, one success and two 50053 answers. An office egress on a reset morning: each account shows a rejected session, one or two wrong passwords, then success. A mobile carrier address: phones show rejected sessions only, with one success. A legend maps 50126 and 50053 to guesses that count, 50133 and 50173 to the reset itself, and 0 to success.",
          caption: "Breadth finds the spray; the success ratio removes the offices; the codes remove the phones.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "At contoso-labs.example, 14 different accounts fail from 203.0.113.90 in one morning, all with ResultType 50133, and one of them signs in from that address later. The helpdesk reset 30 passwords that morning. What is the best reading?",
          options: [
            "Phones or browsers of reset users behind one address, rejected because their sessions predate the reset",
            "A password spray: 14 accounts from one source with almost no success",
            "Smart lockout locking 14 accounts after repeated wrong passwords",
            "Credential stuffing with a leaked list, rejected because the accounts do not exist",
          ],
          answer: 0,
          explanation: "50133 means the session was invalid because the password expired or changed: exactly what a reset produces on every device that held an older session. A spray produces wrong-password codes (50126) and lockout or blocked-address answers (50053), not 50133; breadth and a low success count alone do not make a spray. Smart lockout answers 50053. Accounts that do not exist answer 50034.",
        },
      },
      {
        type: "reading" as const,
        id: "forge-spray-morning-r3",
        heading: "KQL for the Spray Shape",
        content: `**What this reading covers.** The KQL that turns "many accounts fail from one source and few get in" into a detection, the operators it needs, and how to choose and test thresholds so the query holds on a day you have not seen. After it you will be able to write and tune a per-source aggregation with conditional distinct counts. You know KQL's basics; this reading is about aggregation for detection.

### One pass, several counts

A detection over a day of sign-ins should read the table once and produce one row per source. \`summarize ... by IPAddress\` does that, and the conditional aggregates let one pass count several things:

| Aggregate | Returns | Use |
|---|---|---|
| \`count()\` | rows | volume; misleading alone (one phone retries fifty times) |
| \`countif(cond)\` | rows where cond is true | attempts of one kind |
| \`dcount(col)\` | distinct values | breadth: how many accounts |
| \`dcountif(col, cond)\` | distinct values where cond is true | breadth of one kind: accounts that failed with a guess code |
| \`make_set(col, n)\` | up to n distinct values as an array | the evidence for the analyst: which accounts |
| \`min(TimeGenerated)\`, \`max(TimeGenerated)\` | first and last | the window, for the alert |

An example on another tenant, counting how widely each address failed and how many accounts got in:

\`\`\`
SigninLogs
| where TimeGenerated > ago(1d)
| summarize Failed = dcountif(UserPrincipalName, ResultType != "0"),
            Succeeded = dcountif(UserPrincipalName, ResultType == "0"),
            Attempts = count(),
            Accounts = make_set(UserPrincipalName, 50)
            by IPAddress
| order by Failed desc
\`\`\`

This is a hunting query, not yet a detection: it counts every failure the same. Which failures count is the decision the previous reading prepared, and it is yours to make.

### From use case to where-clauses

A use case is written in words first, then each clause becomes a \`where\`:
- "**10 or more different accounts**" is breadth: \`where Targeted >= 10\`, with Targeted a \`dcountif\` of accounts that failed with the codes that mean a guess.
- "**few of them got in**" compares two counts. Do not demand zero: a spray that guesses one password right leaves a success from its own address, and that is the spray you most need to see. Compare instead: \`where Succeeded * 5 < Targeted\` reads "fewer than one in five", and integer arithmetic keeps it exact.
- Codes go in with \`in\`: \`ResultType in ("50126", "50034")\`. ResultType is a string in Sentinel, so the codes are quoted.

### Choosing thresholds

Thresholds come from the use case and from what the noise does, never from the attack you can see. If the replay touched 27 accounts, a threshold of 25 fits the replay and misses a slower spray of 12. Ask instead: how wide does ordinary failure get from one source? On a normal day a single address rarely sees more than a few accounts fail; on a reset morning the offices see dozens, but those accounts get in. Put the breadth threshold well above ordinary failure and let the success comparison remove the offices.

The pipeline view helps: run the query a line at a time and watch the row count fall at each stage. A stage that removes nothing is not doing work; a stage that removes a spray is wrong.

### Testing like the forge

- **Test on more than one day.** A query that passes today by luck fails tomorrow. The forge runs yours on a hidden day with other addresses and other sprays.
- **Never type a value you read on the screen into the query.** \`where IPAddress in ("203.0.113.9")\` finds yesterday's spray and nothing else.
- **Count the false positives per day**, and compare them with the budget. Every extra address is a page at night.

### Scheduling it in Sentinel

As an analytics rule the query runs on a schedule (its frequency) over a window (its lookback): for this use case, every hour over the last 24 hours, so a slow spray that spreads its 12 accounts over a morning still crosses the threshold. Map \`IPAddress\` as an IP entity and the account set as evidence.

### What one-source logic cannot see

A spray spread across a proxy pool, each address touching fewer than 10 accounts, never crosses a per-source threshold. The complementary views count per account (how many different addresses failed against it) or per user agent, and Entra ID Protection raises its own password spray risk detection from Microsoft's cross-tenant view. A good sign-off note names this blind spot.`,
        image: {
          src: "/lesson-images/forge/spray-query-pipeline.svg",
          alt: "A KQL spray detection drawn as a pipeline with row counts from an example tenant: SigninLogs with 2,410 rows; a summarize by IPAddress computing Targeted as a dcountif of accounts whose attempt was a failed guess and GotIn as a dcountif of accounts with ResultType 0, giving 61 addresses; a where on breadth leaving 5; a where on the success condition leaving 2. The conditions are placeholders. Notes explain why dcountif is used, why success is compared rather than required to be zero, and that the forge checks the result on a hidden day against a budget.",
          caption: "Read the table once, count two things per source, then apply the use case clause by clause.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "A detection uses `summarize Failed = dcountif(UserPrincipalName, ResultType == \"50126\"), Succeeded = dcountif(UserPrincipalName, ResultType == \"0\") by IPAddress | where Failed >= 10 and Succeeded == 0`. Which spray does it miss?",
          options: [
            "One that guesses a password right, and one that Microsoft starts answering with 50053",
            "Only a spray that tries two passwords per account",
            "Only a spray slower than one attempt a minute",
            "None: dcountif counts each account once, so every spray is found",
          ],
          answer: 0,
          explanation: "Succeeded == 0 drops any spray that got in, the one that matters most; and counting only 50126 loses the attempts answered with 50053 once the address is refused or accounts lock. Two passwords per account still count each account once in dcountif, so breadth is unchanged. A per-day summarize does not care about speed. dcountif's one-per-account counting is right, but the conditions around it are not.",
        },
      },
      {
        type: "question" as const,
        id: "forge-spray-morning-q1",
        question: "During a spray, one targeted account's sign-in returns ResultType 50076 from the spray's source address. What does that mean for the investigation?",
        options: [
          "The password was right and only the second factor stopped the sign-in: treat the password as compromised",
          "The account was locked by smart lockout after too many guesses",
          "The account does not exist, so the attacker's user list is out of date",
          "The session was rejected because the account's password had just been reset",
        ],
        answer: 0,
        explanation: "50076 means multifactor authentication is required: Entra ID only asks for it after the password was accepted. The spray guessed this password, and only MFA kept the attacker out, so the password must be reset. A locked account answers 50053, an unknown account 50034, and a session rejected after a reset 50133.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "forge-spray-morning-mt1",
        heading: "Which Source Is This?",
        instructions: "Match each source address's day to what it is.",
        pairs: [
          { id: "a", left: "22 accounts fail with 50126 once each, 1 gets in, all from one hosting address", right: "A password spray that found one password" },
          { id: "b", left: "40 accounts fail with 50133 and 50126, then 39 get in, all from the office egress", right: "The office on a reset morning" },
          { id: "c", left: "11 accounts fail with 50133 only, 1 gets in, from a mobile carrier address", right: "Phones of reset users behind carrier-grade NAT" },
          { id: "d", left: "1 account fails 60 times with 50173 in the non-interactive log", right: "A device refreshing a token revoked by a reset" },
          { id: "e", left: "12 accounts, 3 answered 50126 and 9 answered 50053, nobody gets in", right: "A spray whose source Microsoft started refusing" },
        ],
        explanation: "Breadth with guess codes and almost no success is a spray, and a single success is the one to chase. Breadth followed by success from the same address is an office recovering from resets. Breadth with only 50133 is sessions rejected after resets, phones behind one carrier address. Many 50173s on one account are one device retrying a revoked refresh token. 50053 after a few 50126s from one address is Microsoft refusing the source or locking accounts, and still part of the spray.",
        xp: 40,
      },
      {
        type: "ordering" as const,
        id: "forge-spray-morning-o1",
        heading: "From Use Case to Query",
        instructions: "Order the steps of building the spray detection the way this room teaches.",
        items: [
          { id: "c", text: "Summarize by IPAddress: distinct accounts that failed with a guess code, distinct accounts that got in" },
          { id: "e", text: "Read every address over the budget and fix the condition that let it in" },
          { id: "a", text: "Read the replay's rows: how wide, how deep, which codes, any success" },
          { id: "f", text: "Run it on another day and write the sign-off note with its blind spot" },
          { id: "b", text: "Write the use case in words: breadth, and few successes" },
          { id: "d", text: "Add the where-clauses: the breadth threshold, then the success comparison" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f"],
        explanation: "The replay's rows come first, so the use case describes real telemetry. The words come before the query, so each clause has a reason. One summarize produces both counts, then each clause becomes a where. Reading what is over the budget shows which condition is wrong (here, the codes). Only a second day shows whether the thresholds were fitted to the first; the sign-off note records the result and the blind spot.",
        xp: 30,
      },
      FORGE_SPRAY_STUDY,
      FORGE_SPRAY_WRITE,
      FORGE_SPRAY_TUNE,
      FORGE_SPRAY_SIGNOFF,
    ],
  },
];

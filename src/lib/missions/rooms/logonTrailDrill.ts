/**
 * Room "logon-trail-drill": a Field Drill. One environment (the Security logs of
 * MedCore's remote desktop server and file server, image "logon-trail-drill",
 * src/lib/missions/machines/logonTrailDrill.ts), ten consecutive one-fact steps, no
 * teaching readings. The skill (4624, 4625, logon types, the burst-then-success
 * shape) was taught in "identity-basics"; this is speed with accuracy on it, parsing
 * the .evtx files with EvtxECmd and cutting the CSV with awk, cut, sort and uniq.
 *
 *   m1  the failures: how many, from where
 *   m2  the guesser: how many names, which client name
 *   m3  the way in: which account, which logon type
 *   m4  the session: its logon id, its end
 *   m5  the next hop: from which address, which share
 *
 * Every answer was read off the image with the workstation's own tools;
 * logonTrailDrill.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Ade Mensah, SOC Analyst (night shift), MedCore";
const MACHINE = "logon-trail-drill";
const PARSE_RDS = "EvtxECmd -f MC-RDS-02/Security.evtx --csv /tmp --csvf rds.csv";
const PARSE_FS = "EvtxECmd -f MC-FS-01/Security.evtx --csv /tmp --csvf fs.csv";

export const LOGON_TRAIL_DRILL_M1: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m1",
  heading: "The Failures",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Ade: \"Parse the desktop server's Security log to CSV first, then count. Failed logons, and where they came from.\"",
  objective: "Count the failed logons on MC-RDS-02 and name the address behind most of them.",
  steps: [
    {
      kind: "fields", id: "fail-count", xp: 20,
      prompt: "How many **failed logons** (event 4625) does MC-RDS-02's Security log hold?",
      fields: [{
        id: "n", label: "4625 events", format: "int", accept: ["36"], tolerance: 0,
        coach: "Parse the log with EvtxECmd, then count the rows whose EventId column (the 4th) is 4625.",
        traps: [{ value: "27", say: "27 is the failures from one address only. Count every 4625 in the log." }],
      }],
      hint: "EvtxECmd writes one CSV row per event. Column 4 is EventId, so awk -F, can test it exactly: `$4==4625`.",
      where: `\`${PARSE_RDS}\`, then \`awk -F, '$4==4625' /tmp/rds.csv | wc -l\`.`,
      try: ["cat README.txt", PARSE_RDS, "head -1 /tmp/rds.csv"],
      worked: `\`\`\`\n$ ${PARSE_RDS}\n$ awk -F, '$4==4625' /tmp/rds.csv | wc -l\n36\n\`\`\`\n**36** failed logons.`,
      debrief: "Test the EventId column, not the whole line: `grep 4625` would also match a record number, a port or a time that happens to contain those digits. The CSV keeps EvtxECmd's column order: RecordNumber, EventRecordId, TimeCreated, EventId, and so on.",
    },
    {
      kind: "fields", id: "fail-source", xp: 20,
      prompt: "Which **source address** produced the most failed logons?",
      fields: [{
        id: "ip", label: "Source address", format: "ip", accept: ["10.20.88.143"],
        coach: "For 4625, EvtxECmd fills RemoteHost (column 15) as WorkstationName (IpAddress). Count that column.",
        traps: [{ value: "10.20.31.44", say: "10.20.31.44 is a ward PC: five mistypes by one clinician, then her own successful logon. Another address failed far more often." }],
      }],
      hint: "RemoteHost holds both the client's name and its address, so one count gives you both.",
      where: "`awk -F, '$4==4625 {print $15}' /tmp/rds.csv | sort | uniq -c | sort -nr`",
      try: ["awk -F, '$4==4625' /tmp/rds.csv | head -2 | cut -d, -f3,15,16,17"],
      worked: "```\n$ awk -F, '$4==4625 {print $15}' /tmp/rds.csv | sort | uniq -c | sort -nr\n     27 WIN-8HV2K0Q1RJS (10.20.88.143)\n      5 MC-WRD-3144 (10.20.31.44)\n      1 MC-WRD-3133 (10.20.31.43)\n      1 MC-WRD-3104 (10.20.31.14)\n      1 MC-LT-0417 (10.20.88.27)\n      1 LAPTOP-DFERRARO (10.20.88.61)\n```\n**10.20.88.143**, in the VPN pool, 27 failures between 21:20 and 21:32.",
      debrief: "Group failures by source before you read them one by one. A long tail of ones and twos is people mistyping; one source with dozens is a tool.",
    },
  ],
};

export const LOGON_TRAIL_DRILL_M2: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m2",
  heading: "The Guesser",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Ade: \"One person forgets one password. How many names did this one try, and what did its machine call itself?\"",
  objective: "Count the account names the busy address tried and read the client name it sent.",
  steps: [
    {
      kind: "fields", id: "names", xp: 20,
      prompt: "How many **different account names** did that address try?",
      fields: [{
        id: "n", label: "Distinct account names", format: "int", accept: ["12"], tolerance: 0,
        coach: "Keep that address's 4625 rows and count unique values of PayloadData1 (column 16, Target: DOMAIN\\name).",
        traps: [
          { value: "27", say: "27 is its number of failures. Most names were tried more than once; count each name once." },
          { value: "7", say: "7 is only the names that exist (SubStatus 0xc000006a). The names that do not exist (0xc0000064) were tried too." },
          { value: "5", say: "5 is only the names that do not exist. Count every name it tried." },
        ],
      }],
      hint: "Same idiom as before on another column: filter, cut, `sort -u`, `wc -l`.",
      where: "`awk -F, '$4==4625' /tmp/rds.csv | grep '(<that address>)' | cut -d, -f16 | sort -u | wc -l` (drop the `wc -l` to read the names).",
      try: ["awk -F, '$4==4625' /tmp/rds.csv | grep '(<that address>)' | cut -d, -f3,16 | head"],
      worked: "```\n$ awk -F, '$4==4625' /tmp/rds.csv | grep '(10.20.88.143)' | cut -d, -f16 | sort -u | wc -l\n12\n```\n**12** names in three rounds: real staff (a.brandt, l.osei, m.horvat, j.prasad, k.vos, h.mwangi, n.achebe) mixed with guesses that do not exist (admin, rdsadmin, scan, backup, test). The third round stops early.",
      debrief: "Many names, few tries each, in rounds: that is a password spray, built to stay under the lockout threshold. A brute force is the other shape: one name, many passwords.",
    },
    {
      kind: "fields", id: "client-name", xp: 20,
      prompt: "What **workstation name** did that client report in its failed logons?",
      fields: [{
        id: "ws", label: "WorkstationName", format: "text", accept: ["WIN-8HV2K0Q1RJS"],
        coach: "It is the part of RemoteHost before the address in brackets (the event's WorkstationName field).",
        traps: [{ value: "MC-RDS-02", say: "MC-RDS-02 is the server that logged the events (the Computer column). The client's own name is in RemoteHost." }],
      }],
      hint: "You already printed it in the previous count.",
      where: "`awk -F, '$4==4625 {print $15}' /tmp/rds.csv | grep <that address> | sort -u`",
      worked: "```\n$ awk -F, '$4==4625 {print $15}' /tmp/rds.csv | grep 10.20.88.143 | sort -u\nWIN-8HV2K0Q1RJS (10.20.88.143)\n```\n**WIN-8HV2K0Q1RJS**: the random name Windows gives a fresh install, not a MedCore name (MC-...), not a staff laptop.",
      debrief: "WorkstationName is whatever the client claims, so it proves nothing by itself, but it pivots well: the domain controller's 4776 events, the VPN logs and DHCP leases can all carry the same name.",
    },
  ],
};

export const LOGON_TRAIL_DRILL_M3: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m3",
  heading: "The Way In",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Ade: \"The failures stop at 21:32. Either it gave up or one worked. Look for a success from the same address.\"",
  objective: "Name the account that logged on from the guessing address and the logon type of its desktop session.",
  steps: [
    {
      kind: "fields", id: "account", xp: 20,
      prompt: "Which **account** logged on successfully (4624) from that address?",
      fields: [{
        id: "acct", label: "Account", format: "account", accept: ["l.osei"],
        coach: "Keep 4624 rows and grep for the address; PayloadData1 names the account.",
        traps: [{ value: "e.nakamura", say: "e.nakamura logged on after her own five mistypes, from a ward PC (10.20.31.44). The question is the guessing address." }, { value: "MC-RDS-02", say: "MC-RDS-02 is the server itself: on the type 10 row Windows writes its own name as WorkstationName. The question is the account, in PayloadData1." }],
      }],
      hint: "Successful logons are 4624. The address sits in RemoteHost for those rows too.",
      where: "`awk -F, '$4==4624' /tmp/rds.csv | grep '<that address>' | cut -d, -f3,15,16,17,18`",
      worked: "```\n$ awk -F, '$4==4624' /tmp/rds.csv | grep '10.20.88.143' | cut -d, -f3,15,16,17,18\n2026-11-21 21:33:05.5069295,WIN-8HV2K0Q1RJS (10.20.88.143),Target: MEDCORE\\l.osei,LogonType 3,LogonId: 0x4f29e07\n2026-11-21 21:33:07.3361708,MC-RDS-02 (10.20.88.143),Target: MEDCORE\\l.osei,LogonType 10,LogonId: 0x4f2a91c\n```\n**l.osei**, one of the names in every round, 30 seconds after the last failure. On the second row RemoteHost starts with the server's own name: Windows records the local computer as WorkstationName on a Remote Desktop logon, so the client is known there by its address alone.",
      debrief: "Burst of failures, then one success for a name from that burst, from the same source: the guess worked. That account's password is now known to someone else, whatever happens next.",
    },
    {
      kind: "fields", id: "type", xp: 20,
      prompt: "What **logon type** was the desktop session that followed?",
      fields: [{
        id: "type", label: "LogonType", format: "int", accept: ["10"], tolerance: 0,
        coach: "Two 4624s from that address two seconds apart. One is the check before the desktop; the other is the desktop itself.",
        traps: [{ value: "3", say: "Type 3 is the network logon Network Level Authentication does first, before any desktop exists; it ends a few seconds later. The desktop session is the other 4624." }],
      }],
      hint: "PayloadData2 (column 17) reads LogonType N.",
      where: "The same command as before: read column 17 of both rows.",
      worked: "Logon type **10**, RemoteInteractive: a Remote Desktop session (PayloadData4 and PayloadData5 read AuthenticationPackageName: Negotiate and LogonProcessName: User32). The type 3 two seconds earlier is NLA checking the password at network level.",
      debrief: "With NLA every RDP logon shows twice: a type 3 (NTLM or Kerberos) that ends at once, then a type 10 that lives as long as the desktop. That is also why the guesses were failed type 3 logons, not type 10: NLA rejected them before a desktop existed.",
    },
  ],
};

export const LOGON_TRAIL_DRILL_M4: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m4",
  heading: "The Session",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Ade: \"A logon id ties a session together. Get the desktop session's id, then find when it ended.\"",
  objective: "Read the desktop session's logon id and the time it logged off.",
  steps: [
    {
      kind: "fields", id: "logon-id", xp: 20,
      prompt: "What is the **logon id** (TargetLogonId) of that desktop session?",
      fields: [{
        id: "id", label: "Logon id", format: "text", placeholder: "0x...", accept: ["0x4f2a91c"],
        coach: "PayloadData3 of the type 10 row reads LogonId: 0x...",
        traps: [{ value: "0x4f29e07", say: "0x4f29e07 is the id of the type 3 NLA logon, which ended a few seconds later. Take the id from the type 10 row." }],
      }],
      hint: "It is the last column you printed in the previous step, on the LogonType 10 row.",
      where: "`awk -F, '$4==4624' /tmp/rds.csv | grep '<that address>' | cut -d, -f17,18`",
      worked: "**0x4f2a91c**. Every later event of this session on MC-RDS-02 (privilege use, process starts, the logoff) carries the same id.",
      debrief: "The logon id is unique on one host until reboot. It does not travel: the same person on another server gets a new id there, so a trail between hosts goes by account, address and time.",
    },
    {
      kind: "fields", id: "logoff", xp: 20,
      prompt: "When did that session **log off** (UTC)?",
      fields: [{
        id: "t", label: "Logoff time (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm or hh:mm", accept: ["2026-11-21 22:19:47", "22:19"], tolerance: 1,
        coach: "grep the CSV for the logon id: the logon, a 4647 and a 4634 share it.",
        traps: [
          { value: "21:33", say: "21:33 is when the session began, and when its NLA logon (another id) ended. Follow the desktop session's id to its 4647 and 4634." },
          { value: "2026-11-21 21:33", say: "21:33 is when the session began, and when its NLA logon (another id) ended. Follow the desktop session's id to its 4647 and 4634." },
        ],
      }],
      hint: "A user who signs out writes 4647 (user initiated logoff), then 4634 (logged off) for the same id.",
      where: "`grep '<logon id>' /tmp/rds.csv | cut -d, -f3,4,13`",
      worked: "```\n$ grep '0x4f2a91c' /tmp/rds.csv | cut -d, -f3,4,13\n2026-11-21 21:33:07.3361708,4624,Successful logon\n2026-11-21 22:19:46.7709005,4647,User initiated logoff\n2026-11-21 22:19:47.3153685,4634,An account was logged off\n```\n**22:19 UTC** on 21 November (4647 at 22:19:46, 4634 at 22:19:47): a 46-minute session.",
      debrief: "4647 means someone chose Sign out; a dropped connection would leave the session disconnected with no 4634 until it is reset. Logon to logoff with one id gives you the window to search everything else in.",
    },
  ],
};

export const LOGON_TRAIL_DRILL_M5: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m5",
  heading: "The Next Hop",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Ade: \"Inside that window, did the account touch the file server? Parse MC-FS-01 and follow the name.\"",
  objective: "Find the account's network logon on MC-FS-01 during the session and the share it opened.",
  steps: [
    {
      kind: "fields", id: "fs-source", xp: 20,
      prompt: "During the session (21:33 to 22:19), the account logged on to MC-FS-01. From which **source address**?",
      fields: [{
        id: "ip", label: "Source address", format: "ip", accept: ["10.20.6.12"],
        coach: "Parse MC-FS-01's log, keep the account's 4624 rows and read RemoteHost (column 15) for the one inside the window.",
        traps: [{ value: "10.20.88.143", say: "That is where the RDP session came from. A file share opened from inside a desktop session is opened by the server the desktop runs on." }],
      }],
      hint: "Follow the account name, not the guessing address: the address changes at each hop.",
      where: `\`${PARSE_FS}\`, then \`grep '<that account>' /tmp/fs.csv | cut -d, -f3,4,15,16\`.`,
      try: [PARSE_FS],
      worked: "```\n$ grep 'l.osei' /tmp/fs.csv | cut -d, -f3,4,15,16\n2026-11-21 10:15:02.1377947,4624,- (10.20.6.12),Target: MEDCORE.LOCAL\\l.osei\n2026-11-21 10:15:02.3408767,5140,10.20.6.12,Share: \\\\*\\WardRota (\\??\\E:\\Shares\\WardRota)\n...\n2026-11-21 21:41:10.4127922,4624,- (10.20.6.12),Target: MEDCORE.LOCAL\\l.osei\n2026-11-21 21:41:10.6003765,5140,10.20.6.12,Share: \\\\*\\HR-Records$ (\\??\\E:\\Shares\\HR-Records)\n...\n```\n**10.20.6.12**, MC-RDS-02 itself (README): the 21:41 network logon is the desktop session reaching out. It is Kerberos (no WorkstationName, `-`), because the server is in the domain.",
      debrief: "Each hop changes the source address: the outside client talks to the desktop server, the desktop server talks to the file server. The account name and the time window are what carry the trail across hosts.",
    },
    {
      kind: "fields", id: "share", xp: 20,
      prompt: "Which **share** did the account open on MC-FS-01 during that session?",
      fields: [{
        id: "share", label: "Share name", format: "text", accept: ["HR-Records$", "\\\\*\\HR-Records$", "re:^\\\\\\\\\\*\\\\hr-records\\$?$", "HR-Records"],
        coach: "5140 (a network share object was accessed) names the share in PayloadData1. Take the row inside 21:33 to 22:19.",
        traps: [
          { value: "WardRota", say: "WardRota is the account's own morning session at 10:15, from a ward PC. Inside the evening window it opened a different share." },
          { value: "\\\\*\\WardRota", say: "WardRota is the account's own morning session at 10:15, from a ward PC. Inside the evening window it opened a different share." },
        ],
      }],
      hint: "It is on the line right after the 21:41 logon.",
      where: "`awk -F, '$4==5140' /tmp/fs.csv | grep '<that account>' | cut -d, -f3,16`",
      worked: "**HR-Records$** (`\\\\*\\HR-Records$`, E:\\Shares\\HR-Records) at 21:41:10. A ward staff account had no work reason to open the HR records share on a Saturday night, from a session that began with a guessed password.",
      debrief: "A trailing $ hides a share from browse lists; it does not protect it. 5140 is written once per session per share, so it tells you the share was opened, not which files: that needs 5145 (detailed file share auditing) or the file server's own audit.",
    },
  ],
};

// ─── M6. Write the trail (variety audit: this drill's own mechanic) ─────────
// The pivot chain, end to end: each step starts from the identifier the learner found in
// the step before (never quoted here, so the client never sees an answer), and the drill
// closes with the trail written as the escalation note.

export const LOGON_TRAIL_DRILL_M6: MissionTask = {
  type: "mission",
  id: "logon-trail-drill-m6",
  heading: "Follow the Logon Id, Then Write the Trail",
  mentor: MENTOR,
  machine: MACHINE,
  story: "The incident lead wants the whole trail in one note, every hop tied to the next by an identifier, not by \"around the same time\". Two links are still missing: the network logon that came before the desktop session, and the logon that opened the share on the file server.",
  objective: "Find the two missing logon ids, then write the trail from the guessing PC to the share.",
  steps: [
    {
      kind: "fields", id: "nla", xp: 20,
      prompt: "**The link before the desktop.** With Network Level Authentication, Remote Desktop first makes a type 3 network logon for the same account from the same address, a second or two before the type 10 desktop logon. 1. On MC-RDS-02, find the 4624 type 3 for the account that got in, from the guessing address, just before the desktop logon you found. 2. Read its TargetLogonId and its authentication package.",
      fields: [
        { id: "id", label: "Logon id of that network logon", format: "text", placeholder: "0x...", accept: ["0x4f29e07"], coach: "Filter 4624 for the account and LogonType 3 on MC-RDS-02, and look just before the desktop logon.", traps: [{ value: "0x4f2a91c", say: "That is the type 10 desktop logon. The network logon that Network Level Authentication makes comes a moment before it, with its own id." }] },
        { id: "pkg", label: "Its AuthenticationPackageName", format: "choice", options: ["NTLM", "Kerberos", "Negotiate"], accept: ["NTLM"], coach: "Read AuthenticationPackageName on that record. The guessing PC is not in the domain." },
      ],
      hint: "EvtxECmd or chainsaw, then filter: Security 4624, LogonType 3, the account, the guessing address.",
      where: "Filter MC-RDS-02 on 4624 for the account, read the first success after the guesses: its TargetLogonId and AuthenticationPackageName. The type 10 logon two seconds later is the desktop.",
      worked: "**0x4f29e07**, an **NTLM** type 3 logon from 10.20.88.143 at 21:33:05, two seconds before the desktop logon. It is the same pattern as the failures (type 3 NTLM), because Network Level Authentication checks the password over the network first.",
      debrief: "One RDP sign-in with NLA leaves two logon ids: the network logon that proves the password and the desktop session. Both belong in the trail; the network one ties the desktop session back to the guessing client's name and address.",
    },
    {
      kind: "fields", id: "fs", xp: 20,
      prompt: "**The link on the file server.** 1. On MC-FS-01, find the 5140 for the share you found. 2. Read its SubjectLogonId. 3. Find the 4624 with that TargetLogonId and read its authentication package.",
      fields: [
        { id: "id", label: "Logon id that opened the share", format: "text", placeholder: "0x...", accept: ["0x2b7d4e1"], coach: "5140 names the session in SubjectLogonId." },
        { id: "pkg", label: "AuthenticationPackageName of that logon", format: "choice", options: ["NTLM", "Kerberos", "Negotiate"], accept: ["Kerberos"], coach: "Read the 4624 whose TargetLogonId matches.", traps: [{ value: "NTLM", say: "The guessing PC used NTLM. This hop starts on MC-RDS-02, a domain member, so the file server sees Kerberos." }] },
      ],
      hint: "On the file server, the share access and the logon are tied by the logon id.",
      where: "On MC-FS-01, read SubjectLogonId of the 5140 share access, then find the 4624 whose TargetLogonId matches and read its package.",
      worked: "**0x2b7d4e1**: a **Kerberos** type 3 logon from MC-RDS-02 (10.20.6.12) at 21:41:10, which opened HR-Records$ a fraction of a second later and logged off at 22:18:52.",
      debrief: "The authentication package changes along the trail: NTLM from the outside PC, Kerberos from the domain server onward. That is normal, and it is why you pivot on logon ids and addresses, not on one field's value.",
    },
    {
      kind: "report", id: "trail", xp: 30,
      prompt: "**Write the trail for the incident lead.** One line per hop, each with its identifier and time (UTC): 1. the guessing and the way in; 2. the desktop session; 3. the hop to the file server and the share; 4. how the session ended.",
      slots: [
        { id: "in", label: "1. The way in", maxWords: 60, checks: [
          { label: "The guessing address or client name", anyOf: ["10.20.88.143", "WIN-8HV2K0Q1RJS"] },
          { label: "The account that got in", anyOf: ["l.osei"] },
          { label: "The network logon id", anyOf: ["0x4f29e07"] },
        ] },
        { id: "desk", label: "2. The desktop session", maxWords: 50, checks: [
          { label: "The desktop logon id", anyOf: ["0x4f2a91c"] },
          { label: "Remote Desktop (type 10) on MC-RDS-02", anyOf: ["type 10", "logontype 10", "remote desktop", "rdp", "mc-rds-02"] },
        ] },
        { id: "hop", label: "3. The hop and the share", maxWords: 60, checks: [
          { label: "The file server session id", anyOf: ["0x2b7d4e1"] },
          { label: "The share", anyOf: ["hr-records"] },
        ] },
        { id: "end", label: "4. The end", maxWords: 40, checks: [
          { label: "When the desktop session ended", anyOf: ["22:19", "4647", "4634", "signed out", "logged off"] },
        ] },
      ],
      hint: "Every hop names its id: 0x... on MC-RDS-02 twice, 0x... on MC-FS-01 once.",
      where: "Write it as a chain of IDs: the source host, the first logon ID on the RDS server, the desktop logon ID, the hop to the file server with its own ID and the share, and the sign-out time.",
      worked: "1. 21:20 to 21:33 UTC, 10.20.88.143 (WIN-8HV2K0Q1RJS) guesses over RDP; l.osei works at 21:33:05, network logon **0x4f29e07** (NTLM). 2. Desktop session **0x4f2a91c**, LogonType 10 on MC-RDS-02, 21:33:07. 3. 21:41:10 from MC-RDS-02 (10.20.6.12) to MC-FS-01, Kerberos logon **0x2b7d4e1**, opens **HR-Records$**. 4. File server session ends 22:18:52; l.osei signs out of MC-RDS-02 at 22:19:47 (4647, then 4634).",
      debrief: "This is the deliverable the drill was building towards: a trail where each hop is proven by an identifier the next hop shares. Anyone can re-run it from the note. It also scopes the response: reset l.osei, block the VPN-pool client, and ask HR which files in HR-Records$ matter.",
      solution: { slots: {
        in: "10.20.88.143 (WIN-8HV2K0Q1RJS) guessed passwords; l.osei worked at 21:33:05, network logon 0x4f29e07.",
        desk: "Desktop session 0x4f2a91c, LogonType 10 on MC-RDS-02.",
        hop: "Kerberos logon 0x2b7d4e1 on MC-FS-01 opened HR-Records$ at 21:41:10.",
        end: "Signed out at 22:19:47 (4647 then 4634).",
      } },
    },
  ],
};

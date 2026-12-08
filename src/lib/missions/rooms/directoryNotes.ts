/**
 * Room "directory-notes": an Active Directory case on the analysis workstation (src/lib/machine)
 * over QuantumBank's directory snapshot and the logs of SRV-QB-DC01, SRV-QB-FS01, SRV-QB-SQL01 and
 * WKS-QB-061 (image "directory-notes", src/lib/missions/machines/directoryNotes.ts), worked with
 * ldapsearch, chainsaw search, evtx_dump and grep.
 *
 *   m1  the sweep: filter, client, user, returned entries; why 1644 logged it   (fields, fields)
 *   m2  the decoy: whose SACL fired, who read it, the right audited; the
 *       fake password tried on FS01                                             (fields, fields)
 *   m3  every secret in description, info and comment; the one the sweep missed (fields, fields)
 *   m4  the account that worked: first use, where, logon type, how SQL01 was reached (fields, fields)
 *   m5  ATT&CK, remediation, the finding                                         (fields, fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * directoryNotes.case.test.ts runs those commands and checks they still agree.
 */
import type { MissionTask } from "../types";

const MENTOR = "Lena Brunner, IT Security Lead, QuantumBank";
const MACHINE = "directory-notes";
const DC = "SRV-QB-DC01/C/Windows/System32/winevt/Logs";
const DSLOG = `'${DC}/Directory Service.evtx'`;
const LS = "ldapsearch -x -y ~/.irpass -LLL";

/** Values read off the image. */
export const DN = {
  sweep: "(&(objectCategory=person)(objectClass=user)(|(description=*pass*)(description=*pw*)(info=*pass*)(info=*pw*)(comment=*pass*)(comment=*pw*)))",
  adminSweep: "(&(objectCategory=person)(objectClass=user)(adminCount=1))",
  decoyGuid: "b7f717a3-ee94-4c87-be50-cc2e983c1faf",
  decoyGuidEscaped: "\\a3\\17\\f7\\b7\\94\\ee\\87\\4c\\be\\50\\cc\\2e\\98\\3c\\1f\\af",
  returned: "16",
  visited: "474",
};

/** The sweep's filter, written by the attacker or rendered by the DC, spaces and case aside. */
const SWEEP_RE = "re:^\\s*\\(\\s*(&|&amp;)\\s*\\(objectcategory=(person|cn=person,cn=schema,cn=configuration,dc=corp,dc=quantumbank,dc=ch)\\)\\s*\\(objectclass=user\\)\\s*\\(\\s*\\|\\s*\\(description=\\*pass\\*\\)\\s*\\(description=\\*pw\\*\\)\\s*\\(info=\\*pass\\*\\)\\s*\\(info=\\*pw\\*\\)\\s*\\(comment=\\*pass\\*\\)\\s*\\(comment=\\*pw\\*\\)\\s*\\)\\s*\\)\\s*$";

// ─── M1. The sweep ────────────────────────────────────────────────────────────

const WHY = [
  "Inefficient: it visited more than the inefficient threshold and returned under 10% of what it visited",
  "Expensive: it visited more entries than the expensive threshold",
  "Slow: it ran longer than the search time threshold",
  "Every search is logged once 15 Field Engineering is 5, whatever the thresholds",
];

export const DIRECTORY_NOTES_M1: MissionTask = {
  type: "mission",
  id: "directory-notes-m1",
  heading: "The Sweep: What the DC Wrote Down",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Lena has SRV-QB-DC01's logs on your workstation. \"The alert was a failed logon on FS01 for svc_bkpadmin, an account that has never logged on. Nobody guesses an account name like that: they read it somewhere. DC01 still has search logging on from the CRM investigation, so if somebody read the directory, 1644 wrote it down. I want the exact filter, who sent it, and from where.\"",
  objective: "Find the LDAP search that looked for passwords, its client and user, and how many entries it returned; then explain from the DC's registry why it was logged.",
  steps: [
    {
      kind: "fields", id: "sweep", xp: 40,
      prompt: "In the Directory Service log, find the search that looked for **passwords**. What **filter** did it use, from which **client IP** (and which **host** is that), as which **user**, and how many entries did the DC **return**?",
      fields: [
        {
          id: "filter", label: "The filter (as sent, or as the DC rendered it)", format: "text", accept: [DN.sweep, SWEEP_RE],
          coach: "1644's second Data element is the filter, rendered by the DC with spaces around every term and objectCategory written out as a DN. Copy it whole, or rebuild the compact form the client sent.",
          traps: [
            { value: DN.adminSweep, say: "That search, 21 seconds earlier from the same client, lists accounts with adminCount=1: privileged accounts. It looks for targets, not passwords." },
            { value: "(&(objectCategory=person)(objectClass=user)(description=*contractor*))", say: "That is l.brunner's access review of contractors on Monday afternoon, from her own workstation." },
          ],
        },
        {
          id: "ip", label: "Client IP", format: "ip", accept: ["10.100.1.61"],
          coach: "The Client element is IP:port. The port changes with every connection; the address is the machine.",
          traps: [
            { value: "10.100.0.44", say: "10.100.0.44 is SRV-QB-APP04, the CRM server whose slow employeeID lookups are why 1644 was switched on." },
            { value: "10.100.1.20", say: "10.100.1.20 is l.brunner's workstation: her Monday access review." },
            { value: "10.100.0.10", say: "10.100.0.10 is SRV-QB-DC01 itself, the server that wrote the event." },
          ],
        },
        {
          id: "host", label: "Host name of that client", format: "host", accept: ["WKS-QB-061", "WKS-QB-061.corp.quantumbank.ch"],
          coach: "1644 gives only the address. The workstation logs IR collected carry their own Computer name, and the README lists the subnets.",
          traps: [{ value: "SRV-QB-DC01", say: "SRV-QB-DC01 wrote the event. The client is the machine that sent the search." }],
        },
        {
          id: "user", label: "User (the account that searched)", format: "account", accept: ["n.frei", "QUANTUMBANK\\n.frei"],
          coach: "The last Data element of a 1644 is the user; the event's Security UserID holds the same account's SID.",
          traps: [
            { value: "svc_crmsync", say: "svc_crmsync is the CRM server's account. Read the event whose filter looks for passwords." },
            { value: "svc_bkpadmin", say: "svc_bkpadmin is the account the alert was about, one of the search's results. It did not search." },
          ],
        },
        {
          id: "returned", label: "Returned entries", format: "int", accept: [DN.returned],
          coach: "1644 gives two counts: entries visited, then entries returned.",
          traps: [
            { value: DN.visited, say: "474 is Visited entries: every person object the objectCategory index led the DC through. Returned is the next element." },
            { value: "5", say: "5 is what the adminCount=1 search returned. Read the password search." },
          ],
        },
      ],
      hint: "Event 1644 has no field names in its XML: seventeen unnamed Data elements in a fixed order. evtx_dump prints them as <Data>; chainsaw search prints them as a list under Data.",
      where: `Search the Directory Service log for the words people use for passwords: \`chainsaw search -q -i pass ${DSLOG}\`, or \`evtx_dump ${DSLOG} | grep -i -A16 'description='\`.`,
      try: ["cat README.txt", `chainsaw search -q -t 'Event.System.EventID: =1644' ${DSLOG} | grep -c EventRecordID`, `chainsaw search -q -i pass ${DSLOG}`],
      worked: "```\n$ evtx_dump " + DSLOG + " | grep -B2 -A15 'description=\\*pass'\n    <Data>DC=corp,DC=quantumbank,DC=ch</Data>\n    <Data> ( &amp;  (objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=corp,DC=quantumbank,DC=ch)  (objectClass=user)  ( |  (description=*pass*)  (description=*pw*)  (info=*pass*)  (info=*pw*)  (comment=*pass*)  (comment=*pw*) ) ) </Data>\n    <Data>474</Data>\n    <Data>16</Data>\n    <Data>10.100.1.61:60343</Data>\n    <Data>subtree</Data>\n    <Data>samaccountname,description,info,comment</Data>\n    ...\n    <Data>QUANTUMBANK\\n.frei</Data>\n```\nThe filter is **(&(objectCategory=person)(objectClass=user)(|(description=*pass*)(description=*pw*)(info=*pass*)(info=*pw*)(comment=*pass*)(comment=*pw*)))**, from **10.100.1.61** (WKS-QB-061), as **QUANTUMBANK\\n.frei**, at 09:12:41 UTC. It visited 474 entries and returned **16**. Twenty-one seconds earlier the same client asked for `(adminCount=1)` users: first the targets, then the notes.",
      debrief: "The DC rewrote `objectCategory=person` as the Person class's DN and put spaces around every term: that is how 1644 always renders a filter, so detections should match on the attribute and value (`description=*pass*`), not on the exact string the client typed. The search itself is an ordinary LDAP read by an ordinary user: no failed logon, no exploit, nothing an EDR would flag. Only the DC saw it, and only because search logging happened to be on.",
    },
    {
      kind: "fields", id: "why", xp: 30,
      prompt: "Why did DC01 log this search at all? Read IR's `reg query` output for NTDS. Which **criterion** did the search meet, what is the **Inefficient Search Results Threshold** in decimal, and which **Diagnostics value** turns 1644 on?",
      fields: [
        {
          id: "criterion", label: "The criterion it met", format: "choice", options: WHY, accept: [WHY[0]],
          coach: "Compare Visited and Returned with the two thresholds in NTDS\\Parameters. A threshold that is not in the registry is at its default.",
          traps: [
            { value: WHY[1], say: "The Expensive threshold here is 0x7d0, which is 2000 in decimal. The search visited 474 entries, far fewer." },
            { value: WHY[2], say: "Search Time Threshold (msecs) is not set, so it is at its default of 30000 ms; this search took about a tenth of a second." },
            { value: WHY[3], say: "Field Engineering at 5 is required, but the thresholds still decide which searches are written. The identity import's full read at 01:00 returns nearly everything it visits, so it is not inefficient, and no 1644 exists for it." },
          ],
        },
        {
          id: "threshold", label: "Inefficient Search Results Threshold (decimal)", format: "int", accept: ["100"],
          coach: "reg query prints a REG_DWORD in hexadecimal.",
          traps: [
            { value: "64", say: "0x64 is hexadecimal. Convert it: 6 x 16 + 4." },
            { value: "1000", say: "1000 is the default. This DC has its own value in NTDS\\Parameters." },
            { value: "2000", say: "2000 (0x7d0) is the Expensive threshold." },
          ],
        },
        {
          id: "value", label: "The Diagnostics value that turns 1644 on", format: "text", accept: ["15 Field Engineering", "re:^(15\\s*)?field\\s*engineering$"],
          coach: "Under NTDS\\Diagnostics, one of the numbered categories is not 0.",
          traps: [{ value: "16 LDAP Interface Events", say: "LDAP Interface Events (16) is for bind and signing diagnostics such as 2889. Searches are under another category." }],
        },
      ],
      hint: "A search is inefficient when it visits more entries than the inefficient threshold and returns less than 10% of them. It is expensive when it visits more than the expensive threshold.",
      where: "`cat SRV-QB-DC01/ntds-registry.txt`: the Diagnostics key first, then Parameters. 474 visited, 16 returned.",
      try: ["cat SRV-QB-DC01/ntds-registry.txt", "grep -E 'Field|Threshold' SRV-QB-DC01/ntds-registry.txt"],
      worked: "```\n$ grep -E 'Field|Threshold' SRV-QB-DC01/ntds-registry.txt\n    15 Field Engineering    REG_DWORD    0x5\n    Expensive Search Results Threshold    REG_DWORD    0x7d0\n    Inefficient Search Results Threshold    REG_DWORD    0x64\n```\n**15 Field Engineering** = 5 makes the DC write 1644. The Inefficient threshold is 0x64 = **100**: the search visited 474 (more than 100) and returned 16 (3.4%, under 10%), so it was **inefficient**. Expensive is 0x7d0 = 2000, and 474 is below it. With the defaults (1000 and 10000) this search would never have been logged in a domain of this size.",
      debrief: "The bank saw this sweep by accident: a performance change nobody rolled back. A leading wildcard (`*pass*`) cannot use an index, so these searches are inefficient by nature, but in a small domain they stay under the default thresholds. If you want 1644 as a detection, set the thresholds on purpose, size the Directory Service log for the volume (it wraps fast), and forward the events; a log nobody collects is not a control.",
    },
  ],
};

// ─── M2. The decoy ────────────────────────────────────────────────────────────

const RIGHTS = ["Read Property (AccessMask 0x10, %%7684)", "Control Access (0x100, %%7688)", "Write Property (0x20, %%7685)", "List Contents (0x4, %%7682)"];

export const DIRECTORY_NOTES_M2: MissionTask = {
  type: "mission",
  id: "directory-notes-m2",
  heading: "The Decoy That Fired",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The AD team planted a decoy in September: an account with a believable fake password in its description and a SACL that audits reads of it,\" Lena says. \"The SIEM does not collect 4662 yet, so nothing alerted on the read. I want proof from the DC's own log of which object the SACL is on, who read it today, and what happened next.\"",
  objective: "Tie the 4662 events to the decoy account by its objectGUID, separate the attack's read from the nightly one, then follow the fake password to the failures it caused.",
  steps: [
    {
      kind: "fields", id: "decoy", xp: 45,
      prompt: "DC01's Security log holds 4662 events for one object. Which **account** is that object (sAMAccountName)? Which account **read it today during the sweep**, and at what **time (UTC)**? Which **right** does the audit record?",
      fields: [
        {
          id: "object", label: "The decoy account (sAMAccountName)", format: "account", accept: ["svc_bkpadmin"],
          coach: "4662's ObjectName is %{the object's GUID}. Search the snapshot for that objectGUID: the filter takes the 16 bytes, escaped, with the first three groups in reverse byte order.",
          traps: [
            { value: "svc_finrecon", say: "svc_finrecon has no SACL: no 4662 names its GUID. Compare the GUID in ObjectName with svc_finrecon's objectGUID." },
            { value: "n.frei", say: "n.frei is the SubjectUserName: the account that did the reading. ObjectName is the object that was read." },
          ],
        },
        {
          id: "reader", label: "Who read it during the sweep", format: "account", accept: ["n.frei"],
          traps: [{ value: "svc_idsync", say: "svc_idsync reads every user at 01:00 each night: the identity-governance import. It reads the decoy too, which is why a decoy's alert must exclude known readers by account and time." }],
          coach: "SubjectUserName of the 4662 written during the sweep.",
        },
        {
          id: "time", label: "Time of that read (UTC)", format: "utc", placeholder: "hh:mm", accept: ["09:12"], tolerance: 0,
          coach: "TimeCreated of the 4662 that is not at 01:00.",
          traps: [
            { value: "10:12", say: "10:12 is Zurich time (UTC+1). TimeCreated is UTC." },
            { value: "01:00", say: "01:00 is the nightly import (svc_idsync), on both days." },
          ],
        },
        {
          id: "right", label: "The right the audit recorded", format: "choice", options: RIGHTS, accept: [RIGHTS[0]],
          coach: "AccessMask and AccessList in the 4662.",
          traps: [{ value: RIGHTS[1], say: "Control Access (0x100) is what a DCSync's replication rights show. This event is a property read." }],
        },
      ],
      hint: "The GUID string a-b-c-d-e becomes bytes in this order: the 4 bytes of a reversed, the 2 of b reversed, the 2 of c reversed, then d and e as written. Escape each byte as \\xx in the filter.",
      where: `\`chainsaw search -q -t 'Event.System.EventID: =4662' ${DC}/Security.evtx\`, then \`${LS} '(objectGUID=\\xx\\xx...)' sAMAccountName description\`. Or go the other way: \`${LS} '(sAMAccountName=...)' objectGUID\` and decode the base64 with \`base64 -d | xxd\`.`,
      try: [`chainsaw search -q -t 'Event.System.EventID: =4662' ${DC}/Security.evtx | grep -E 'SystemTime|SubjectUserName|ObjectName|AccessMask'`],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4662' " + DC + "/Security.evtx | grep -E 'SystemTime|SubjectUserName|ObjectName'\n    ObjectName: \"%{b7f717a3-ee94-4c87-be50-cc2e983c1faf}\"\n    SubjectUserName: svc_idsync\n      SystemTime: \"2026-11-23T01:00:13.153341Z\"\n    ...\n    SubjectUserName: n.frei\n      SystemTime: \"2026-11-24T09:12:41.790213Z\"\n$ " + LS + " '(objectGUID=" + DN.decoyGuidEscaped + ")' sAMAccountName description\ndn: CN=svc_bkpadmin,OU=Service Accounts,OU=QuantumBank,DC=corp,DC=quantumbank,DC=ch\ndescription: Backup Exec admin (legacy DR). pw: Bkp#Adm1n2019 - do not change, used by DR scripts\nsAMAccountName: svc_bkpadmin\n```\nThe SACL is on **svc_bkpadmin**. **n.frei** read it at **09:12** UTC (09:12:41, the sweep's second), with **Read Property** (0x10) on description (schemaIDGUID bf967950-...); svc_idsync reads it every night at 01:00. The 4662's SubjectLogonId 0x7c20d55 is the 4624 type 3 from 10.100.1.61 a moment earlier: the same client as the 1644.",
      debrief: "Two independent records agree: 1644 says n.frei's session searched for password words, 4662 says the same session read the decoy's description in the same second. A decoy is cheap and precise, but only if its event reaches someone and its known readers (identity sync, backup, inventory tools) are excluded by account and schedule rather than by switching the audit off.",
    },
    {
      kind: "fields", id: "tried", xp: 35,
      prompt: "The decoy's fake password was then tried. On which **host** were the failed logons written (4625), how many **attempts** were there, and what is the 4625 **SubStatus**?",
      fields: [
        {
          id: "host", label: "Host that logged the 4625s", format: "host", accept: ["SRV-QB-FS01", "SRV-QB-FS01.corp.quantumbank.ch"],
          coach: "Search every collected log for svc_bkpadmin. The DC records the Kerberos side (4771) and the NTLM check (4776); the 4625 is on the server the client tried to reach.",
          traps: [{ value: "SRV-QB-DC01", say: "DC01 has 4771 (Kerberos pre-authentication failed) and 4776 (NTLM validation failed) for svc_bkpadmin. The 4625 itself is on the target server." }],
        },
        { id: "count", label: "Failed attempts", format: "int", accept: ["2"], coach: "Count the 4625s for svc_bkpadmin, and check the 4648s on the workstation agree." },
        {
          id: "substatus", label: "4625 SubStatus", format: "text", accept: ["0xc000006a", "0xC000006A"],
          coach: "Status is the general reason; SubStatus is the specific one.",
          traps: [
            { value: "0xc000006d", say: "0xC000006D is Status: \"the user name or authentication information is incorrect\", the umbrella code. SubStatus narrows it." },
            { value: "0x18", say: "0x18 is the Kerberos failure code in DC01's 4771 (KDC_ERR_PREAUTH_FAILED: bad password). The 4625's SubStatus is an NTSTATUS code." },
          ],
        },
      ],
      hint: "A domain logon with explicit credentials tries Kerberos first (a failed pre-authentication is 4771 on the DC), then NTLM (4776 on the DC, 4625 on the target).",
      where: "`chainsaw search -q -i svc_bkpadmin .` searches every log under the case folder. Then read the 4625s: `chainsaw search -q -t 'Event.System.EventID: =4625' SRV-QB-FS01/`.",
      try: ["chainsaw search -q -i svc_bkpadmin . | grep -E 'EventID|SystemTime|Computer'"],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4625' SRV-QB-FS01/ | grep -E 'SystemTime|TargetUserName|WorkstationName|SubStatus'\n    SubStatus: \"0xc000006a\"\n    TargetUserName: svc_bkpadmin\n    WorkstationName: WKS-QB-061\n      SystemTime: \"2026-11-24T09:14:05.552658Z\"\n    SubStatus: \"0xc000006a\"\n    TargetUserName: svc_bkpadmin\n    WorkstationName: WKS-QB-061\n      SystemTime: \"2026-11-24T09:14:32.911240Z\"\n```\n**SRV-QB-FS01**, **2** attempts at 09:14:05 and 09:14:32, SubStatus **0xC000006A** (wrong password), LogonType 3 over NTLM from WKS-QB-061. Each is matched by a 4648 on the workstation, a 4771 (0x18) and a 4776 (0xC000006A) on DC01. The e.steiner failures on the same server come from her phone (IPHONE-ESTEINER, Wi-Fi) with an old password, all week.",
      debrief: "The decoy worked twice: its description was read, and its fake password was tried, which turns \"someone read the directory\" into \"someone is using what they read\". That is the pattern to alert on: any authentication attempt for a decoy account, from anywhere, is hostile.",
    },
  ],
};

// ─── M3. Every secret ─────────────────────────────────────────────────────────

const WHY_GREP = [
  "The value has a non-ASCII character (ä), so the export holds it base64-encoded (info::)",
  "ldapsearch exports skip the info attribute unless it is requested",
  "The export file is wrapped at 78 columns, which breaks the word",
  "The account is disabled, so the export leaves its notes out",
];

export const DIRECTORY_NOTES_M3: MissionTask = {
  type: "mission",
  id: "directory-notes-m3",
  heading: "Every Note With a Secret",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Assume the attacker has everything that search returned,\" Lena says. \"But I don't want their list, I want ours: every account whose description, info or comment holds a password, including the ones their filter missed. This is a Swiss bank; people write notes in German and French too.\"",
  objective: "Search the snapshot yourself for secrets in description, info and comment, keep only real accounts with a real password written down, and name the one the attacker's filter did not return.",
  steps: [
    {
      kind: "fields", id: "secrets", xp: 50,
      prompt: "List every **real account** whose description, info or comment contains a **password** (sAMAccountNames, comma separated). Leave out the decoy and notes that only mention passwords.",
      fields: [
        {
          id: "accounts", label: "Accounts with a password in an attribute", format: "set", item: "account", accept: ["svc_finrecon", "svc_scan2folder", "kiosk.lobby02", "t.marti"],
          coach: "Search info and comment for anything at all (few accounts use them), and description for password words in English, German and French. Decode every `::` value. Then read each hit: is there a secret, or only the word?",
          traps: [
            { value: "svc_bkpadmin", say: "svc_bkpadmin is the decoy: its \"pw:\" is fake, planted on purpose. Keep it, do not clean it.", item: true },
            { value: "svc-sql", say: "svc-sql's note says where its password lives (a CyberArk safe). That is a pointer, not a secret.", item: true },
            { value: "svc_swiftgw", say: "\"Password never expires\" is a policy exception, not a password.", item: true },
            { value: "l.wyss", say: "\"Passport\" contains the letters pass. No secret.", item: true },
            { value: "j.wyss", say: "\"Compass\" contains the letters pass. No secret.", item: true },
            { value: "t.dubois", say: "\"Bypass approver\" contains the letters pass. No secret.", item: true },
            { value: "s.okafor", say: "\"Upwork\" contains the letters pw. No secret.", item: true },
            { value: "f.zbinden", say: "Decode it: \"Mot de passe oublié: always via SSPR, never by phone\" is guidance, not a password.", item: true },
            { value: "r.widmer", say: "\"pwd reset 2026-09-02\" records that a reset happened; no password is written.", item: true },
            { value: "kiosk.lobby01", say: "kiosk.lobby01's note says no password is needed (Intune autologon). Its twin is a different story.", item: true },
            { value: "m.rossi", say: "\"Resets passwords\" describes the person's job.", item: true },
            { value: "svc_crmsync", say: "\"Password rotation: CyberArk CPM\" names who rotates it, not what it is.", item: true },
          ],
        },
      ],
      hint: "ldapsearch prints a value that is not plain ASCII as `attr:: base64`. A grep for a word inside it finds nothing; decode with `echo '...' | base64 -d`.",
      where: `\`${LS} '(|(info=*)(comment=*))' sAMAccountName info comment\` lists every note in those two attributes. For description, try \`${LS} '(|(description=*pass*)(description=*pw*)(description=*kennw*)(description=*passw*)(description=*mot de passe*))' sAMAccountName description\`.`,
      try: [`${LS} '(|(info=*)(comment=*))' sAMAccountName info comment | grep -v '^#'`, `${LS} '(description=*pw*)' sAMAccountName description`],
      worked: "```\n$ " + LS + " '(|(description=*pass*)(description=*pw*)(info=*)(comment=*))' sAMAccountName description info comment\n...\ndescription: Finance recon jobs (SQL01 Agent, FS01 Recon$). temp pw Recon!Oct2\n 026qb INC-77410\ncomment: MFP scan-to-folder account (printer fleet). pwd=Sc4nToF0lder!\ninfo:: QXV0b2xvZ29uIExvYmJ5LUtpb3NrIDIuIEtlbm53b3J0OiBMb2JieS1LaW9zay03NyAodml\n lcnRlbGrDpGhybGljaCB3ZWNoc2Vsbik=\ndescription: Contractor, core banking migration. Initial pw Welcome2026!Qb, ch\n ange at first logon\n$ echo 'QXV0b2xvZ29uIExvYmJ5LUtpb3NrIDIuIEtlbm53b3J0OiBMb2JieS1LaW9zay03NyAodmllcnRlbGrDpGhybGljaCB3ZWNoc2Vsbik=' | base64 -d\nAutologon Lobby-Kiosk 2. Kennwort: Lobby-Kiosk-77 (vierteljährlich wechseln)\n```\nFour real accounts: **svc_finrecon** (description), **svc_scan2folder** (comment), **kiosk.lobby02** (info, German, base64 in the output) and **t.marti** (description). svc_bkpadmin is the decoy; the other hits only contain the letters (Passport, Compass, Bypass, Upwork) or talk about passwords without one.",
      debrief: "Three attributes, three languages, two encodings: a single `*pass*` filter is not an audit. Note also that the line folding splits values (`Recon!Oct2` / `026qb`): add `-o ldif_wrap=no` before you copy anything. t.marti has changed her initial password since (pwdLastSet is the day after the note), but the note still teaches an attacker the bank's pattern for initial passwords.",
    },
    {
      kind: "fields", id: "missed", xp: 35,
      prompt: "One of those secrets was **not** in the attacker's 16 results. Which **account**, which **attribute**, which **word** gave it away, and why does a grep for that word on the LDIF export find **nothing**?",
      fields: [
        { id: "account", label: "Account the sweep missed", format: "account", accept: ["kiosk.lobby02"], coach: "Run the attacker's own filter against the snapshot and compare with your list." },
        { id: "attr", label: "Attribute", format: "text", accept: ["info"], traps: [{ value: "description", say: "Its description is \"Lobby kiosk, Altstetten reception\". The secret is in another attribute." }] },
        { id: "word", label: "The password word in the note", format: "text", accept: ["Kennwort"], coach: "Decode the value." },
        {
          id: "why", label: "Why grep on the export misses it", format: "choice", options: WHY_GREP, accept: [WHY_GREP[0]],
          traps: [{ value: WHY_GREP[2], say: "The export was written with -o ldif_wrap=no: no line is folded. Look at how the value is stored (two colons)." }],
        },
      ],
      hint: "The attacker's filter tests *pass* and *pw*. A German note uses another word.",
      where: `\`${LS} '${DN.sweep}' sAMAccountName\` gives the attacker's 16; \`grep -c '^info::' ldap/corp.quantumbank.ch_20261124.ldif\` shows how many info values are encoded.`,
      try: [`${LS} '${DN.sweep}' sAMAccountName`, "grep -c '^info::' ldap/corp.quantumbank.ch_20261124.ldif"],
      worked: "```\n$ grep -ci kennwort ldap/corp.quantumbank.ch_20261124.ldif\n0\n$ " + LS + " '(info=*kennwort*)' sAMAccountName info\ndn: CN=kiosk.lobby02,OU=Shared and Kiosk,OU=QuantumBank,DC=corp,DC=quantumbank\n ,DC=ch\ninfo:: QXV0b2xvZ29uIExvYmJ5LUtpb3NrIDIuIEtlbm53b3J0OiBMb2JieS1LaW9zay03NyAodml\n lcnRlbGrDpGhybGljaCB3ZWNoc2Vsbik=\nsAMAccountName: kiosk.lobby02\n```\n**kiosk.lobby02**, in **info**, behind the word **Kennwort**. The value contains \"ä\" (vierteljährlich), so LDIF must store it as base64 (`info::`): the server matched the decoded text, the file holds only the encoding.",
      debrief: "The attacker missed one, but do not count on luck: the next tool will search for Kennwort and mot de passe. The practical lesson is about your own audit: search on the server (LDAP filters match the decoded value), and when you must read an export, decode every `::` line first.",
    },
  ],
};

// ─── M4. The account that worked ──────────────────────────────────────────────

const HOW_SQL = ["WinRM (PowerShell remoting, HTTP SPN)", "SMB to the admin share", "A direct SQL connection on TCP 1433", "RDP"];

export const DIRECTORY_NOTES_M4: MissionTask = {
  type: "mission",
  id: "directory-notes-m4",
  heading: "The Password That Worked",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The decoy failed, so they tried the next one on their list,\" Lena says. \"Some of our service accounts log on to FS01 and SQL01 every night by design, so an account name on a server proves nothing. I need what is not normal: which account, from where, when it started, and everything it touched.\"",
  objective: "Prove the service account was used from the workstation, fix the first use in UTC, and list where it logged on, with which logon type and how.",
  steps: [
    {
      kind: "fields", id: "first", xp: 40,
      prompt: "Which **service account** was used from WKS-QB-061, when (**UTC**) was its **first successful use**, and which **process** on the workstation supplied the credentials?",
      fields: [
        {
          id: "account", label: "The service account", format: "account", accept: ["svc_finrecon"],
          traps: [{ value: "svc_bkpadmin", say: "svc_bkpadmin only failed (two 4625s). Another account then succeeded." }],
          coach: "4648 on the workstation names the account whose credentials were used.",
        },
        {
          id: "time", label: "First successful use (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-24 09:16"], tolerance: 0,
          coach: "The 4624 on the server, the 4768 and 4769 on DC01 and the 4648 on the workstation fall in the same second.",
          traps: [
            { value: "2026-11-24 10:16", say: "10:16 is Zurich time. Answer in UTC." },
            { value: "10:16", say: "10:16 is Zurich time. Answer in UTC." },
            { value: "2026-11-24 02:05", say: "02:05 is the nightly reconciliation, from SQL01 (10.100.0.31), every night." },
            { value: "02:05", say: "02:05 is the nightly reconciliation, from SQL01 (10.100.0.31), every night." },
            { value: "2026-11-24 09:14", say: "09:14 is the decoy's two failures." },
            { value: "09:14", say: "09:14 is the decoy's two failures." },
            { value: "2026-11-24 09:12", say: "09:12 is the sweep: the password was read then, used later." },
          ],
        },
        {
          id: "process", label: "Process that supplied the credentials", format: "text", accept: ["powershell.exe", "re:^c:\\\\windows\\\\system32\\\\windowspowershell\\\\v1\\.0\\\\powershell\\.exe$"],
          coach: "ProcessName in the workstation's 4648.",
        },
      ],
      hint: "Filter by source, not by account: a service account logging on from SQL01 (10.100.0.31) at night is a job; the same account from the workstation's address is not.",
      where: "`chainsaw search -q -i svc_finrecon SRV-QB-FS01/ SRV-QB-SQL01/ | grep -E 'SystemTime|EventID|IpAddress|LogonType'` and `chainsaw search -q -t 'Event.System.EventID: =4648' WKS-QB-061/`.",
      try: ["chainsaw search -q -i svc_finrecon SRV-QB-FS01/ SRV-QB-SQL01/ | grep -E 'SystemTime|EventID|IpAddress|LogonType'"],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4648' WKS-QB-061/ | grep -E 'SystemTime|TargetUserName|TargetServerName|ProcessName' | tail -8\n    ProcessName: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n    TargetServerName: SRV-QB-FS01\n    TargetUserName: svc_finrecon\n      SystemTime: \"2026-11-24T09:16:32.115285Z\"\n```\n**svc_finrecon**, first used at **09:16 UTC** (4648 at 09:16:32.115, DC01's 4768 and 4769 at .145 and .175, FS01's 4624 at .210), through **powershell.exe** in n.frei's logon (SubjectLogonId 0x2f41a7c). PowerShell's 4104 shows the line itself: a PSCredential built from the password in the description, then New-PSDrive to \\\\SRV-QB-FS01\\Recon$.",
      debrief: "Four logs, four hosts, one second: the workstation says who supplied the credential (4648), the DC says who asked for tickets and from where (4768, 4769), the server says who logged on (4624). The account's name alone proves nothing for a service account with a nightly job; the source address and the time are the evidence.",
    },
    {
      kind: "fields", id: "where", xp: 45,
      prompt: "Where did svc_finrecon **log on** from the workstation (host names), with which **logon type**, which **share** did it open on the file server, and how did it reach **SQL01**?",
      fields: [
        {
          id: "hosts", label: "Hosts it logged on to (short names, comma separated)", format: "set", item: "host", accept: ["SRV-QB-FS01", "SRV-QB-SQL01"],
          coach: "Every 4624 for svc_finrecon with IpAddress 10.100.1.61, on any server whose log you have.",
          traps: [
            { value: "WKS-QB-061", say: "The workstation is where the credential was used from (4648), not where the account logged on.", item: true },
            { value: "SRV-QB-DC01", say: "DC01 issued its tickets (4768, 4769). The account did not log on to the DC.", item: true },
          ],
        },
        {
          id: "type", label: "Logon type", format: "int", accept: ["3"],
          traps: [
            { value: "4", say: "Type 4 (batch) is the nightly job on SQL01 at 02:00, started by the scheduler on SQL01 itself." },
            { value: "9", say: "Type 9 (NewCredentials) is runas /netonly on the source machine. These logons are on the servers." },
            { value: "10", say: "Type 10 is RDP. No 4624 for svc_finrecon has it." },
          ],
          coach: "LogonType in those 4624s.",
        },
        { id: "share", label: "Share it opened on FS01", format: "text", accept: ["Recon$", "\\\\*\\Recon$", "re:^(\\\\\\\\(\\*|srv-qb-fs01)\\\\)?recon\\$$"], coach: "5140 on FS01 with the same SubjectLogonId as the 4624." },
        {
          id: "how", label: "How it reached SQL01", format: "choice", options: HOW_SQL, accept: [HOW_SQL[0]],
          coach: "The workstation's 4648 for SQL01 has a TargetInfo, and PowerShell's 4104 shows the command.",
          traps: [{ value: HOW_SQL[2], say: "A SQL connection would show the MSSQLSvc service and its port. Read TargetInfo in the 4648 and the 4104 at 09:19." }],
        },
      ],
      hint: "4624 LogonType 3 is a network logon: SMB, WinRM, LDAP and SQL with Windows authentication all produce it.",
      where: "`chainsaw search -q -t 'Event.System.EventID: =4624' -t 'Event.EventData.IpAddress: 10.100.1.61' SRV-QB-FS01/ SRV-QB-SQL01/`; `chainsaw search -q -t 'Event.System.EventID: =5140' SRV-QB-FS01/ | grep -B8 svc_finrecon`; `chainsaw search -q -t 'Event.System.EventID: =4104' WKS-QB-061/`.",
      try: ["chainsaw search -q -t 'Event.System.EventID: =4624' -t 'Event.EventData.IpAddress: 10.100.1.61' SRV-QB-FS01/ SRV-QB-SQL01/ | grep -E 'Computer|TargetUserName|LogonType|SystemTime'"],
      worked: "```\n$ chainsaw search -q -t 'Event.System.EventID: =4624' -t 'Event.EventData.IpAddress: 10.100.1.61' SRV-QB-FS01/ SRV-QB-SQL01/ | grep -E 'Computer|TargetUserName|LogonType'\n    Computer: SRV-QB-FS01.corp.quantumbank.ch\n    LogonType: 3\n    TargetUserName: svc_finrecon\n    Computer: SRV-QB-SQL01.corp.quantumbank.ch\n    LogonType: 3\n    TargetUserName: svc_finrecon\n```\n**SRV-QB-FS01** and **SRV-QB-SQL01**, LogonType **3** (network, Kerberos), the **Recon$** share on FS01 (5140), and SQL01 over **WinRM**: the 4648 names TargetInfo HTTP/SRV-QB-SQL01, and the 4104 at 09:19:46 is Invoke-Command running sqlcmd on SQL01 against FinRecon's open breaks.",
      debrief: "A network logon from a workstation into a file server and a SQL server, with an account whose only normal logons are batch at 02:00 and SMB from SQL01: that baseline is what makes the abuse visible. Write it down as a detection: service accounts logging on from workstation subnets.",
    },
  ],
};

// ─── M5. ATT&CK, remediation, the finding ─────────────────────────────────────

const FIRST_FIX = [
  "Reset svc_finrecon's password, update the job that uses it, then clear the description",
  "Clear the description: the password was only ever inside AD",
  "Disable the decoy svc_bkpadmin, since its password was tried",
  "Delete svc_finrecon and create a new account",
];
const DECOY = [
  "Keep it unchanged, and send its 4662, 4771, 4776 and 4625 events to the SIEM as alerts (excluding svc_idsync's 01:00 import)",
  "Delete it, because the attacker knows about it now",
  "Reset its password, because the password in its description was exposed",
  "Remove its SACL, because it fires every night",
];
const AUDIT = [
  "A scheduled LDAP search of description, info and comment for password words in English, German and French, run by a dedicated read account, results to the identity team",
  "A one-off ldapsearch now, since the four accounts are cleaned",
  "Enable 1644 on every DC with the thresholds at 1, permanently",
  "Mark description as a confidential attribute",
];

export const DIRECTORY_NOTES_M5: MissionTask = {
  type: "mission",
  id: "directory-notes-m5",
  heading: "Close It and Write It Up",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Last part,\" Lena says. \"ATT&CK for the review, the fixes in the right order, and the finding. The CISO's first question will be: are there more passwords in the directory, and how will we know next time?\"",
  objective: "Map the behaviors to ATT&CK v19, choose the remediation, and write the finding.",
  steps: [
    {
      kind: "fields", id: "attack", xp: 35,
      prompt: "Map the case to MITRE ATT&CK (v19): the technique or sub-technique ID for each behavior.",
      fields: [
        {
          id: "sweep", label: "The adminCount and password searches of domain users", format: "text", placeholder: "Txxxx.xxx", accept: ["T1087.002"],
          traps: [
            { value: "T1087.001", say: "T1087.001 is local accounts. These are domain accounts, read over LDAP." },
            { value: "T1087", say: "T1087 is the parent (Account Discovery). Name the domain sub-technique." },
            { value: "T1069.002", say: "T1069.002 is discovering domain groups. The searches list user accounts." },
          ],
          coach: "Account Discovery has a sub-technique per kind of account.",
        },
        {
          id: "secret", label: "Taking a password from a directory attribute", format: "text", placeholder: "Txxxx(.xxx)", accept: ["T1552"],
          traps: [
            { value: "T1552.001", say: "T1552.001 is Credentials In Files. A directory attribute is not a file, and ATT&CK v19 has no sub-technique for it: map the parent, Unsecured Credentials." },
            { value: "T1552.006", say: "T1552.006 is Group Policy Preferences (cpassword in SYSVOL). Different store." },
            { value: "T1555", say: "T1555 is Credentials from Password Stores (browsers, vaults). A plain-text note is unsecured, not stored by a password manager." },
          ],
          coach: "Unsecured Credentials. Check whether any of its sub-techniques fits a directory attribute.",
        },
        {
          id: "valid", label: "Logging on with svc_finrecon", format: "text", placeholder: "Txxxx.xxx", accept: ["T1078.002"],
          traps: [
            { value: "T1078.003", say: "T1078.003 is local accounts. svc_finrecon is a domain account." },
            { value: "T1078", say: "T1078 is the parent (Valid Accounts). Name the domain sub-technique." },
          ],
          coach: "Valid Accounts has a domain-account sub-technique.",
        },
        {
          id: "winrm", label: "Running sqlcmd on SQL01 through Invoke-Command", format: "text", placeholder: "Txxxx.xxx", accept: ["T1021.006"],
          traps: [{ value: "T1021.002", say: "T1021.002 is SMB, which fits the Recon$ share. SQL01 was reached over WinRM." }],
          coach: "Remote Services has a sub-technique for Windows Remote Management.",
        },
      ],
      hint: "One ID per behavior. ATT&CK has no sub-technique for passwords in directory attributes.",
      where: "In the ATT&CK library, open each candidate technique and read its sub-techniques: what kind of account was listed, where the password was stored, what kind of account logged on, which remote service ran the command.",
      worked: "Sweep **T1087.002**; password from the description **T1552** (the parent: no v19 sub-technique covers directory attributes); svc_finrecon's logons **T1078.002**; Invoke-Command to SQL01 **T1021.006**. The Recon$ mapping adds T1021.002, and the file listing T1083.",
      debrief: "T1552 without a sub-technique is not a sloppy mapping: it is the honest one. Writing T1552.001 because \"it is a text\" would send the reviewer to file-share scanning and miss the directory.",
    },
    {
      kind: "fields", id: "fix", xp: 35,
      prompt: "Choose the remediation: what comes **first** for svc_finrecon, what to do with the **decoy**, and how the bank will **know next time**.",
      fields: [
        {
          id: "first", label: "First for svc_finrecon", format: "choice", options: FIRST_FIX, accept: [FIRST_FIX[0]],
          traps: [
            { value: FIRST_FIX[1], say: "Every authenticated user could read that description, and one already used it. Clearing it without a reset leaves a valid, known password." },
            { value: FIRST_FIX[3], say: "Deleting breaks the nightly reconciliation and loses the account's history. Reset, fix the job, then move it to a gMSA." },
          ],
        },
        {
          id: "decoy", label: "The decoy svc_bkpadmin", format: "choice", options: DECOY, accept: [DECOY[0]],
          traps: [
            { value: DECOY[1], say: "It just caught an intrusion. Its value is that it is read and tried; wire its events into alerting instead." },
            { value: DECOY[2], say: "Its description password is fake by design; it never was the real one." },
            { value: DECOY[3], say: "Exclude the known reader (svc_idsync at 01:00) in the alert; the SACL itself is the sensor." },
          ],
        },
        {
          id: "audit", label: "How to know next time", format: "choice", options: AUDIT, accept: [AUDIT[0]],
          traps: [
            { value: AUDIT[1], say: "Helpdesk habits come back. A one-off search fixes today, not next month." },
            { value: AUDIT[3], say: "description cannot be made confidential (it is a base schema attribute). And hiding the note does not remove the secret." },
          ],
        },
      ],
      hint: "Contain the exposure (passwords that are known), keep the sensors that worked, and make the search a routine.",
      where: "Four accounts have real passwords in attributes; one decoy did its job; 1644 was on by accident.",
      worked: "Reset svc_finrecon (and update the SQL01 job), then clear the note; same for svc_scan2folder (and the printers) and kiosk.lobby02; confirm t.marti's password was changed (pwdLastSet) and clear her note. Keep the decoy and forward its events. Schedule the audit search weekly, in three languages, across description, info and comment.",
      debrief: "Order matters: reset before you clean. A cleaned description with an unchanged password only removes the evidence of the exposure.",
    },
    {
      kind: "report", id: "finding", xp: 45,
      prompt: "The finding for the incident review, one slot at a time. Short sentences; every claim from the evidence you read.",
      slots: [
        {
          id: "what", label: "What happened", maxWords: 60, placeholder: "Verdict, who, what was read",
          checks: [
            { label: "States the verdict (true positive)", anyOf: ["true positive"] },
            { label: "Names the session's account or workstation", anyOf: ["n.frei", "WKS-QB-061", "10.100.1.61"] },
            { label: "Says passwords were read from directory attributes", anyOf: ["description", "attribute", "ldap"] },
          ],
          forbidden: [{ pattern: "re:(?<!not a )\\bfalse positive\\b", say: "A sweep for password words, a decoy read and tried, and a service account used from a workstation: nothing supports a false positive." }],
        },
        {
          id: "how", label: "How it was found in the evidence", maxWords: 60, placeholder: "Which events show the search and the read",
          checks: [
            { label: "Cites event 1644", anyOf: ["1644"] },
            { label: "Cites the decoy's 4662", anyOf: ["4662"] },
            { label: "Names the decoy", anyOf: ["svc_bkpadmin", "decoy", "honey"] },
          ],
        },
        {
          id: "use", label: "What the password was used for", maxWords: 60, placeholder: "Account, time, hosts",
          checks: [
            { label: "Names svc_finrecon", anyOf: ["svc_finrecon"] },
            { label: "Gives the first use in UTC", anyOf: ["09:16"] },
            { label: "Names the servers", anyOf: ["FS01", "SQL01"] },
          ],
        },
        {
          id: "exposed", label: "What else is exposed", maxWords: 60, placeholder: "The other secrets in the directory",
          checks: [
            { label: "Names the other accounts with secrets", anyOf: ["svc_scan2folder", "kiosk.lobby02", "t.marti"] },
          ],
        },
        {
          id: "actions", label: "Recommended actions", maxWords: 80, placeholder: "Reset, clean, alert, audit",
          checks: [
            { label: "Resets or rotates the exposed passwords", anyOf: ["reset", "rotate", "change the password"] },
            { label: "Clears the attributes", anyOf: ["clear", "remove", "clean", "delete the"] },
            { label: "Alerts on the decoy or on 1644", anyOf: ["alert", "siem", "forward"] },
            { label: "Schedules a recurring audit search", anyOf: ["schedul", "weekly", "monthly", "recurring", "every week"] },
          ],
        },
      ],
      solution: {
        slots: {
          what: "True positive: a PowerShell session in n.frei's logon on WKS-QB-061 searched the directory for passwords in description, info and comment, and used one.",
          how: "SRV-QB-DC01's 1644 logged the filter from 10.100.1.61 at 09:12:41 UTC; the decoy svc_bkpadmin's SACL wrote 4662 for the same session; its fake password then failed twice on FS01 (4625, 4771).",
          use: "svc_finrecon's password, written in its description on 14 Oct, was used from WKS-QB-061 at 09:16 UTC: network logons to SRV-QB-FS01 (Recon$) and SRV-QB-SQL01 (WinRM, sqlcmd on FinRecon).",
          exposed: "Three more accounts hold passwords in attributes: svc_scan2folder (comment), kiosk.lobby02 (info, in German, missed by the attacker's filter) and t.marti (description).",
          actions: "Isolate WKS-QB-061 and reset n.frei; reset svc_finrecon, svc_scan2folder and kiosk.lobby02, then clear the notes; forward 4662 and decoy logon failures to the SIEM; schedule a weekly audit search; move svc_finrecon to a gMSA.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts, not for length.",
      where: "Everything is in your earlier answers: the filter and its client, the decoy's events, svc_finrecon's first use and servers, the four secrets.",
      worked: "What: True positive: n.frei's session on WKS-QB-061 searched AD for passwords in description, info and comment.\nHow: 1644 on DC01 at 09:12:41 UTC, 4662 on the decoy svc_bkpadmin, two 4625s on FS01.\nUse: svc_finrecon at 09:16 UTC to FS01 (Recon$) and SQL01 (WinRM).\nExposed: svc_scan2folder, kiosk.lobby02, t.marti.\nActions: reset, then clear the notes; alert on the decoy and 4662; schedule the audit search; gMSA for svc_finrecon.",
      debrief: "The finding names a process failure, not only an intrusion: a service desk that writes passwords into notes. The review's real action item is the reset procedure (passwords go to the requester through the PAM tool, never into AD), with the scheduled search as the check that it holds.",
    },
  ],
};

export const DIRECTORY_NOTES_MISSIONS = { m1: DIRECTORY_NOTES_M1, m2: DIRECTORY_NOTES_M2, m3: DIRECTORY_NOTES_M3, m4: DIRECTORY_NOTES_M4, m5: DIRECTORY_NOTES_M5 };

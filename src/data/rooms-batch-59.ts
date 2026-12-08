/**
 * Learning Rooms -- Batch 59
 *
 * Rooms in this batch:
 *  1. directory-notes -- Directory Notes: Passwords in Active Directory Attributes, From the Sweep to the Logon
 *
 * An Active Directory case on the analysis workstation (src/lib/machine): QuantumBank's directory
 * snapshot (image "directory-notes", src/lib/missions/machines/directoryNotes.ts), served over LDAP
 * to the workstation's ldapsearch, with the logs of a domain controller, a file server, a SQL
 * server and the clerk's workstation, read with chainsaw search and evtx_dump. The learner types
 * what the evidence shows; the server grades it (missions in src/lib/missions/rooms/directoryNotes.ts).
 *
 * LOG RULES: every event in the image is in its channel's native schema; readings use another
 * domain (lab.example, host DC-LAB1, client WS-17) and other names for their examples, never the case's.
 */
import { DIRECTORY_NOTES_M1, DIRECTORY_NOTES_M2, DIRECTORY_NOTES_M3, DIRECTORY_NOTES_M4, DIRECTORY_NOTES_M5 } from "@/lib/missions/rooms/directoryNotes";

export const roomsBatch59 = [
  {
    id: "directory-notes",
    title: "Directory Notes: Passwords in Active Directory Attributes, From the Sweep to the Logon",
    description: "Work an Active Directory case end to end: a phished clerk's session searched the directory for passwords people had typed into attributes, and one of them worked. Query a domain controller snapshot with ldapsearch and real LDAP filters, read the DC's own record of the search in event 1644, tie a decoy account's SACL (4662) to the same session, follow the stolen service-account password through 4648, Kerberos and 4624 to a file server and a SQL server, and find every other secret the directory still holds.",
    difficulty: "advanced" as const,
    category: "Incident Response",
    estimatedMinutes: 110,
    xp: 575,
    icon: "📇",
    prerequisites: ["ad-weak-spots", "quiet-installer"],
    tasks: [
      {
        type: "reading" as const,
        id: "directory-notes-r1",
        heading: "The Case Letter",
        content: `**What this room is.** An Active Directory investigation worked from a directory snapshot and the logs of four machines, on an analysis workstation, with ldapsearch, chainsaw and evtx_dump.
By the end you will be able to prove which LDAP search read passwords out of the directory, who sent it and from where, how a decoy account caught it, what the stolen password was used for, and which other passwords are still sitting in the directory.

**From:** Lena Brunner, IT Security Lead, QuantumBank Corp.
**To:** you
**Case:** IR-QB-2611-031

Good morning. We have a strange one, and it is ours.

**The alert.** Tuesday 24 November, 10:14 Zurich time: the SIEM rule for failed logons by accounts that have never logged on fired twice for **svc_bkpadmin** on our file server SRV-QB-FS01. The source was WKS-QB-061, the workstation of Nadia Frei, a payments clerk in Operations. Nadia does not know the account, and she says she opened a "remittance advice" attachment this morning that did nothing. Falcon has no detection on her machine.

**Why it worries me.** Nobody guesses a name like svc_bkpadmin. Somebody read it somewhere, and the obvious place is the directory, which every domain account can read.

**What we did.**
- 10:10 to 10:22 UTC: IR pulled the event logs of SRV-QB-DC01, SRV-QB-FS01, SRV-QB-SQL01 and WKS-QB-061 through Falcon RTR (KAPE, EventLogs target).
- 10:30 UTC: IR took an IFM copy of DC01's directory database and mounted it read-only. You can search it with ldapsearch from your workstation; IR also exported it to an LDIF file.
- WKS-QB-061 is isolated in Falcon. Nadia's account is not reset yet: we want to know what we are dealing with first.

**What I need from you, in this order.**
1. The search: its exact filter, the client and the account that sent it, and why the DC logged it at all.
2. The decoy: proof from the DC's log of which object fired, who read it, and what happened next.
3. Every account in our directory with a password in description, info or comment, not only the ones the attacker found.
4. Whether any of those passwords worked: which account, when, where and how.
5. ATT&CK, the fixes in the right order, and a finding for the incident review.

**The evidence** is mounted read-only at /cases/directory-notes. Start with README.txt. In short:
- SRV-QB-DC01: the Directory Service log (with event 1644) and the Security log, plus IR's \`reg query\` of the NTDS keys.
- SRV-QB-FS01 and SRV-QB-SQL01: Security logs.
- WKS-QB-061: Security and PowerShell/Operational.
- ldap/: the LDIF export. The snapshot itself answers ldapsearch; your ~/.ldaprc already points at it, and the bind password is in ~/.irpass.

**Time.** Event times are UTC. Zurich is UTC+1 in November, so our SIEM ticket and anything a person tells you is one hour ahead. Answer in UTC.

**Rules of the house.** The snapshot is read-only and so are the logs: work in /tmp. Do not try any password you find against a live system: the snapshot and the logs are all the proof you need.`,
      },
      {
        type: "reading" as const,
        id: "directory-notes-r2",
        heading: "Your Tools, Part 1: LDAP Filters and ldapsearch Against Active Directory",
        content: `**What this reading covers.** How Active Directory looks through LDAP (Lightweight Directory Access Protocol): names, scopes and the user attributes that matter in a credential case; the complete filter syntax of RFC 4515 with Active Directory's own additions; and ldapsearch, from its options to every line of its output, including the traps that hide values from you.
After it you will be able to write any filter this case needs, run it against a directory snapshot, read the result without misreading it, and turn binary values such as objectGUID and timestamps such as pwdLastSet into something you can compare. The examples use another domain, lab.example, and other names.

### The directory in one page

Every object in AD has a **distinguished name** (DN): its own **relative distinguished name** (RDN) followed by its parents', up to the domain. \`CN=Kai Wolf,OU=Sales,DC=lab,DC=example\` is a user in the Sales organizational unit (OU) of the domain lab.example. Think of a DN as a postal address written from the house to the country: the first part is the object, every part after it is one level up. CN is common name, OU organizational unit, DC domain component.

A search has four parts: a **base** (where to start, usually the domain's DN, the **naming context**), a **scope**, a **filter** and the **attributes** to return.

| Scope (ldapsearch -s) | Returns |
|---|---|
| base | the base object only (used to read one object, or the RootDSE with an empty base) |
| one | the base's direct children |
| sub (default) | the base and everything below it |
| children | everything below the base, not the base itself |

The user attributes a credential case turns on:

| Attribute | What it holds | How it looks |
|---|---|---|
| sAMAccountName | the logon name, the one used as DOMAIN\\name | text |
| userPrincipalName | the name@domain logon name | text |
| description | free text, the General tab in ADUC (Active Directory Users and Computers) | text, readable by every authenticated user in a default domain |
| info | the Notes box on the Telephones tab | text, same default |
| comment | an LDAP attribute with no box in ADUC, written by scripts and tools | text |
| userAccountControl | flags: 2 disabled, 512 normal account, 65536 password never expires (66048 = 512 + 65536) | integer |
| pwdLastSet, lastLogon, lastLogonTimestamp, badPasswordTime | moments, as Windows FILETIME | 18-digit integer |
| whenCreated, whenChanged | moments, as generalized time | \`20260314081522.0Z\` |
| adminCount | 1 if the account is, or once was, protected by AdminSDHolder | integer |
| objectGUID | the object's permanent identity, 16 bytes | binary |
| objectSid | the security identifier, binary on the wire | binary |
| objectCategory, objectClass | what the object is | DN, and a list of class names |

Two of these need translation every time:
- **FILETIME** counts 100-nanosecond intervals since 1 January 1601 UTC. Divide by 10,000,000, subtract 11,644,473,600, and you have Unix seconds: 133945632000000000 is 1750089600, which is 2025-06-16 16:00:00 UTC. lastLogon is kept per domain controller and not replicated; lastLogonTimestamp is replicated but only updated when it is more than about 9 to 14 days old. Never treat either as "the last logon" without saying which DC and which attribute.
- **objectGUID** is printed by Windows as \`4f9c2a1e-7b3d-4e8f-9a6c-1d2e3f4a5b6c\`, but stored as 16 bytes in which the first three groups are little-endian: \`1e 2a 9c 4f\`, \`3d 7b\`, \`8f 4e\`, then \`9a 6c 1d 2e 3f 4a 5b 6c\` as written. Security events name directory objects by this GUID string, so you will convert in both directions.

### Filters: the complete syntax (RFC 4515)

Every filter is in parentheses. The building blocks:

| Form | Meaning | Example |
|---|---|---|
| \`(attr=value)\` | equality | \`(sAMAccountName=k.wolf)\` |
| \`(attr=*)\` | presence: the attribute has any value | \`(info=*)\` |
| \`(attr=a*b*c)\` | substring: starts with a, contains b, ends with c; any part may be empty | \`(description=*pass*)\` |
| \`(attr>=value)\`, \`(attr<=value)\` | ordering (numbers, times) | \`(pwdLastSet<=133900000000000000)\` |
| \`(attr~=value)\` | approximate (AD treats it as equality) | \`(sn~=wolf)\` |
| \`(&(f1)(f2)...)\` | AND | \`(&(objectClass=user)(info=*))\` |
| \`(\\|(f1)(f2)...)\` | OR | \`(\\|(description=*pw*)(comment=*pw*))\` |
| \`(!(f))\` | NOT, exactly one filter inside | \`(!(adminCount=1))\` |
| \`(attr:rule:=value)\` | extensible match with a matching rule | below |

Characters with a meaning must be escaped as a backslash and two hex digits: \`*\` is \`\\2a\`, \`(\` is \`\\28\`, \`)\` is \`\\29\`, \`\\\` is \`\\5c\`, a NUL byte is \`\\00\`. The same escape writes any byte, which is how you search a binary attribute: the GUID above is \`(objectGUID=\\1e\\2a\\9c\\4f\\3d\\7b\\8f\\4e\\9a\\6c\\1d\\2e\\3f\\4a\\5b\\6c)\`.

Active Directory's additions:
- **objectCategory=person** is accepted as a short form: the DC expands it to the class's DN, \`CN=Person,CN=Schema,CN=Configuration,DC=...\`. objectCategory is single-valued and indexed; objectClass is multi-valued and a computer is also objectClass=user (computer is a subclass of user). \`(&(objectCategory=person)(objectClass=user))\` is the classic "user accounts, not computers, not contacts".
- **Bitwise matching rules** on integers: \`1.2.840.113556.1.4.803\` is AND (all bits set), \`1.2.840.113556.1.4.804\` is OR (any bit set). \`(userAccountControl:1.2.840.113556.1.4.803:=2)\` means disabled; wrap it in \`(!...)\` for enabled accounts.
- \`1.2.840.113556.1.4.1941\` (LDAP_MATCHING_RULE_IN_CHAIN) follows group nesting: \`(memberOf:1.2.840.113556.1.4.1941:=CN=Tier0,OU=Groups,DC=lab,DC=example)\`.
- **anr** (ambiguous name resolution) searches several naming attributes at once: \`(anr=wolf)\` matches display names, given names, surnames and logon names that start with wolf.
- Matching on directory strings is **case-insensitive**, and a SID string works in place of the bytes: \`(objectSid=S-1-5-21-...-1105)\`.

Indexes decide the cost. Equality and \`value*\` (prefix) searches on indexed attributes are cheap; a **leading wildcard** (\`*pass*\`) cannot use a normal index, so the DC walks every candidate object. That is invisible to the client and very visible to the DC, which matters in the next reading.

### ldapsearch: the options that matter

\`\`\`
ldapsearch -x -H ldap://dc-lab1.lab.example -D 'k.wolf@lab.example' -y ~/.pw \\
           -b 'DC=lab,DC=example' -s sub -LLL -o ldif_wrap=no \\
           '(&(objectCategory=person)(info=*))' sAMAccountName info
\`\`\`

| Option | Does |
|---|---|
| \`-x\` | simple bind (DN or UPN plus password). Without it ldapsearch tries SASL (Simple Authentication and Security Layer), GSSAPI by default, and fails with "No Kerberos credentials available" unless you have a ticket |
| \`-H URI\` | the server: \`ldap://host:389\`, \`ldaps://host:636\`, a snapshot on another port. (The old \`-h\` and \`-p\` were removed in OpenLDAP 2.5.) |
| \`-D who\` | the bind identity; AD accepts a DN, a UPN or DOMAIN\\name |
| \`-w pw\`, \`-W\`, \`-y file\` | password on the command line (it lands in shell history and the process list), prompted, or read from a file. \`-y\` uses the whole file, **trailing newline included**: write it with \`printf '%s' 'secret' > f\` or \`echo -n\`, never plain \`echo\` |
| \`-b base\`, \`-s scope\` | where and how deep |
| \`-L\`, \`-LL\`, \`-LLL\` | LDIF version line and comments: \`-LLL\` drops both and leaves only entries |
| \`-o ldif_wrap=no\` | do not fold long lines (the default folds at 78 columns). OpenLDAP 2.4 spelled it \`ldif-wrap\`; 2.5 refuses that with "Invalid general option name" |
| \`-z N\` | client size limit. AD also enforces MaxPageSize (1000 by default); for more, page: \`-E pr=500/noprompt\` |
| \`-A\` | attribute names only, no values |
| attributes | none or \`*\` for all user attributes, a list of names, or \`1.1\` for none (DNs only) |

Defaults come from ldap.conf files: \`/etc/ldap/ldap.conf\` for everyone, then \`~/ldaprc\` and \`~/.ldaprc\`, with keys such as URI, BASE and (in a user's own file only) BINDDN. When BASE comes from there, the output header says \`(default)\`.

### Reading the output

\`\`\`
# extended LDIF
#
# LDAPv3
# base <DC=lab,DC=example> (default) with scope subtree
# filter: (sAMAccountName=k.wolf)
# requesting: description info objectGUID
#

# Kai Wolf, Sales, lab.example
dn: CN=Kai Wolf,OU=Sales,DC=lab,DC=example
description: Key account manager, Basel and Bern regions, works Mon to Thu fro
 m home on Fridays
info:: QmVyZWljaDogTcO8bmNoZW5zdGVpbg==
objectGUID:: HiqcTz17j06abB0uP0pbbA==

# search reference
ref: ldap://ForestDnsZones.lab.example/DC=ForestDnsZones,DC=lab,DC=example

# search result
search: 2
result: 0 Success

# numResponses: 3
# numEntries: 1
# numReferences: 1
\`\`\`

- The header repeats your base, scope, filter and requested attributes: check it before you trust a result.
- \`# Kai Wolf, Sales, lab.example\` is the DN in "user friendly" form; \`dn:\` is the real one.
- **One colon is text, two colons is base64.** LDIF (RFC 2849) allows only plain printable ASCII as a bare value; anything with an accent (ü, é), a line break, a leading space or a leading colon is base64-encoded. Binary values (objectGUID, objectSid) always are. Decode with \`echo 'QmVyZWljaDogTcO8bmNoZW5zdGVpbg==' | base64 -d\` (here: "Bereich: Münchenstein"). A grep for a word inside an encoded value finds nothing, in ldapsearch output and in any LDIF file made from it.
- **Folded lines.** A long line continues on the next line, which starts with one space. "fro" and "m" above are one word. Unfold before you copy or grep across a break, or ask for \`-o ldif_wrap=no\`.
- **Search references.** Searching a domain's root with scope sub, AD hands back references to the DNS application partitions and the configuration partition. Without \`-L\` they appear as \`ref:\` blocks; with \`-LLL\` they are printed as comment lines that begin \`# refldap://\`. Neither is an entry.
- The result: \`0 Success\`. Anything else is an error, and ldapsearch's exit status is the same code.

### Active Directory's answers when something is wrong

| You see | It means |
|---|---|
| \`result: 1 Operations error\` with \`000004DC ... a successful bind must be completed\` | you are not authenticated: AD refuses anonymous searches of the domain (only the RootDSE, base '' scope base, is open) |
| \`ldap_bind: Invalid credentials (49)\`, \`data 52e\` | wrong password (52e), or 525 no such user, 533 disabled, 701 expired, 773 must change password, 775 locked out |
| \`No such object (32)\`, \`0000208D ... best match of: 'DC=lab,DC=example'\` | your base does not exist; the matched DN is the deepest part that does |
| \`Bad search filter (-7)\` | a filter syntax error: unbalanced parentheses, an unescaped \`(\` or \`*\` in a value |
| \`Size limit exceeded (4)\` | more results than allowed: page with \`-E pr=\`, or narrow the filter |

### Searching for secrets, properly

An attacker's sweep and your audit are the same query with different intentions, so write yours better than theirs:
1. **All three attributes.** description, info and comment, and on any class (\`objectCategory=person\` misses computers and contacts that carry notes too).
2. **Every language the company writes in**: pass, pw, pwd, kennw (Kennwort), passw (Passwort), mot de passe, mdp, temp.
3. **Short lists first.** info and comment are rarely used: \`(|(info=*)(comment=*))\` is often short enough to read whole.
4. **Read every hit.** Substrings match inside words: *pass* matches Passport, Compass and Bypass; *pw* matches Upwork. A note that says where a password lives (a vault safe) or that a reset happened is not a secret.
5. **Decode every \`::\` value** before you decide.
6. **Know the other stores**: userPassword, unixUserPassword and msSFU30Password hold passwords by design, and some tools write there. They are covered in the AD weak spots room.

### Why this matters in an investigation

- **The question it answers:** which directory attributes hold readable secrets, and what would an intruder's sweep have found?
- **Where it shows in evidence:** ldapsearch output for the same filters an intruder would run, and the attributes any domain user can read, such as description.
- **What you do next:** list every account whose attributes leak a password, reset those accounts, and move the secrets out of the directory.
- **Classic pitfall:** assuming an attribute is private because nobody looks at it. Most attributes are readable by every authenticated user by default.`,
        image: {
          src: "/lesson-images/ad/ldapsearch-output-anatomy.svg",
          alt: "An ldapsearch command against lab.example on the left, with its parts labeled: -x simple bind, -H the server, -y the password file, -b the base, -s the scope, the filter and the attribute list. On the right, the output it produces, labeled from top to bottom: the header that repeats base, scope and filter; the friendly-name comment; the dn line; a text value with one colon; a folded line whose continuation starts with a space; an info value with two colons holding base64 because of an accented character, decoded below it; objectGUID as base64 with its 16 bytes and the byte-order swap of the first three groups; a search reference; and the result block with numEntries.",
          caption: "One colon is text, two colons is base64, a leading space continues the line above.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On lab.example you run `grep -i passwort export.ldif` on an ldapsearch export and get nothing, yet `ldapsearch ... '(info=*passwort*)'` returns one entry. Why?",
          options: [
            "The value contains a non-ASCII character, so the export stores it base64-encoded (info::) and grep sees only the encoding",
            "ldapsearch matches info case-sensitively, so the file needed an exact-case grep",
            "Exports leave out the info attribute unless the -A option is given",
            "The server returned a search reference instead of the entry when the file was written",
          ],
          answer: 0,
          explanation: "LDIF writes any value that is not plain printable ASCII as base64 after a double colon; the server's filter matches the decoded text, the file holds only the encoding. Directory string matching in AD is case-insensitive, and grep -i ignores case anyway. -A returns names without values, the opposite of including them. References point at other partitions and never replace an entry.",
        },
      },
      {
        type: "reading" as const,
        id: "directory-notes-r3",
        heading: "Your Tools, Part 2: What a Domain Controller Records, From 1644 to the Logon Trail",
        content: `**What this reading covers.** The domain controller's own record of LDAP searches (Directory Service event 1644): how to turn it on, what each of its seventeen values means and how to read them with the workstation's tools; how SACL (System Access Control List) auditing and a decoy account catch directory reconnaissance (Security event 4662); and the trail a stolen domain password leaves across the source machine, the DC and the target (4648, 4768, 4769, 4771, 4776, 4624, 4625, 5140).
After it you will be able to switch search logging on deliberately, find a password sweep among a performance team's noise, prove a decoy read and tie it to the same session, and follow a credential from the moment it was read to every server it reached. The examples use DC-LAB1 in lab.example.

### Event 1644: the DC's record of a search

Event 1644 (provider Microsoft-Windows-ActiveDirectory_DomainService, source NTDS General, task category Field Engineering) is written to the **Directory Service** log when a search crosses a threshold. It needs two things:

| Registry value | Where | Meaning |
|---|---|---|
| \`15 Field Engineering\` (REG_DWORD) | HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Diagnostics | 0 (the default) is off; 5 writes a 1644 for every search that crosses a threshold. Takes effect without a restart; set it back to 0 when the investigation ends |
| \`Expensive Search Results Threshold\` | ...\\NTDS\\Parameters | a search that **visits** more entries than this is expensive (default 10000) |
| \`Inefficient Search Results Threshold\` | ...\\NTDS\\Parameters | a search that visits more than this and **returns under 10%** of what it visited is inefficient (default 1000) |
| \`Search Time Threshold (msecs)\` | ...\\NTDS\\Parameters | a search that takes longer is logged (default 30000 when the value is absent or 0) |

The rich version (used indexes, page counts, search time, attributes preventing optimization) and the Search Time Threshold came with Windows Server 2012 R2 (hotfix 2800945 for 2012 and 2008 R2). Performance teams switch it on with the thresholds at 1 to log nearly every search for half an hour (Microsoft documents 0 for the time threshold as "use the default of 30000 ms", not "log everything"); detection teams set the inefficient threshold low enough for their domain's size, because a leading-wildcard sweep is inefficient by nature but visits only as many objects as the domain has. In a domain of 500 users it never crosses the default 1000. Size the Directory Service log for the volume (the default is small and wraps within minutes when everything is logged), forward it, and record the change so nobody "fixes" it later.

\`reg query\` prints REG_DWORD values in **hexadecimal**: \`0x64\` is 100, \`0x3e8\` is 1000, \`0x7d0\` is 2000.

\`\`\`
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Diagnostics
    15 Field Engineering    REG_DWORD    0x5
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters
    Inefficient Search Results Threshold    REG_DWORD    0x3e8
\`\`\`

### Reading a 1644

1644 is a classic event: its EventData holds **unnamed** \`<Data>\` elements in a fixed order, so the tools show positions, not names. Event Viewer puts labels on them; evtx_dump prints them bare; chainsaw lists them under \`Data\`; EvtxECmd has no map for 1644, so everything is in its Payload column.

| # | Event Viewer label | Example from DC-LAB1 |
|---|---|---|
| 1 | Starting node | DC=lab,DC=example |
| 2 | Filter | \` ( &  (objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=lab,DC=example)  (mail=*@partner.example) ) \` |
| 3 | Visited entries | 1312 |
| 4 | Returned entries | 7 |
| 5 | Client | 10.20.40.15:53311 |
| 6 | Search scope | subtree |
| 7 | Attribute selection | cn,mail |
| 8 | Server controls | (empty, or the controls the client sent) |
| 9 | Used indexes | idx_objectCategory:1312:N |
| 10 to 14 | Pages referenced, read from disk, preread from disk, clean pages modified, dirty pages modified | database work |
| 15 | Search time (ms) | 290 |
| 16 | Attributes Preventing Optimization | none |
| 17 | User | LAB\\k.wolf |

\`\`\`
$ evtx_dump 'Directory Service.evtx' | grep -A16 'mail=\\*@partner'
    <Data> ( &amp;  (objectCategory=CN=Person,...)  (mail=*@partner.example) ) </Data>
    <Data>1312</Data>
    <Data>7</Data>
    <Data>10.20.40.15:53311</Data>
\`\`\`

Points that decide cases:
- **The filter is the DC's rendering**, not the client's text: spaces around every term, \`&\` and \`|\` with their own spacing, objectCategory short forms expanded to the class DN. Match detections on the terms (\`description=*pass*\`), never on the client's exact string.
- **Client is IP:port**; the port changes per connection. Map the IP to a host (DHCP, DNS, the inventory), then go to that host's logs.
- **User** is the account that bound. The event's Security UserID holds its SID too.
- **Visited against returned** tells you the shape: a sweep visits every candidate and returns a handful.
- **Noise is real.** The applications that made someone switch 1644 on (a CRM looking up users by an unindexed attribute, printers searching the address book with \`*name*\`) fill the log all day. Filter by what was searched for, not by who searched most.
- 1644 sees only searches that **reached this DC**. A domain with two DCs needs both logs, and a global catalog search on port 3268 is logged as well.

### SACLs, 4662 and the decoy account

An object's security descriptor has a DACL (who may do what) and a SACL (which accesses to audit). With the **Audit Directory Service Access** subcategory enabled for success on the DCs, an access that matches a SACL entry writes Security event **4662** ("An operation was performed on an object").

| 4662 field | Holds |
|---|---|
| SubjectUserName, SubjectDomainName, SubjectLogonId | who did it, and the logon session on the DC |
| ObjectServer | DS for directory objects |
| ObjectType | the object's class as \`%{GUID}\`: \`%{bf967aba-0de6-11d0-a285-00aa003049e2}\` is user |
| ObjectName | the object itself as \`%{objectGUID}\`, not a name |
| AccessList, AccessMask | the right used: %%7684 / 0x10 Read Property, %%7685 / 0x20 Write Property, %%7688 / 0x100 Control Access (what DCSync shows), %%7682 / 0x4 List Contents |
| Properties | the right, then each property set (two tabs) with the attributes read under it (three tabs), then the object's class (one tab). \`{e48d0154-bcf8-11d1-8702-00c04fb96050}\` is the Public-Information property set, \`{bf967950-0de6-11d0-a285-00aa003049e2}\` is description, \`{bf96793e-0de6-11d0-a285-00aa003049e2}\` is info |

4662 has no source IP. Join its **SubjectLogonId** to the 4624 on the same DC whose TargetLogonId is the same value: that 4624 has IpAddress.

Auditing reads of description on every user would flood the log, so the practical design is a **decoy** (a honey account): a believable account (a legacy backup admin, adminCount=1; whenCreated cannot be backdated, so some teams repurpose a genuinely old, unused account) whose description holds a **fake** password, with one SACL entry: Everyone, Success, Read Property on description. Nobody has a reason to read it except tools that read everything, and nobody has a reason to log on with it at all. The design rules:
1. Make it look worth stealing, but give it no rights and a long random real password.
2. **Any authentication attempt for it is hostile**: alert on 4771, 4776, 4625 and 4768 naming it, from anywhere.
3. Alert on its 4662, minus the known readers (identity sync, backup, inventory) by account **and** schedule. Never switch the audit off because one of them trips it every night.
4. Forward 4662 to the SIEM. A sensor that writes to a log nobody collects catches nothing until someone reads the log by hand.

### The trail of a stolen domain password

When a process on a workstation uses someone else's domain credentials to reach a server, each machine writes its part:

| Where | Event | What it proves |
|---|---|---|
| Source workstation | 4648 "A logon was attempted using explicit credentials" | the subject (who was logged on), the account whose credentials were used, TargetServerName and TargetInfo (for WinRM \`HTTP/server\`, for runas /netonly \`localhost\`), and the **process** |
| DC | 4768 TGT request | the account, from \`::ffff:IP\`; Status 0x0 success, 0x6 unknown account, 0x12 disabled or locked, 0x18 bad password |
| DC | 4769 service ticket | which server the account asked for (ServiceName is the **computer account** that owns the SPN, e.g. FS01$), from which IP; its LogonGuid matches the target's 4624 |
| DC | 4771 Kerberos pre-authentication failed | Status 0x18 is a wrong password |
| DC | 4776 NTLM credential validation | Status 0xC000006A wrong password, 0xC0000064 no such user, 0xC0000234 locked |
| Target server | 4624 / 4625 | the logon (LogonType, AuthenticationPackageName, IpAddress, WorkstationName for NTLM) or its failure (Status, SubStatus) |
| Target file server | 5140 | the share opened, by SubjectLogonId |

Logon types you will meet: **2** interactive, **3** network (SMB, WinRM, LDAP, SQL with Windows authentication), **4** batch (scheduled tasks), **5** service, **7** unlock, **9** NewCredentials (runas /netonly, on the source machine only), **10** RemoteInteractive (RDP). A failed domain logon usually tries Kerberos first and falls back to NTLM, so one bad password can leave a 4771 and a 4776 on the DC and a 4625 (Status 0xC000006D, SubStatus 0xC000006A) on the target.

For a **service account**, the account name proves nothing: it logs on every night by design. Baseline it (which hosts, which logon types, which hours, from which source addresses) and look for what falls outside: a network logon from a workstation subnet is the classic sign.

### Why this matters in an investigation

- **The question it answers:** who searched the directory, for what, and where did a found password go next?
- **Where it shows in evidence:** event 1644 with the filter and the client address, 4662 when an audited object or decoy is read, then the logon trail in 4768, 4769, 4771, 4776, 4624, 4625 and 4648.
- **What you do next:** tie the search's client address to a host and account, then follow the found account's logons to every host it reached.
- **Classic pitfall:** expecting 1644 by default. It is written only when expensive-search logging is turned on, so its absence proves nothing.`,
        image: {
          src: "/lesson-images/ad/decoy-sacl-credential-trail.svg",
          alt: "Two panels for lab.example. Top: a client WS-17 sends an LDAP search with a leading-wildcard filter to DC-LAB1; the DC writes event 1644 with the filter, client, visited and returned counts, and, because one returned object is a decoy account with a SACL auditing Read Property on description, event 4662 whose ObjectName is the decoy's objectGUID and whose SubjectLogonId joins to a 4624 on the DC that carries the client's IP. Bottom: the same client then uses a stolen password: 4648 on WS-17 names the process and the target server, 4768 and 4769 on DC-LAB1 name the account and the server's computer account, and 4624 type 3 and 5140 on the file server close the trail, with the LogonGuid shared by 4769 and 4624.",
          caption: "The search, the read and the use: three machines, one session, every link a field you can match.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "DC-LAB1 has `Inefficient Search Results Threshold` = 0x3e8 and the expensive threshold at its default. A sweep for (description=*pw*) visits 700 users and returns 9. 15 Field Engineering is 5. Is there a 1644?",
          options: [
            "No: 0x3e8 is 1000, and 700 visited entries crosses neither threshold",
            "Yes: it returned under 10% of what it visited, which is inefficient",
            "Yes: every search is logged once Field Engineering is 5",
            "No: 1644 only logs searches over port 3268",
          ],
          answer: 0,
          explanation: "0x3e8 is 1000 in decimal. Inefficient needs both conditions: more visited than the threshold and under 10% returned; 700 is below 1000, and 700 is far below the expensive default of 10000. Field Engineering at 5 is required but not sufficient: the thresholds still choose. 1644 logs searches on 389 and 3268 alike.",
        },
      },
      {
        type: "question" as const,
        id: "directory-notes-q1",
        question: "On DC-LAB1 a 4662 reads `ObjectName: %{4f9c2a1e-7b3d-4e8f-9a6c-1d2e3f4a5b6c}`. Which ldapsearch filter returns that object?",
        options: [
          "(objectGUID=\\1e\\2a\\9c\\4f\\3d\\7b\\8f\\4e\\9a\\6c\\1d\\2e\\3f\\4a\\5b\\6c)",
          "(objectGUID=\\4f\\9c\\2a\\1e\\7b\\3d\\4e\\8f\\9a\\6c\\1d\\2e\\3f\\4a\\5b\\6c)",
          "(objectGUID=4f9c2a1e-7b3d-4e8f-9a6c-1d2e3f4a5b6c)",
          "(objectGUID=*4f9c2a1e*)",
        ],
        answer: 0,
        explanation: "objectGUID is 16 bytes, and AD stores the first three groups little-endian: 4f9c2a1e becomes 1e 2a 9c 4f, 7b3d becomes 3d 7b, 4e8f becomes 8f 4e, and the last two groups stay as written. Escaping the bytes in the printed order (the second filter) searches for a different GUID. A GUID string is compared as text against binary bytes and matches nothing over plain LDAP (PowerShell's -Identity accepts it, ldapsearch does not), and substring matching does not apply to a binary attribute.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "directory-notes-mt1",
        heading: "Which Machine Wrote It, and What It Proves",
        instructions: "Match each event to the machine that writes it and what it proves in a stolen-credential case.",
        pairs: [
          { id: "a", left: "1644", right: "DC, Directory Service log: an LDAP search's filter, client IP:port and user" },
          { id: "b", left: "4662", right: "DC, Security log: an access to an object whose SACL audits it" },
          { id: "c", left: "4648", right: "Source workstation: a process used another account's credentials, and for which server" },
          { id: "d", left: "4769", right: "DC: a service ticket for a server's computer account, from an IP" },
          { id: "e", left: "4771", right: "DC: Kerberos pre-authentication failed (0x18 is a wrong password)" },
          { id: "f", left: "4625", right: "Target server: a failed logon with Status and SubStatus" },
          { id: "g", left: "5140", right: "File server: the share a logon session opened" },
        ],
        explanation: "Each event is written where its part happens. The DC sees the search (1644), audited object reads (4662) and every Kerberos request (4769, 4771). Only the source machine knows which process supplied the credentials (4648). Only the target knows whether the logon itself succeeded or failed (4624, 4625) and what it opened (5140). An investigation that collects only the DC's logs sees the tickets but not the process or the share.",
        xp: 40,
      },
      DIRECTORY_NOTES_M1,
      DIRECTORY_NOTES_M2,
      DIRECTORY_NOTES_M3,
      DIRECTORY_NOTES_M4,
      DIRECTORY_NOTES_M5,
      {
        type: "query_fill" as const,
        id: "directory-notes-qf1",
        heading: "The Weekly Audit That Replaces Luck",
        language: "powershell" as const,
        context:
          "QuantumBank wants the search you ran by hand to run every Monday, under a group managed service account, with the results in a dated CSV for the identity team. Complete it: the parameter that takes a raw LDAP filter, the two note attributes the attacker's filter also searched, and the weekly trigger.",
        template:
          "$f = \"(&(objectCategory=person)(|(description=*pass*)(description=*pw*)(description=*kennw*)(description=*mot de passe*)({{attr1}}=*)({{attr2}}=*)))\"\nGet-ADUser {{param}} $f -Properties description, info, comment |\n  Select-Object SamAccountName, Enabled, description, info, comment |\n  Export-Csv \"D:\\Audit\\ad-notes-$(Get-Date -Format yyyyMMdd).csv\" -NoTypeInformation\n\n# registered once, runs as gmsa-adaudit$:\n$t = New-ScheduledTaskTrigger {{freq}} -DaysOfWeek Monday -At 06:00",
        blanks: [
          { id: "attr1", answers: ["info", "comment"], placeholder: "the Notes attribute" },
          { id: "attr2", answers: ["comment", "info"], placeholder: "the other free-text attribute" },
          { id: "param", answers: ["-LDAPFilter"], placeholder: "parameter for a raw LDAP filter" },
          { id: "freq", answers: ["-Weekly"], placeholder: "how often" },
        ],
        explanation:
          "-LDAPFilter passes the filter to the DC as written; -Filter takes PowerShell's own expression syntax and would reject this string. info and comment are rare, so asking for any value at all (=*) keeps every note in them, including ones in a language nobody listed; description is used for everything, so it gets the word list. New-ScheduledTaskTrigger -Weekly with -DaysOfWeek makes it recurring; -Once would run it a single time, which is the one-off audit the case shows is not enough.",
        xp: 30,
      },
      {
        type: "ordering" as const,
        id: "directory-notes-o1",
        heading: "Rebuild the Timeline",
        instructions: "Put the events of the case in the order they happened (UTC).",
        items: [
          { id: "f", text: "The decoy's fake password fails twice on SRV-QB-FS01 (4625, with 4771 and 4776 on DC01)" },
          { id: "b", text: "The service desk resets svc_finrecon and leaves the new password in its description" },
          { id: "d", text: "WKS-QB-061 asks DC01 for every user with adminCount=1 (1644)" },
          { id: "h", text: "svc_finrecon logs on to SRV-QB-SQL01 over WinRM from WKS-QB-061" },
          { id: "a", text: "The AD team creates the decoy svc_bkpadmin with a SACL on description" },
          { id: "e", text: "The password sweep, and the decoy's 4662, in the same second" },
          { id: "c", text: "CHG-QB-3318 sets 15 Field Engineering to 5 on DC01 for the CRM investigation" },
          { id: "g", text: "svc_finrecon logs on to SRV-QB-FS01 and opens Recon$ from WKS-QB-061" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h"],
        explanation: "The decoy was planted on 29 September and svc_finrecon's password written down on 14 October, weeks before anything happened; search logging went on with the CRM change on 3 November. On 24 November: the adminCount search at 09:12:21, the sweep and the decoy read at 09:12:41, the decoy's password failing at 09:14, svc_finrecon on FS01 at 09:16:32 and on SQL01 at 09:19:47. The order of the first three is why the case was solvable: the sensors were in place before the attack, by design (the decoy) and by accident (1644).",
        xp: 40,
      },
    ],
  },
];

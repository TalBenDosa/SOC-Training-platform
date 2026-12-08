/**
 * vpn-monitoring, rule-1 production task (room review wave 2): "Where Did the Moscow Session Go?".
 * The learner rebuilds the suspect AnyConnect session from raw ASA syslog (113004, 113039, 722051,
 * 113019), pivots from the assigned address to the inside connection log (302013 / 302014) inside
 * the session's time window only, finds other accounts that signed in from the same client IP,
 * and writes the scope statement for the incident ticket. Replaces vpn-q3 (split tunnel recall),
 * vpn-q2 (spray in prose) and vpn-flag1 (the assigned IP copied from the alert).
 *
 * Sources: Cisco Secure Firewall ASA Series Syslog Messages (113004, 113005, 113039, 722022,
 * 722051, 113019, 302013, 302014 formats and fields); NIST SP 800-61r3 (scoping: affected
 * accounts, hosts and time range); CISA guidance on VPN compromise investigation (pivot from
 * the VPN assigned address to internal logs).
 */
import type { MissionTask } from "../types";

export const VPN_SESSION_SCOPE: MissionTask = {
  type: "mission",
  id: "vpn-m1",
  heading: "Where Did the Moscow Session Go?",
  mentor: "Eilidh MacLeod",
  story: "The impossible-travel alert on david.miller is confirmed: the 06:12 session with no MFA was not him, and his account is disabled. Eilidh MacLeod, who leads remote access security at Northsea Wind, needs the scope before she decides what else to lock. \"Rebuild that session from the gateway's own syslog, follow its inside address through the firewall, and check whether anyone else signed in from the same place. Only what happened while the attacker held the address counts.\"",
  objective: "Rebuild the suspect session, list the inside systems it reached and the other accounts used from the same source, and write the scope statement.",
  artifacts: [
    {
      id: "vpnm1-gw", title: "vpn-gw-emea: ASA syslog, 2026-06-24 06:00-07:20 UTC (VPN messages)", format: "mono",
      body: [
        "Jun 24 2026 06:10:31 vpn-gw-emea : %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.10.5.20 : user = r.haugen : user IP = 198.51.100.77",
        "Jun 24 2026 06:11:02 vpn-gw-emea : %ASA-6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.10.5.20 : user = l.moreau : user IP = 198.51.100.77",
        "Jun 24 2026 06:12:41 vpn-gw-emea : %ASA-6-113004: AAA user authentication Successful : server = 10.10.5.20 : user = david.miller",
        "Jun 24 2026 06:12:44 vpn-gw-emea : %ASA-6-113039: Group <LEGACY-PWD> User <david.miller> IP <198.51.100.77> AnyConnect parent session started.",
        "Jun 24 2026 06:12:46 vpn-gw-emea : %ASA-4-722051: Group <LEGACY-PWD> User <david.miller> IP <198.51.100.77> IPv4 Address <10.200.45.88> IPv6 address <::> assigned to session",
        "Jun 24 2026 06:20:55 vpn-gw-emea : %ASA-4-113019: Group = LEGACY-PWD, Username = david.miller, IP = 198.51.100.77, Session disconnected. Session Type: SSL, Duration: 0h:08m:11s, Bytes xmt: 9842000, Bytes rcv: 48200, Reason: User Requested",
        "Jun 24 2026 06:31:09 vpn-gw-emea : %ASA-6-113004: AAA user authentication Successful : server = 10.10.5.20 : user = t.lindqvist",
        "Jun 24 2026 06:31:12 vpn-gw-emea : %ASA-6-113039: Group <LEGACY-PWD> User <t.lindqvist> IP <198.51.100.77> AnyConnect parent session started.",
        "Jun 24 2026 06:31:13 vpn-gw-emea : %ASA-4-722051: Group <LEGACY-PWD> User <t.lindqvist> IP <198.51.100.77> IPv4 Address <10.200.45.97> IPv6 address <::> assigned to session",
        "Jun 24 2026 06:33:40 vpn-gw-emea : %ASA-4-113019: Group = LEGACY-PWD, Username = t.lindqvist, IP = 198.51.100.77, Session disconnected. Session Type: SSL, Duration: 0h:02m:28s, Bytes xmt: 31200, Bytes rcv: 18800, Reason: User Requested",
        "Jun 24 2026 06:41:17 vpn-gw-emea : %ASA-6-113039: Group <EMPLOYEE-MFA> User <david.miller> IP <203.0.113.152> AnyConnect parent session started.",
        "Jun 24 2026 06:41:18 vpn-gw-emea : %ASA-4-722051: Group <EMPLOYEE-MFA> User <david.miller> IP <203.0.113.152> IPv4 Address <10.200.45.91> IPv6 address <::> assigned to session",
        "Jun 24 2026 07:05:30 vpn-gw-emea : %ASA-6-113039: Group <EMPLOYEE-MFA> User <k.osei> IP <192.0.2.144> AnyConnect parent session started.",
        "Jun 24 2026 07:05:31 vpn-gw-emea : %ASA-4-722051: Group <EMPLOYEE-MFA> User <k.osei> IP <192.0.2.144> IPv4 Address <10.200.45.88> IPv6 address <::> assigned to session",
      ].join("\n"),
    },
    {
      id: "vpnm1-fw", title: "vpn-gw-emea: ASA syslog, connections from the VPN pool to inside (302013 / 302014), same window", format: "mono",
      body: [
        "Jun 24 2026 06:13:20 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4410870 for outside:10.200.45.88/52110 (10.200.45.88/52110) to inside:10.20.1.10/389 (10.20.1.10/389)",
        "Jun 24 2026 06:13:22 vpn-gw-emea : %ASA-6-302014: Teardown TCP connection 4410870 for outside:10.200.45.88/52110 to inside:10.20.1.10/389 duration 0:00:02 bytes 38140 TCP FINs",
        "Jun 24 2026 06:14:05 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4410923 for outside:10.200.45.88/52144 (10.200.45.88/52144) to inside:10.20.8.15/445 (10.20.8.15/445)",
        "Jun 24 2026 06:16:48 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4411002 for outside:10.200.45.88/52190 (10.200.45.88/52190) to inside:10.20.4.21/1433 (10.20.4.21/1433)",
        "Jun 24 2026 06:16:49 vpn-gw-emea : %ASA-6-302014: Teardown TCP connection 4411002 for outside:10.200.45.88/52190 to inside:10.20.4.21/1433 duration 0:00:01 bytes 1220 TCP Reset-O",
        "Jun 24 2026 06:20:07 vpn-gw-emea : %ASA-6-302014: Teardown TCP connection 4410923 for outside:10.200.45.88/52144 to inside:10.20.8.15/445 duration 0:06:02 bytes 9711400 TCP FINs",
        "Jun 24 2026 06:42:10 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4411388 for outside:10.200.45.91/50822 (10.200.45.91/50822) to inside:10.20.2.10/443 (10.20.2.10/443)",
        "Jun 24 2026 07:06:14 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4411951 for outside:10.200.45.88/53001 (10.200.45.88/53001) to inside:10.20.12.5/443 (10.20.12.5/443)",
        "Jun 24 2026 07:09:52 vpn-gw-emea : %ASA-6-302013: Built inbound TCP connection 4412040 for outside:10.200.45.88/53019 (10.200.45.88/53019) to inside:10.20.8.15/445 (10.20.8.15/445)",
      ].join("\n"),
    },
    {
      id: "vpnm1-cmdb", title: "Inside hosts (CMDB) and gateway notes", format: "text",
      body: [
        "10.20.1.10  DC-EMEA-01, domain controller (LDAP 389)",
        "10.20.2.10  MAIL-EMEA-01, webmail (443)",
        "10.20.4.21  SQL-HR-01, HR database (1433)",
        "10.20.8.15  FS-FIN-02, finance file share (SMB 445)",
        "10.20.12.5  TIMESHEET-01, timesheet portal (443)",
        "Gateway: 'no logging hide username' is set, so rejected attempts show the user name. LEGACY-PWD is the old password-only profile kept for a field-engineering tool; EMPLOYEE-MFA is the normal profile.",
        "k.osei is a site engineer who connects from the Bergen office, 192.0.2.144, every morning.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "rebuild", xp: 30,
      prompt: "1. Find the suspect session in the gateway log by its client IP, and read its start (113039), its inside address (722051) and its end (113019).\n2. In the connection log, keep only lines for that inside address between that start and that end. Pool addresses are reused.\n3. Note which inside hosts it reached and which one moved the most data.\n4. Back in the gateway log, find every account that signed in successfully from the same client IP.",
      artifactIds: ["vpnm1-gw", "vpnm1-fw", "vpnm1-cmdb"],
      fields: [
        { id: "end", label: "Suspect session ended (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["06:20:55"], coach: "113019 for david.miller from 198.51.100.77. Its Duration also lets you check the start." },
        {
          id: "hosts", label: "Inside hosts the suspect session reached (IP)", format: "set", item: "ip", placeholder: "comma separated",
          accept: ["10.20.1.10", "10.20.8.15", "10.20.4.21"],
          coach: "Lines for the suspect inside address, from its 722051 to its 113019 only.",
          traps: [
            { value: "10.20.12.5", say: "That connection is from 10.200.45.88 at 07:06, after the address was handed to k.osei. Pool addresses are reused: scope by address AND time.", item: true },
            { value: "10.20.2.10", say: "That is the real david.miller's session (10.200.45.91 from 203.0.113.152, with MFA).", item: true },
          ],
        },
        { id: "bulk", label: "Host that moved the most data in the suspect session (name)", format: "text", placeholder: "host name", accept: ["FS-FIN-02", "10.20.8.15"], coach: "Compare the bytes on each 302014 teardown, then match the IP in the CMDB. Compare with Bytes xmt on the 113019." },
        {
          id: "accts", label: "Accounts that signed in successfully from the same client IP", format: "set", item: "account", placeholder: "comma separated",
          accept: ["david.miller", "t.lindqvist"],
          coach: "113004 shows the user on success, and 113039 ties the account to the client IP.",
          traps: [
            { value: "r.haugen", say: "r.haugen was tried and Rejected (113005). Targeted, not signed in: list it separately as a password-reset candidate.", item: true },
            { value: "l.moreau", say: "l.moreau was tried and Rejected (113005). Targeted, not signed in.", item: true },
            { value: "k.osei", say: "k.osei came from 192.0.2.144, the Bergen office, on the normal MFA profile. Only the address was reused.", item: true },
          ],
        },
      ],
      hint: "Address plus time window. The pool hands the same inside address to someone else after the session ends, so a line only counts if it falls between that session's 722051 and its 113019.",
      where: "The 113039, 722051 and 113019 lines for 198.51.100.77, then 302013 / 302014 lines for 10.200.45.88 inside that window.",
      worked: "The suspect session ran 06:12:44 to 06:20:55 with 10.200.45.88. In that window it queried DC-EMEA-01 over LDAP (10.20.1.10:389), tried SQL-HR-01 (10.20.4.21:1433, reset after 1 second) and spent six minutes on FS-FIN-02 (10.20.8.15:445), moving 9,711,400 bytes, almost all of the 9,842,000 bytes the gateway sent to the client. From the same client IP, t.lindqvist also signed in at 06:31 (2 minutes, no inside connections), and r.haugen and l.moreau were rejected. The 07:06 and 07:09 connections from 10.200.45.88 belong to k.osei.",
      debrief: "A VPN pivot is address plus time: the assigned IP is the attacker's only for the life of the session, then the pool gives it to someone else. The gateway's own disconnect record gives the window, and its byte counts let you check which inside connection carried the data.",
    },
    {
      kind: "report", id: "scope", xp: 30,
      prompt: "Write the scope statement for the incident ticket. Keep each slot short.\n1. Accounts: which accounts are compromised and which were only targeted.\n2. Systems and data: which inside systems were reached, and which one to treat as a possible data loss.\n3. Time window: the attacker's window in UTC.\n4. Next: the actions that follow from this scope.",
      slots: [
        {
          id: "accounts", label: "Accounts", maxWords: 40, placeholder: "Compromised and targeted",
          checks: [
            { label: "Names david.miller and t.lindqvist as compromised", anyOf: ["re:lindqvist[\\s\\S]*miller|miller[\\s\\S]*lindqvist"] },
            { label: "Names the targeted accounts r.haugen and l.moreau", anyOf: ["re:haugen[\\s\\S]*moreau|moreau[\\s\\S]*haugen"] },
          ],
          forbidden: [
            { pattern: "re:k\\.?osei\\s+(is\\s+|was\\s+)?(compromised|attacker)", say: "k.osei only received the reused pool address later, from the office, with MFA." },
          ],
        },
        {
          id: "systems", label: "Systems and data", maxWords: 50, placeholder: "Hosts reached, possible data loss",
          checks: [
            { label: "Names the finance file share", anyOf: ["FS-FIN-02", "10.20.8.15", "finance file", "finance share"] },
            { label: "Treats it as possible data loss (about 9.7 MB)", anyOf: ["9.7", "9,711,400", "9711400", "9.8", "exfil", "data loss", "download", "copied", "taken"] },
            { label: "Names the domain controller lookup or the HR database attempt", anyOf: ["DC-EMEA-01", "10.20.1.10", "ldap", "SQL-HR-01", "10.20.4.21", "1433"] },
          ],
          forbidden: [
            { pattern: "re:TIMESHEET-01|10\\.20\\.12\\.5", say: "TIMESHEET-01 was reached by k.osei after the address was reused. It is outside the attacker's window." },
          ],
        },
        {
          id: "window", label: "Time window (UTC)", maxWords: 25, placeholder: "From, to",
          checks: [
            { label: "Starts at the first attempt or the session start", anyOf: ["06:10", "06:12"] },
            { label: "Ends at the last session's end", anyOf: ["06:33", "06:20"] },
          ],
        },
        {
          id: "next", label: "Next", maxWords: 50, placeholder: "What follows from this scope",
          checks: [
            { label: "Disables or resets t.lindqvist", anyOf: ["lindqvist"] },
            { label: "Retires the password-only profile or blocks the source", anyOf: ["LEGACY-PWD", "legacy", "password-only", "198.51.100.77", "block"] },
            { label: "Reviews what was taken from the file share", anyOf: ["FS-FIN-02", "file share", "share audit", "5145", "access log", "data owner", "finance"] },
          ],
        },
      ],
      solution: {
        slots: {
          accounts: "Compromised: david.miller and t.lindqvist (both signed in from 198.51.100.77 on LEGACY-PWD). Targeted only: r.haugen and l.moreau (rejected).",
          systems: "FS-FIN-02 (10.20.8.15, SMB): possible data loss, 9,711,400 bytes over six minutes. DC-EMEA-01 LDAP lookup; SQL-HR-01 attempt reset after one second.",
          window: "06:10:31 (first attempt) to 06:33:40 UTC (t.lindqvist session end).",
          next: "Disable and reset t.lindqvist, reset r.haugen and l.moreau, block 198.51.100.77 and retire LEGACY-PWD, and pull FS-FIN-02 file access logs for 06:14-06:20 with the finance data owner.",
        },
      },
      hint: "Separate compromised from targeted, and keep the reused address out of scope.",
      where: "Your answers from the first step.",
      worked: "Accounts: david.miller and t.lindqvist compromised; r.haugen and l.moreau targeted.\nSystems: FS-FIN-02 with about 9.7 MB moved, treat as possible data loss; DC-EMEA-01 LDAP; SQL-HR-01 attempt.\nWindow: 06:10:31 to 06:33:40 UTC.\nNext: disable t.lindqvist, reset the targeted accounts, block 198.51.100.77, retire LEGACY-PWD, review FS-FIN-02 access for 06:14-06:20 with the data owner.",
      debrief: "Scope is the list every later decision is made from: who to reset, what to examine, which logs to pull and for when. Getting it wrong in either direction costs: missing t.lindqvist leaves a working account with the attacker, and pulling in k.osei sends the team after an engineer at his desk.",
    },
  ],
};

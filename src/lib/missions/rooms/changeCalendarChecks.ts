/**
 * Verdict fix (room review wave 2, roadmap item 1): "a rule fires, a change record covers it,
 * so benign" no longer hands the learner the record. Each mission below sits right before the
 * room's verdict task. The learner gets the change calendar (or helpdesk queue, or asset
 * register) as evidence, with one near miss (wrong host, window, account or content), and
 * names the record that covers THIS event before giving the verdict.
 *
 * Why: NIST SP 800-61r3 (validation of precursors and indicators) and SANS triage practice:
 * a change record only clears an alert when it covers this host, this window, this account
 * and this action. Real calendars hold records that are close and do not cover.
 *
 * Fixtures are fictional (.example domains, RFC 5737 and RFC 1918 addresses).
 */
import type { MissionTask } from "../types";

const REASONS_HOST = ["It names another host", "Its window does not include the event time", "It names another account", "It was never approved"];

// ─── active-directory: ad-ac1 (svc-patchmgmt RDP to DC01 at 03:12 UTC) ─────────────────────
export const AD_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "ad-chg1",
  heading: "Find the Change That Covers the 03:12 Session",
  mentor: "Femi Adeyemi",
  story: "Femi forwards the alert and an export from the change calendar. \"Somebody will tell you this was patching. Maybe it was. Show me the record that covers this exact session: this account, this controller, this source, this time. If no record covers it, it is not patching.\"",
  objective: "Name the change record that covers the 03:12 RDP session on DC01, and say why the record that looks closest does not.",
  artifacts: [
    {
      id: "ad-chg1-event", title: "The alert's event: Security 4624 on DC01 (UTC)", format: "mono",
      body: [
        "TimeCreated       : 2024-11-09T03:12:00.000Z",
        "Computer          : DC01.corp.rookwood.example",
        "EventID           : 4624",
        "TargetUserName    : svc-patchmgmt",
        "TargetDomainName  : CORP",
        "LogonType         : 10",
        "LogonProcessName  : User32",
        "AuthenticationPackageName : Negotiate",
        "WorkstationName   : JMP-PATCHMGT01",
        "IpAddress         : 10.10.50.12",
        "IpPort            : 52011",
      ].join("\n"),
    },
    {
      id: "ad-chg1-cal", title: "Change calendar export: change_request list, approved, 8 to 10 Nov 2024 (times in UTC)", format: "mono",
      body: [
        "number,short_description,cmdb_ci,u_service_account,u_source_host,start_date,end_date,state,approval",
        "CHG0041901,\"Renew SMTP certificate on EXCH01\",EXCH01,svc-exchadmin,ADM-WS-02,2024-11-09 00:30:00,2024-11-09 01:30:00,Implement,Approved",
        "CHG0041927,\"Monthly patch validation: interactive check after reboot\",DC02,svc-patchmgmt,JMP-PATCHMGT01,2024-11-09 02:00:00,2024-11-09 04:00:00,Implement,Approved",
        "CHG0041932,\"Monthly patch validation: interactive check after reboot\",DC01,svc-patchmgmt,JMP-PATCHMGT01,2024-11-09 02:00:00,2024-11-09 04:00:00,Implement,Approved",
        "CHG0041944,\"Replace UPS battery pack, server room B\",UPS-B2,,,2024-11-10 08:00:00,2024-11-10 10:00:00,Scheduled,Approved",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Read the event: the account (TargetUserName), the host it landed on (Computer), the source (WorkstationName, IpAddress) and the time.\n2. Go through the change calendar row by row and compare all four with each record.\n3. Name the one record that covers this session. Then say what is wrong with the record that looks most like it.",
      artifactIds: ["ad-chg1-event", "ad-chg1-cal"],
      fields: [
        {
          id: "record", label: "Change record that covers this session", format: "text", placeholder: "CHG number",
          accept: ["CHG0041932"],
          coach: "Match every column, not only the account: cmdb_ci must be the host in Computer, the window must hold 03:12, and the source must be the workstation in the event.",
          traps: [{ value: "CHG0041927", say: "Same account, source and window, but cmdb_ci is DC02. The session landed on DC01, so this record does not cover it." }],
        },
        {
          id: "nearmiss", label: "The record that looks most like it does not cover the session because...", format: "choice",
          options: REASONS_HOST, accept: ["It names another host"],
          coach: "Put the near miss next to the event and compare one column at a time: account, host, source, window, approval.",
        },
      ],
      hint: "Two records share the account, the source and the window. Only one of them is for the controller in the event.",
      where: "The event's Computer field against the calendar's cmdb_ci column.",
      worked: "CHG0041932 covers it: DC01, svc-patchmgmt, from JMP-PATCHMGT01, 02:00 to 04:00 UTC on 9 November, approved. CHG0041927 has the same account, source and window but is for DC02, another host.",
      debrief: "A change record clears an alert only when it covers this host, this window, this account and this source. Records written from one template differ in one column, and that column is where a mistake, or an attacker reusing a maintenance account on another controller, hides. Cite the record number in your closing note.",
    },
  ],
};

// ─── encoding-encryption-hashing: enc-ac1 (encoded PowerShell, scheduled task, WKS-IT03) ────
export const ENC_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "enc-chg1",
  heading: "Which Ticket Describes What the Task Really Ran?",
  mentor: "Tomas Reyes",
  story: "The encoded PowerShell alert on WKS-IT03 comes with an export of IT's change tickets for workstation maintenance. Tomas leans over: \"Two of these tickets fit the account, the hosts and the time. Only one of them describes what the bytes on that command line actually do. Decode first, then match.\"",
  objective: "Decode the command line, then name the change ticket whose description matches what it does.",
  artifacts: [
    {
      id: "enc-chg1-event", title: "Sysmon Event ID 1 on WKS-IT03 (2026-04-14 02:10 UTC)", format: "mono",
      body: [
        "UtcTime: 2026-04-14 02:10:00.000",
        "Computer: WKS-IT03.meridian.local",
        "Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine: powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand RwBlAHQALQBDAGgAaQBsAGQASQB0AGUAbQAgACIAJABlAG4AdgA6AFMAeQBzAHQAZQBtAFIAbwBvAHQAXABUAGUAbQBwACIAIAAtAFIAZQBjAHUAcgBzAGUAIAAtAEYAbwByAGMAZQAgAC0ARQByAHIAbwByAEEAYwB0AGkAbwBuACAAUwBpAGwAZQBuAHQAbAB5AEMAbwBuAHQAaQBuAHUAZQAgAHwAIABXAGgAZQByAGUALQBPAGIAagBlAGMAdAAgAHsAIAAkAF8ALgBMAGEAcwB0AFcAcgBpAHQAZQBUAGkAbQBlACAALQBsAHQAIAAoAEcAZQB0AC0ARABhAHQAZQApAC4AQQBkAGQARABhAHkAcwAoAC0AMwAwACkAIAB9ACAAfAAgAFIAZQBtAG8AdgBlAC0ASQB0AGUAbQAgAC0AUgBlAGMAdQByAHMAZQAgAC0ARgBvAHIAYwBlACAALQBFAHIAcgBvAHIAQQBjAHQAaQBvAG4AIABTAGkAbABlAG4AdABsAHkAQwBvAG4AdABpAG4AdQBlADsAIABjAGwAZQBhAG4AbQBnAHIALgBlAHgAZQAgAC8AcwBhAGcAZQByAHUAbgA6ADEA",
        "User: MERIDIAN\\svc_maint",
        "ParentImage: C:\\Windows\\System32\\svchost.exe",
        "ParentCommandLine: svchost.exe -k netsvcs -p -s Schedule",
      ].join("\n"),
    },
    {
      id: "enc-chg1-cal", title: "IT change tickets: workstation maintenance, approved, April 2026", format: "mono",
      body: [
        "number     | target group | account   | schedule (UTC)             | description",
        "CHG-51807  | WKS-IT*      | svc_maint | daily 02:10                | Software inventory: export installed programs (Get-CimInstance Win32_Product) to \\\\fs01\\inventory$",
        "CHG-51820  | WKS-IT*      | svc_maint | 2nd Tuesday monthly 02:10  | Disk cleanup: delete files older than 30 days from the Windows Temp folder, then run cleanmgr.exe /sagerun:1",
        "CHG-51833  | WKS-FIN*     | svc_maint | 2nd Tuesday monthly 03:00  | Renew the finance printer mapping script",
        "Note: 2026-04-14 is the second Tuesday of April.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Decode the -EncodedCommand value: Base64, and the bytes are UTF-16LE text.\n2. Write down in your own words what the decoded script does.\n3. Compare the host, the account, the time and what the script does with each ticket.\n4. Name the ticket that covers this run, and say what is wrong with the other ticket that fits the host, account and time.",
      artifactIds: ["enc-chg1-event", "enc-chg1-cal"],
      fields: [
        {
          id: "record", label: "Change ticket that covers this run", format: "text", placeholder: "CHG number",
          accept: ["CHG-51820", "CHG51820", "51820"],
          coach: "Decode the command first. A ticket covers the run only when its description says what the decoded script does.",
          traps: [{ value: "CHG-51807", say: "Right hosts, account and time, but that ticket exports a software inventory. The decoded script deletes old Temp files and runs Disk Cleanup." }, { value: "51807", say: "Right hosts, account and time, but that ticket exports a software inventory. The decoded script deletes old Temp files and runs Disk Cleanup." }],
        },
        {
          id: "nearmiss", label: "The other ticket that fits the host, account and time does not cover this run because...", format: "choice",
          options: ["It names another host group", "Its schedule does not include 02:10 on that day", "It names another account", "What it runs does not match the decoded command"],
          accept: ["What it runs does not match the decoded command"],
          coach: "Host group, account and 02:10 all fit that ticket. Compare its description with the decoded script.",
        },
      ],
      hint: "The decoded text starts with Get-ChildItem and ends with cleanmgr.exe.",
      where: "Decode the CommandLine after -EncodedCommand (Base64, then UTF-16LE), then read the description column.",
      worked: "The command decodes to: Get-ChildItem \"$env:SystemRoot\\Temp\" -Recurse -Force ... | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Remove-Item ...; cleanmgr.exe /sagerun:1. That is CHG-51820, the monthly disk cleanup. CHG-51807 fits the hosts, the account and 02:10, but it describes a software inventory export, which is not what ran.",
      debrief: "A ticket vouches for an action, not for whatever bytes appear on a command line at the ticket's time. With encoded commands, decode first and compare the content with the description: an attacker who has the maintenance account can run anything at 02:10.",
    },
  ],
};

// ─── tls-encrypted-traffic: tls-ac1 (SRV-BACKUP02 to 10.40.1.40:8007, self-signed) ─────────
export const TLS_ASSET_CHECK: MissionTask = {
  type: "mission",
  id: "tls-chg1",
  heading: "Which Asset Is on the Other End?",
  mentor: "Ruaridh Banerjee",
  story: "A rule flagged a self-signed TLS session from SRV-BACKUP02. Ruaridh sends you the Zeek record and an export of the asset register for the backup network. \"Somebody will say it is the backup box. There are two backup boxes. Tell me which registered asset this session went to, and whether the register explains the certificate.\"",
  objective: "Match the session's destination to the asset register, and name the record that explains it.",
  artifacts: [
    {
      id: "tls-chg1-zeek", title: "Zeek ssl.log and x509.log fields for the flagged session (2026-04-06 01:00:04 UTC)", format: "mono",
      body: [
        "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p version server_name validation_status ja3",
        "1775437204.112 CkR8Zq3Wl1x0aBv7 10.40.1.55 51544 10.40.1.40 8007 TLSv13 - self signed certificate eaa1b1820110a54623e92eec39d21f3d",
        "#fields ts id certificate.subject certificate.issuer certificate.not_valid_before certificate.not_valid_after",
        "1775437204.112 FnQ2r9t4Hc8Lx1pAe CN=pbs-appliance CN=pbs-appliance 1754006400 2069366400",
      ].join("\n"),
    },
    {
      id: "tls-chg1-cmdb", title: "Asset register export: backup network 10.40.1.0/24", format: "mono",
      body: [
        "asset_tag,name,ip_address,service_port,model,owner,install_date,tls_certificate,notes",
        "AT-20817,SRV-BACKUP02,10.40.1.55,,Windows Server 2022,Infrastructure,2024-11-04,internal CA,Backup job runner: nightly job 01:00 local",
        "AT-21304,SOLVIX-PBS-01,10.40.1.40,8007,Proxmox Backup Server 3.x,Infrastructure,2025-08-01,vendor default self-signed (CN=pbs-appliance),Production datastore for nightly backups",
        "AT-21877,SOLVIX-PBS-02,10.40.1.44,8007,Proxmox Backup Server 3.x,Infrastructure,2026-03-30,vendor default self-signed (CN=pbs-appliance),DR replica: not yet in service, no jobs scheduled",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. In ssl.log, read the destination address and port (id.resp_h, id.resp_p).\n2. In x509.log, read the certificate subject and the issue date (not_valid_before, epoch seconds).\n3. Find the asset with that address and port in the register, and check that the register explains the certificate.\n4. Say why the other backup appliance does not explain this session.",
      artifactIds: ["tls-chg1-zeek", "tls-chg1-cmdb"],
      fields: [
        {
          id: "record", label: "Asset on the other end (asset tag or name)", format: "text", placeholder: "asset tag or name",
          accept: ["AT-21304", "SOLVIX-PBS-01", "AT21304"],
          coach: "Match the destination address and port, not the certificate subject: both appliances present the same vendor default certificate.",
          traps: [{ value: "AT-21877", say: "Same model and the same default certificate, but that appliance is 10.40.1.44. The session went to 10.40.1.40." }, { value: "SOLVIX-PBS-02", say: "Same model and the same default certificate, but that appliance is 10.40.1.44. The session went to 10.40.1.40." }],
        },
        {
          id: "nearmiss", label: "The other backup appliance does not explain this session because...", format: "choice",
          options: ["It has another address", "Its certificate is from the internal CA", "It belongs to another owner", "It is not registered"],
          accept: ["It has another address"],
          coach: "Both appliances share a model, a port and a default certificate. Compare the ip_address column with id.resp_h.",
        },
      ],
      hint: "The certificate subject cannot tell the two appliances apart. The address can.",
      where: "id.resp_h in ssl.log against ip_address in the register.",
      worked: "AT-21304, SOLVIX-PBS-01 at 10.40.1.40:8007, in production since 2025-08-01 with the vendor default self-signed certificate (not_valid_before 1754006400 is 2025-08-01). AT-21877 has the same certificate subject but is 10.40.1.44, a replica with no jobs.",
      debrief: "Vendor default certificates are shared by every appliance of a model, so a certificate subject never identifies an asset. Tie the session to a registered address and port, then check that the register explains the certificate and the schedule. A session to the replica that has no jobs would have been worth a question.",
    },
  ],
};

// ─── packet-capture-cli-and-decryption: pcd-ac1 (tcpdump on cs-netmon01) ───────────────────
export const PCD_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "pcd-chg1",
  heading: "Whose Capture Is This, and Is It Approved?",
  mentor: "Ines Duarte",
  story: "The packet-capture rule fired on cs-netmon01. Ines pastes the auditd record, the host's account list and the Network Operations change list. \"auid tells you who really started it. The change list tells you whether they were allowed to, on this host, this week. Name the change, or tell me there is none.\"",
  objective: "Identify who started the capture and the change record that covers it.",
  artifacts: [
    {
      id: "pcd-chg1-audit", title: "auditd on cs-netmon01 (key pcap_tools)", format: "mono",
      body: [
        "type=SYSCALL msg=audit(1774343141.000:88412): arch=c000003e syscall=59 success=yes exit=0 ppid=3317 pid=3318 auid=1044 uid=0 gid=0 euid=0 egid=0 tty=pts1 ses=211 comm=\"tcpdump\" exe=\"/usr/sbin/tcpdump\" key=\"pcap_tools\"",
        "type=EXECVE msg=audit(1774343141.000:88412): argc=16 a0=\"tcpdump\" a1=\"-i\" a2=\"ens224\" a3=\"-nn\" a4=\"-s\" a5=\"128\" a6=\"-C\" a7=\"1000\" a8=\"-W\" a9=\"24\" a10=\"-Z\" a11=\"pcap\" a12=\"-w\" a13=\"/data/pcap/wan-uplink.pcap\" a14=\"not\" a15=\"port 22\"",
      ].join("\n"),
    },
    {
      id: "pcd-chg1-passwd", title: "getent passwd on cs-netmon01 (human accounts)", format: "mono",
      body: [
        "d.okonkwo:x:1017:1017:Dara Okonkwo,DBA:/home/d.okonkwo:/bin/bash",
        "n.ferreira:x:1044:1044:Nuno Ferreira,Network Operations:/home/n.ferreira:/bin/bash",
        "t.lindqvist:x:1051:1051:Tove Lindqvist,Network Operations:/home/t.lindqvist:/bin/bash",
      ].join("\n"),
    },
    {
      id: "pcd-chg1-cal", title: "Network Operations changes, March 2026 (dates UTC)", format: "mono",
      body: [
        "number     | host         | implementer  | window                  | state  | summary",
        "CHG-20417  | cs-netmon01  | n.ferreira   | 2026-03-10 to 03-12     | Closed | Header-only capture on WAN uplink: VPN latency to Hamburg",
        "CHG-20431  | cs-netmon01  | n.ferreira   | 2026-03-24 to 03-26     | Open   | Header-only capture on WAN uplink: packet loss to the Rotterdam office; ring buffer on /data/pcap, deleted at close",
        "CHG-20436  | cs-core-sw01 | t.lindqvist  | 2026-03-25              | Open   | Replace SFP module, port Te1/0/24",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Convert the audit timestamp (epoch seconds in msg=audit(...)) to a UTC date.\n2. Map auid to the person with getent passwd: uid=0 only shows the privilege used, auid shows who logged in.\n3. Find the change for this host, this person and this date.\n4. Say why the other capture change on the same host does not cover it.",
      artifactIds: ["pcd-chg1-audit", "pcd-chg1-passwd", "pcd-chg1-cal"],
      fields: [
        { id: "who", label: "Who started the capture (account name)", format: "account", placeholder: "username", accept: ["n.ferreira"], coach: "auid is the login user, kept through sudo. Look up that number in the passwd lines.", traps: [{ value: "root", say: "root is uid and euid, the privilege the command ran with. auid=1044 is the person who logged in." }] },
        {
          id: "record", label: "Change record that covers this capture", format: "text", placeholder: "CHG number",
          accept: ["CHG-20431", "CHG20431", "20431"],
          coach: "The audit time 1774343141 is 2026-03-24 09:05:41 UTC. Match host, implementer and date.",
          traps: [{ value: "CHG-20417", say: "Same host, same person, same kind of capture, but that change ran 10 to 12 March and is closed. The capture started on 24 March." }, { value: "20417", say: "Same host, same person, same kind of capture, but that change ran 10 to 12 March and is closed. The capture started on 24 March." }],
        },
        {
          id: "nearmiss", label: "The other capture change on cs-netmon01 does not cover it because...", format: "choice",
          options: ["It names another host", "Its window does not include the capture date", "It names another implementer", "It is for another interface"],
          accept: ["Its window does not include the capture date"],
          coach: "Host and implementer are the same on both capture changes. Compare the window with the audit date.",
        },
      ],
      hint: "1774343141 seconds after 1970-01-01 is a morning in late March 2026.",
      where: "msg=audit(<epoch>:<serial>) for the date, auid for the person, then the host, implementer and window columns.",
      worked: "auid=1044 is n.ferreira. 1774343141 is 2026-03-24 09:05:41 UTC. CHG-20431 covers cs-netmon01, n.ferreira, 24 to 26 March. CHG-20417 is the same host and person but ran 10 to 12 March and is closed.",
      debrief: "On Linux the change is matched on auid, not on uid: everyone runs tcpdump as root, but the login user is kept through sudo. A closed change from two weeks earlier is the classic near miss: same person, same job, no approval for today.",
    },
  ],
};

// ─── remote-email-collection: remc-ac1 (j.tan reads c.reyes's Inbox as delegate) ───────────
export const REMC_TICKET_CHECK: MissionTask = {
  type: "mission",
  id: "remc-chg1",
  heading: "Is There a Delegation for This Mailbox?",
  mentor: "Hamid Nyberg",
  story: "The VIP-mailbox rule fired: j.tan read the CFO's Inbox. Hamid sends the audit record and the helpdesk tickets that mention j.tan. \"An assistant reading an executive's mail is normal when somebody granted it. Find the grant for this mailbox. A grant for another mailbox does not count.\"",
  objective: "Name the helpdesk ticket that grants this exact access, and say why the other one does not.",
  artifacts: [
    {
      id: "remc-chg1-ual", title: "Unified Audit Log: MailItemsAccessed (2026-05-08 14:22:10 UTC)", format: "mono",
      body: [
        "Operation          : MailItemsAccessed",
        "UserId             : j.tan@northgate-logistics.example",
        "MailboxOwnerUPN    : c.reyes@northgate-logistics.example",
        "LogonType          : 2",
        "MailAccessType     : Sync",
        "ClientIPAddress    : 198.51.100.5",
        "ClientInfoString   : Client=Outlook;Microsoft Office/16.0.17328",
        "Folders[0].Path    : \\Inbox",
      ].join("\n"),
    },
    {
      id: "remc-chg1-hd", title: "Helpdesk tickets mentioning j.tan (Executive Assistant)", format: "mono",
      body: [
        "ticket    | opened     | requester        | request                                                                     | state",
        "HD-88207  | 2026-04-21 | m.olsen (CEO)    | Grant j.tan Editor delegate on m.olsen calendar and Inbox. Reviewed quarterly | Resolved 2026-04-22",
        "HD-88213  | 2026-05-01 | c.reyes (CFO)    | Grant j.tan Editor delegate on c.reyes calendar and Inbox. Reviewed quarterly | Resolved 2026-05-02",
        "HD-88251  | 2026-05-06 | j.tan            | Outlook keeps asking for password on the meeting-room tablet                | Resolved 2026-05-06",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Read who accessed the mailbox (UserId), whose mailbox it is (MailboxOwnerUPN), how (LogonType) and when.\n2. Find the ticket that grants this user delegate access to this owner's mailbox, resolved before the access.\n3. Say why the other delegation ticket does not cover this access.",
      artifactIds: ["remc-chg1-ual", "remc-chg1-hd"],
      fields: [
        {
          id: "record", label: "Ticket that grants this access", format: "text", placeholder: "HD number",
          accept: ["HD-88213", "HD88213", "88213"],
          coach: "The grant must name both people: the delegate in UserId and the owner in MailboxOwnerUPN.",
          traps: [{ value: "HD-88207", say: "That ticket makes j.tan a delegate on the CEO's mailbox, m.olsen. This record is c.reyes's mailbox." }, { value: "88207", say: "That ticket makes j.tan a delegate on the CEO's mailbox, m.olsen. This record is c.reyes's mailbox." }],
        },
        {
          id: "nearmiss", label: "The other delegation ticket does not cover this access because...", format: "choice",
          options: ["It grants access to another mailbox", "It names another delegate", "It was resolved after the access", "It was never resolved"],
          accept: ["It grants access to another mailbox"],
          coach: "Both tickets name j.tan as the delegate and both were resolved before 8 May. Compare the mailbox each one grants.",
        },
      ],
      hint: "Both delegation tickets name the same assistant.",
      where: "MailboxOwnerUPN in the record against the mailbox named in each ticket.",
      worked: "HD-88213 grants j.tan Editor delegate on c.reyes's calendar and Inbox, resolved 2026-05-02, before the 8 May access. LogonType 2 is delegate access, which fits. HD-88207 is a grant on the CEO's mailbox, m.olsen, not this one.",
      debrief: "Delegation is per mailbox. An assistant who supports two executives has two grants, and a grant on one mailbox says nothing about the other. Match the delegate, the owner and the date before you close.",
    },
  ],
};

// ─── device-registration-persistence: devreg-ac1 (p.oduya registers Authenticator) ─────────
export const DEVREG_TICKET_CHECK: MissionTask = {
  type: "mission",
  id: "devreg-chg1",
  heading: "Does a Helpdesk Ticket Explain This Registration?",
  mentor: "Adaeze Romero",
  story: "A new Authenticator registration on p.oduya's account. Adaeze pulls the helpdesk queue for that morning. \"A phone swap explains a new Authenticator. Somebody else's phone swap explains nothing. Find the ticket for this user, at this time, for this method.\"",
  objective: "Name the helpdesk ticket that explains this registration, and say why the near miss does not.",
  artifacts: [
    {
      id: "devreg-chg1-audit", title: "Entra ID audit log: User registered security info", format: "mono",
      body: [
        "activityDateTime   : 2026-02-18T11:05:00Z",
        "activityDisplayName: User registered security info",
        "loggedByService    : Authentication Methods",
        "resultReason       : User registered Authenticator App with Notification and Code",
        "initiatedBy.user.userPrincipalName: p.oduya",
        "initiatedBy.user.ipAddress        : 192.0.2.150",
        "targetResources[0].userPrincipalName: p.oduya",
      ].join("\n"),
    },
    {
      id: "devreg-chg1-hd", title: "Helpdesk queue, 18 February 2026 (times UTC)", format: "mono",
      body: [
        "ticket    | opened           | caller   | category        | summary",
        "HD-51131  | 2026-02-18 09:12 | r.mensah | Printing        | Cannot print to London 3rd floor MFP",
        "HD-51139  | 2026-02-18 10:31 | p.odell  | Device upgrade  | New phone from the upgrade program: how to move Microsoft Authenticator",
        "HD-51142  | 2026-02-18 10:48 | p.oduya  | Device upgrade  | New phone from the upgrade program: how to move Microsoft Authenticator",
        "HD-51150  | 2026-02-18 13:20 | p.oduya  | Software        | Excel add-in missing after update",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Read who registered what, and when (activityDateTime, initiatedBy, resultReason).\n2. Find the ticket from this user, before the registration, about a new phone and Authenticator.\n3. Say why the other device-upgrade ticket that morning does not explain it.",
      artifactIds: ["devreg-chg1-audit", "devreg-chg1-hd"],
      fields: [
        {
          id: "record", label: "Ticket that explains this registration", format: "text", placeholder: "HD number",
          accept: ["HD-51142", "HD51142", "51142"],
          coach: "The ticket must be from the same user, opened before 11:05, and about the method that was registered.",
          traps: [{ value: "HD-51139", say: "Same request and the same morning, but the caller is p.odell, not p.oduya." }, { value: "51139", say: "Same request and the same morning, but the caller is p.odell, not p.oduya." }, { value: "HD-51150", say: "That is p.oduya, but about an Excel add-in, two hours after the registration." }],
        },
        {
          id: "nearmiss", label: "The other device-upgrade ticket does not explain it because...", format: "choice",
          options: ["It is for another user", "It was opened after the registration", "It is about another method", "It was never resolved"],
          accept: ["It is for another user"],
          coach: "Compare the caller column letter by letter with the user in the audit record.",
        },
      ],
      hint: "Two callers have names that start the same way.",
      where: "initiatedBy.user.userPrincipalName against the caller column.",
      worked: "HD-51142: p.oduya, 10:48, new phone from the upgrade program, moving Microsoft Authenticator, 17 minutes before the 11:05 registration. HD-51139 is the same request from p.odell, another user.",
      debrief: "A helpdesk ticket explains a registration only for the caller who opened it, before it happened, about that method. Look-alike names in a busy queue are common; match the user exactly. The registration also came from the London office egress, which fits.",
    },
  ],
};

// ─── bec-investigation: bec-ac1 (t.reyes forwards to a.walsh, created 2 March) ─────────────
export const BEC_TICKET_CHECK: MissionTask = {
  type: "mission",
  id: "bec-chg1",
  heading: "Is This Forwarding Rule on a Ticket?",
  mentor: "Oluchi Svensson",
  story: "After a morning of malicious inbox rules, a forwarding rule on t.reyes's mailbox fires the alert. Oluchi drops the helpdesk history for t.reyes beside it. \"Leave cover is the usual story. Check it is this leave, to this person, and that the rule was made inside the dates. Last time's ticket does not cover this time's rule.\"",
  objective: "Name the ticket that covers this rule, and say why the older one does not.",
  artifacts: [
    {
      id: "bec-chg1-ual", title: "Unified Audit Log: New-InboxRule on t.reyes", format: "mono",
      body: [
        "CreationTime : 2026-03-02T10:14:00",
        "Operation    : New-InboxRule",
        "UserId       : t.reyes",
        "ClientIP     : 198.51.100.22",
        "Parameters   : Name=Leave Coverage - AWalsh; ForwardTo=a.walsh; StopProcessingRules=False",
      ].join("\n"),
    },
    {
      id: "bec-chg1-hd", title: "Helpdesk tickets for t.reyes (Accounts Payable)", format: "mono",
      body: [
        "ticket    | opened     | request                                                                    | coverage window          | state",
        "HD-29177  | 2026-01-09 | Forward my mail to a.walsh (AP Team Lead) while on leave                   | 2026-01-12 to 2026-01-23 | Closed 2026-01-26: rule removed",
        "HD-30410  | 2026-02-27 | Forward my mail to a.walsh (AP Team Lead) while on leave, AP coverage SOP  | 2026-03-02 to 2026-03-16 | Approved",
        "HD-30488  | 2026-03-01 | Reset MFA phone number                                                     |                          | Resolved",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 20,
      prompt: "1. Read when the rule was created, where it forwards and whether it hides anything.\n2. Find the ticket whose coverage window holds the creation date and whose destination matches ForwardTo.\n3. Say why the other leave ticket does not cover this rule.",
      artifactIds: ["bec-chg1-ual", "bec-chg1-hd"],
      fields: [
        {
          id: "record", label: "Ticket that covers this rule", format: "text", placeholder: "HD number",
          accept: ["HD-30410", "HD30410", "30410"],
          coach: "The ticket's coverage window must hold 2 March 2026 and its destination must be the ForwardTo address.",
          traps: [{ value: "HD-29177", say: "Same request and the same colleague, but its window ended on 23 January and the rule was removed. A rule created on 2 March needs its own ticket." }, { value: "29177", say: "Same request and the same colleague, but its window ended on 23 January and the rule was removed. A rule created on 2 March needs its own ticket." }],
        },
        {
          id: "nearmiss", label: "The older leave ticket does not cover this rule because...", format: "choice",
          options: ["It forwards to another person", "Its coverage window ended before the rule was created", "It was raised by another user", "It was never approved"],
          accept: ["Its coverage window ended before the rule was created"],
          coach: "Both leave tickets name a.walsh. Compare the coverage windows with CreationTime.",
        },
      ],
      hint: "Both leave tickets forward to the same team lead.",
      where: "CreationTime against the coverage window column.",
      worked: "HD-30410: forward to a.walsh during leave, 2 to 16 March 2026, approved. The rule was created on 2 March at 10:14 and does not hide mail (StopProcessingRules False). HD-29177 is the January leave, closed with the rule removed.",
      debrief: "A leave-cover ticket covers one rule for one window. The same request last month proves the pattern is normal, not that this rule is approved. Note the end date in your closing comment, so someone checks the rule is gone on 17 March.",
    },
  ],
};

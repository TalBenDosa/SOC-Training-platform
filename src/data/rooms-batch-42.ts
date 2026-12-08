/**
 * Learning Rooms — Batch 42
 *
 * Closes a P0 coverage gap: MITRE ATT&CK's Discovery tactic (TA0007) is
 * practiced in nearly every scenario on this platform: host recon, domain
 * enumeration, cloud API sweeps, share discovery: yet it was never taught
 * as its own subject in any room. Companion to the theory lesson "Discovery &
 * Enumeration in the Logs" in newTopicLessons.ts: every task here is built
 * on that lesson's reading, not on outside knowledge.
 *
 * Rooms in this batch:
 *  1. discovery-and-enumeration
 */

import type { TelemetryEvent } from "@/lib/sim/types";

// ===========================================================================
// ROOM — Discovery & Enumeration in the Logs
// ===========================================================================

// Log-analysis 1: local Administrators group enumeration (Event 4799) on a
// freshly phished workstation. The genuine baseline (no prior admin-console
// use on this host) is narrated in the task's `context`, not as a second
// event -- the student reads this one event's raw fields against that
// narrated baseline, exactly as an analyst would.
const localAdminEnumEvent: TelemetryEvent = {
  id: "evt-disc-la1-001",
  ts: "2026-05-12T14:07:33.000Z",
  source: "windows_security",
  vendor: "Windows Security",
  event_type: "privileged_operation",
  severity: "medium",
  mitre_technique: "T1069.001",
  mitre_tactic: "Discovery",
  hostname: "WKS-FIN22.meridiancap.local",
  user_title: "Accounts Payable Clerk",
  description:
    "A security-enabled local group membership enumeration (Administrators) was recorded on WKS-FIN22, two minutes after j.ramos's account clicked a link in an email the mail gateway later flagged as phishing.",
  raw: {
    "event.code": "4799",
    "winlog.channel": "Security",
    "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
    "winlog.computer_name": "WKS-FIN22.meridiancap.local",
    "winlog.event_data.SubjectUserSid": "S-1-5-21-3471920584-1180264317-2905518846-2318",
    "winlog.event_data.SubjectUserName": "j.ramos",
    "winlog.event_data.SubjectDomainName": "MERIDIANCAP",
    "winlog.event_data.SubjectLogonId": "0x8a3f21",
    "winlog.event_data.TargetUserName": "Administrators",
    "winlog.event_data.TargetDomainName": "Builtin",
    "winlog.event_data.TargetSid": "S-1-5-32-544",
    "winlog.event_data.CallerProcessId": "0x1a04",
    "winlog.event_data.CallerProcessName": "C:\\Windows\\System32\\net1.exe",
    "winlog.event_id": "4799",
  },
};

// Log-analysis 2: the first of a 47-call Describe/List burst against one
// AWS assumed role, spanning four services in eight minutes overnight. The
// burst itself is narrated in `context` (never as a raw aggregate field --
// a single CloudTrail record cannot legitimately carry a windowed count).
const cloudDescribeEvent: TelemetryEvent = {
  id: "evt-disc-la2-001",
  ts: "2026-06-03T02:06:08.000Z",
  source: "cloudtrail",
  vendor: "AWS CloudTrail",
  event_type: "cloud_api_call",
  severity: "medium",
  mitre_technique: "T1580",
  mitre_tactic: "Discovery",
  src_ip: "203.0.113.62",
  description:
    "The first EC2 DescribeInstances call in a sequence of Describe/List API calls made by the lambda-reporting-role IAM role overnight.",
  raw: {
    "aws.cloudtrail.eventVersion": "1.10",
    "aws.cloudtrail.eventTime": "2026-06-03T02:06:08Z",
    "aws.cloudtrail.eventName": "DescribeInstances",
    "aws.cloudtrail.eventSource": "ec2.amazonaws.com",
    "aws.cloudtrail.awsRegion": "us-east-1",
    "aws.cloudtrail.userIdentity.type": "AssumedRole",
    "aws.cloudtrail.userIdentity.principalId": "AROA2X7KQ4M9TB3VZL5PN:cost-report-generator",
    "aws.cloudtrail.userIdentity.arn":
      "arn:aws:sts::719400852261:assumed-role/lambda-reporting-role/cost-report-generator",
    "aws.cloudtrail.userIdentity.accountId": "719400852261",
    "aws.cloudtrail.sourceIPAddress": "203.0.113.62",
    "aws.cloudtrail.userAgent": "aws-cli/2.15.2 Python/3.11.6 Linux/6.1.0",
    "aws.cloudtrail.requestParameters": { instancesSet: {}, filterSet: {} },
    "aws.cloudtrail.responseElements": null,
    "aws.cloudtrail.requestID": "9b7c2d4e-1a6f-4308-b1d2-6e5f0c7a9d34",
    "aws.cloudtrail.eventID": "e41a7c20-5b9d-4f36-8c02-7d1e9a4b6f58",
    "aws.cloudtrail.eventType": "AwsApiCall",
    "aws.cloudtrail.managementEvent": true,
    "aws.cloudtrail.readOnly": true,
    "aws.cloudtrail.recipientAccountId": "719400852261",
  },
};

// Analyst-choice control case: the benign true positive a broad "any domain enumeration
// command" rule guarantees -- a two-year-old, IT-confirmed nightly audit
// script, unrelated to any incident.
const nightlyAuditEvent: TelemetryEvent = {
  id: "evt-disc-ac1-001",
  ts: "2026-04-02T03:00:11.000Z",
  source: "sysmon",
  vendor: "Sysmon",
  event_type: "process_create",
  severity: "low",
  mitre_technique: "T1087.002",
  mitre_tactic: "Discovery",
  hostname: "SRV-ITAUDIT01.meridiancap.local",
  user_title: "Scheduled IT Audit Service Account",
  process: {
    name: "net.exe",
    pid: 4412,
    path: "C:\\Windows\\System32\\net.exe",
    parent_name: "powershell.exe",
    parent_pid: 3390,
    cmdline: "C:\\Windows\\System32\\net.exe user /domain",
    user: "MERIDIANCAP\\svc-itaudit",
    integrity: "medium",
  },
  description:
    "svc-itaudit executed 'net user /domain' on SRV-ITAUDIT01 at 03:00:11, launched by powershell.exe.",
  it_verify_result: "confirmed",
  it_verify_message:
    "IT confirms Scheduled Task 'Nightly-AD-Account-Audit' on SRV-ITAUDIT01 runs this exact command every night at 03:00 as part of the ongoing access-review process; svc-itaudit has no interactive logon capability and only ever runs from this one server.",
  raw: {
    "event.code": "1",
    "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
    "winlog.provider_name": "Microsoft-Windows-Sysmon",
    "winlog.computer_name": "SRV-ITAUDIT01.meridiancap.local",
    "winlog.event_data.RuleName": "-",
    "winlog.event_data.UtcTime": "2026-04-02 03:00:11.204",
    "winlog.event_data.ProcessGuid": "{8c2e4f10-1a3b-660b-5c02-000000003a00}",
    "winlog.event_data.ProcessId": "4412",
    "winlog.event_data.Image": "C:\\Windows\\System32\\net.exe",
    "winlog.event_data.FileVersion": "10.0.20348.1 (WinBuild.160101.0800)",
    "winlog.event_data.Description": "Net Command",
    "winlog.event_data.Product": "Microsoft\u00ae Windows\u00ae Operating System",
    "winlog.event_data.Company": "Microsoft Corporation",
    "winlog.event_data.OriginalFileName": "net.exe",
    "winlog.event_data.CommandLine": "C:\\Windows\\System32\\net.exe user /domain",
    "winlog.event_data.CurrentDirectory": "D:\\Audit\\",
    "winlog.event_data.User": "MERIDIANCAP\\svc-itaudit",
    "winlog.event_data.LogonGuid": "{8c2e4f10-1a3a-660b-7f21-3e0000000000}",
    "winlog.event_data.LogonId": "0x3e7f21",
    "winlog.event_data.TerminalSessionId": "0",
    "winlog.event_data.IntegrityLevel": "Medium",
    "winlog.event_data.Hashes": "SHA256=9F3A61C0D24B7E85A1C6D3F0B92E47A8C5D1E6F3A07B4C29D8E15F6A3B0C7D42",
    "winlog.event_data.ParentProcessGuid": "{8c2e4f10-1a3b-660b-5b02-000000003a00}",
    "winlog.event_data.ParentProcessId": "3390",
    "winlog.event_data.ParentImage":
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "winlog.event_data.ParentCommandLine":
      "powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
    "winlog.event_data.ParentUser": "MERIDIANCAP\\svc-itaudit",
    "winlog.event_id": "1",
  },
};

const discoveryEnumerationRoom = {
  id: "discovery-and-enumeration",
  title: "Discovery & Enumeration in the Logs: The Recon Before the Breach",
  description:
    "MITRE ATT&CK's Discovery tactic (TA0007) is practiced in nearly every real intrusion: host-level recon (T1033), domain account and privileged-group enumeration (T1087.002, T1069.002), cloud infrastructure and storage discovery (T1580, T1526, T1619), and network share discovery feeding data collection (T1135 -> T1039): yet almost every command that performs it is a completely legitimate, built-in feature. Learn to read the pattern, not the single event.",
  difficulty: "intermediate" as const,
  category: "Threat Detection",
  estimatedMinutes: 75,
  xp: 250,
  icon: "\ud83d\udd75\ufe0f",
  prerequisites: ["active-directory", "windows-event-logs", "mitre-attack", "cloud-security-monitoring"],
  tasks: [
    // ── Reading 0: ATT&CK primer ─────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r0",
      heading: "What a MITRE ATT&CK Tactic Actually Is, and Why Discovery Gets Its Own ID",
      content:
        "Before this room can name specific enumeration techniques, one piece of vocabulary needs to be solid: what MITRE ATT&CK actually means by a **tactic** versus a **technique**. ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a public, continuously updated knowledge base, maintained by the MITRE Corporation, cataloging how real attackers actually operate: built from observed intrusions, not theory.\n\n" +
        "A **tactic** answers \"why is the attacker doing this right now\": the goal, such as gaining initial access, executing code, or discovering more about the environment. A **technique** answers \"how\": the specific method used to reach that goal. Every technique is tagged with one or more tactics it serves, and every tactic groups many techniques that all serve the same purpose.\n\n" +
        "**Discovery** is tactic **TA0007** in the ATT&CK Enterprise matrix. MITRE's own one-line description: \"the adversary is trying to figure out your environment.\" Every technique this room covers (T1033, T1087.002, T1069.002, T1018, T1046, T1580, T1526, T1619, T1135) carries this exact tactic ID, because each one, in its own way, is the attacker asking a version of the same question: what does this environment actually look like, and what can I reach from here. Holding onto this shared tactic ID is what lets an analyst recognize a brand-new tool or command they've never seen before as 'probably Discovery' just from what it's asking, even before looking up its specific technique number.",
      xp: 5,
    },

    // ── Reading 1: framing ──────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r1",
      heading: "Discovery: The Recon Every Intrusion Practices",
      content:
        "Every named attack this platform teaches (a Kerberoasting run, a DCSync, a ransomware deployment, an AWS account takeover) assumes the attacker already knows something about the environment: which accounts have SPNs, which account holds replication rights, which S3 (Simple Storage Service) bucket is worth stealing. That knowledge doesn't appear by magic. MITRE ATT&CK calls the phase that produces it **Discovery** (tactic **TA0007**), and describes its purpose in one sentence: \"the adversary is trying to figure out your environment.\" It sits right after Initial Access and Execution in almost every real intrusion, because an attacker who has just landed genuinely does not know what they are looking at: is this a developer laptop or a domain controller, does this stolen account have any real privilege, which of a thousand cloud resources actually matters.\n\n" +
        "Discovery is one of the most universally practiced tactics in the whole framework, and one of the least explicitly taught, for a specific reason: almost every command that performs it (whoami, net user, an AWS DescribeInstances call) is a completely ordinary, built-in feature that legitimate IT staff and automation run constantly. There is no single malicious-looking \"discovery virus.\" There is only a PATTERN that separates an attacker's reconnaissance sweep from a Tuesday-afternoon helpdesk script.\n\n" +
        "This room builds that pattern-recognition skill layer by layer: what an attacker checks the moment they land on one host, how enumeration scales up to a whole Windows domain, the cloud-native version of the same questions asked through API calls, the point where \"looking\" becomes \"taking\" via network shares, and the detection discipline (baselining, volume, benign-versus-malicious judgment) that applies identically across every layer.",
      checkpoint: {
        question: "Why is Discovery one of the hardest ATT&CK tactics to build a reliable detection rule for?",
        options: [
          "Its commands run in memory and write nothing to disk, so most hosts record no event when it happens",
          "Its commands are ordinary OS and cloud-API features: there is no single bad event, only a pattern",
          "Attackers do it only after they hold admin rights, so it hides inside normal administrator activity",
          "It produces events only on Domain Controllers, which many organizations do not forward to the SIEM",
        ],
        answer: 1,
        explanation: "This is the central framing of the room: whoami, net user and DescribeInstances are legitimate, everyday commands, so there is no single 'bad' discovery event: detection depends on volume, breadth and source patterns instead. “Nothing is recorded” is wrong: process creation, 4798/4799 and CloudTrail all record discovery; the trouble is that the records look routine. “Only after they hold admin rights” is wrong too: the room's own example is a freshly phished clerk running net.exe, and ordinary users can enumerate. “Only on Domain Controllers” ignores host-level events like 4799 on a workstation and cloud API logs.",
      },
      xp: 5,
    },

    // ── Reading 2: host-level ────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r2",
      heading: "Host-Level Discovery: Who Am I, and Who Runs This Box? (T1033)",
      content:
        "The very first questions an attacker asks after landing on a machine are about the machine itself, not the domain. MITRE tracks this as **T1033, System Owner/User Discovery** (Discovery tactic): identifying primary users, currently logged-in users, or whether a user is actively using the system.\n\n" +
        "On Windows the toolkit is entirely built-in: whoami and whoami /groups (who is this account, what groups does it belong to), query user / quser (who else is logged on right now), net user with no target (every LOCAL account on the machine), and net config workstation (basic host identity). Two related commands go one step further and actually generate a Windows Security event: net user <accountname> (list one account's local group memberships) and net localgroup administrators (who is a local admin on THIS box).\n\n**Precise attribution matters here.** These commands share the 'host-level discovery' idea but MITRE gives them distinct IDs: whoami, query user / quser and net config workstation are T1033 (System Owner/User Discovery); net user with no /domain flag (listing local accounts) is T1087.001 (Account Discovery: Local Account); and net localgroup / the Event 4799 that follows is T1069.001 (Permission Groups Discovery: Local Groups). T1033 is the umbrella an analyst reaches for first, but naming the exact sub-technique is the precision this room trains.\n\n" +
        "**Event ID 4798: \"A user's local group membership was enumerated.\"** Fires when a process reads which local groups a specific target account belongs to. Key fields: SubjectUserName/SubjectDomainName (who ran the query), TargetUserName/TargetSid (whose memberships were read), and CallerProcessName (the full path of the executable that made the call).\n\n" +
        "**Event ID 4799: \"A security-enabled local group membership was enumerated.\"** Fires when a process reads who is a member of a specific local group. Same shape, but here TargetUserName/TargetDomainName/TargetSid identify which group was read (for example Administrators in the Builtin domain), not a user.\n\n" +
        "Neither event is inherently suspicious: both are logged constantly by ordinary tools such as mmc.exe (Microsoft Management Console) running Computer Management or Local Users and Groups, svchost.exe, explorer.exe and endpoint-management agents. The tell is the **CallerProcessName**: a 4799 whose caller is net1.exe (the helper program net.exe starts to do the work, so it is the name a net localgroup command leaves behind), cmd.exe, or powershell.exe (command-line tools, not an admin console) especially minutes after a suspicious phishing click, is a materially different story than the same event fired by mmc.exe from an IT administrator's known workstation.",
      codeExample:
        "EventID: 4799\nSubjectUserName: j.ramos\nSubjectDomainName: CONTOSO\nTargetUserName: Administrators\nTargetDomainName: Builtin\nTargetSid: S-1-5-32-544\nCallerProcessId: 0x1a04\nCallerProcessName: C:\\Windows\\System32\\net1.exe",
      checkpoint: {
        question: "An attacker on a workstation runs net localgroup administrators, and Event 4799 records it. Which ATT&CK technique ID is the precise attribution for this command?",
        options: [
          "T1033: System Owner/User Discovery",
          "T1069.001: Permission Groups Discovery: Local Groups",
          "T1087.001: Account Discovery: Local Account",
          "T1069.002: Permission Groups Discovery: Domain Groups",
        ],
        answer: 1,
        explanation: "net localgroup administrators reads who belongs to a LOCAL group on this machine, which the reading attributes to T1069.001 (Permission Groups Discovery: Local Groups), with Event 4799 as its telemetry. T1033 is the umbrella an analyst reaches for first, but it covers whoami, query user and net config workstation, identifying the current user, not reading a group's members. T1087.001 is listing local ACCOUNTS (net user with no target), not group membership. T1069.002 is the domain-group version (net group /domain), which asks a Domain Controller rather than this machine's own SAM (Security Account Manager) database.",
      },
      xp: 5,
    },

    // ── Question 1 ────────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "disc-q1",
      question:
        "An attacker has just landed on a workstation via a phished credential. Which MITRE ATT&CK technique describes them immediately running whoami and whoami /groups to establish who they are and what privileges they hold on the machine?",
      options: [
        "T1087.002, Domain Account Discovery: enumerating accounts held by the Domain Controller to learn who exists in the environment",
        "T1033, System Owner/User Discovery: identifying the current user and their standing on the machine just compromised",
        "T1082, System Information Discovery: collecting the OS build, hostname, and patch level of the machine just compromised",
        "T1087.001, Account Discovery: Local Account: enumerating the accounts stored in the machine's local SAM database",
      ],
      answer: 1,
      explanation:
        "T1033 is specifically about identifying the current user and local system context: exactly what whoami and whoami /groups provide. T1087.002 is the domain-WIDE sub-technique covered later in this room and queries a Domain Controller. T1082 covers system attributes (OS, hostname, patches), not who the user is. T1087.001 lists the local account database (net user with no target), which whoami does not do.",
      xp: 15,
    },

    // ── Reading 3: domain-wide ───────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r3",
      heading: "Domain-Wide Discovery: Accounts and Privileged Groups (T1087.002, T1069.002)",
      content:
        "Once an attacker knows what ONE host looks like, the next question scales up: what does the whole domain look like, and who actually holds power? This is genuinely different reconnaissance: instead of reading the local SAM database on one machine, these commands ask a Domain Controller.\n\n" +
        "**T1087.002: Domain Account Discovery** (a sub-technique of T1087) is enumerating every account in the domain. MITRE's real-world tooling list: net user /domain and net group /domain, PowerShell's Get-ADUser and Get-ADGroupMember, dsquery, and offensive tools including AdFind, BloodHound, and CrackMapExec.\n\n" +
        "**T1069.002: Permission Groups Discovery: Domain Groups** (a sub-technique of T1069) is the companion technique aimed at privileged groups specifically: finding out who is a Domain Admin. Representative commands: net group /domain and net group \"domain admins\" /domain, dsquery, Get-ADGroup, or a direct LDAP query.\n\n" +
        "Note the boundary from the previous reading: net localgroup administrators (no /domain flag) reads THIS machine's local SAM database and produces Event 4799 on that machine. net group /domain (and net user /domain) instead asks a Domain Controller remotely over SAMR: the Security Account Manager Remote protocol, an RPC interface reached through the \\PIPE\\samr named pipe over SMB (port 445): not over LDAP, so the telemetry differs too: on the DC it shows up as SAM-object access (Event 4661, when SAM auditing is enabled) and as Microsoft Defender for Identity's 'User and group membership reconnaissance (SAMR)' detection. AdFind and SharpHound use LDAP instead, while PowerShell's Get-ADUser/Get-ADGroupMember go through Active Directory Web Services (ADWS), a web service on the DC that listens on TCP 9389 and queries the directory for them. LDAP enumeration is seen through LDAP query volume (DC Event 1644 when expensive-search logging is on) and MDI's LDAP reconnaissance detections. The Active Directory room covers LDAP/BloodHound enumeration in depth (Event 4662, ACL abuse, SharpHound/PowerView at scale). This room does not re-teach that ground; the point here is recognizing where the boundary sits.\n\n" +
        "MITRE's own detection guidance for T1087.002 is precise: watch for domain-account enumeration commands (net.exe, PowerShell, WMI, or LDAP queries) run **from non-domain-controller or non-admin endpoints**. The trigger isn't the command: it's the combination of the command with an unexpected source. A single query from an unusual workstation is a lead, not a verdict; what raises confidence sharply is BREADTH: the same source querying dozens or hundreds of accounts, or every privileged group in sequence, within a tight window.",
      checkpoint: {
        question: "Per MITRE's own detection guidance for T1087.002, what is the primary tell that separates an attacker's domain enumeration from routine IT activity?",
        options: [
          "The command syntax: attackers use net group /domain, while IT staff use Get-ADGroupMember",
          "The source: a non-DC, non-admin endpoint; the same command from an admin's machine is routine",
          "The protocol: SAMR enumeration is attacker-only, while LDAP enumeration is how IT tools work",
          "The timing: enumeration outside business hours is the tell, whichever host it came from",
        ],
        answer: 1,
        explanation: "MITRE's detection guidance names the source (a non-domain-controller or non-admin endpoint) as the key signal, since the same net.exe/PowerShell/LDAP commands are legitimate when IT admins run them from expected systems. “Attackers use net group, IT uses Get-ADGroupMember” is wrong: the reading lists both in MITRE's tooling for this technique, and either can be used by either side. “SAMR is attacker-only” misreads the reading, which explains SAMR vs LDAP to show where the telemetry differs, not which protocol is malicious. “Outside business hours” ignores sanctioned nightly jobs, which the reading uses as its own example of baseline activity.",
      },
      xp: 5,
    },

    // ── Question 2 ────────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "disc-q2",
      question:
        "A single instance of net group \"domain admins\" /domain runs once from a new IT hire's laptop while they are learning the environment. Per this room's detection discipline, how should this be weighted compared to the same command run 200 times against every privileged group from the same source in six minutes?",
      options: [
        "Identically: the command, technique ID, and target group are the same, so severity should not depend on how many times it ran",
        "The single instance is more severe: a first-ever execution has no baseline, whereas repeated activity resembles a scheduled job",
        "The single query is a lead, not a verdict; the 200-query burst is the stronger signal because breadth and volume mark a sweep",
        "The 200-query burst is likely a misconfigured script and can be closed as noise until a second source repeats the pattern",
      ],
      answer: 2,
      explanation:
        "This is the breadth principle from the reading: a single query is ambiguous and could have an innocent explanation (a new hire exploring), while touching every privileged group in a tight window from one source is the enumeration signature. ATT&CK technique classification does not itself encode severity by volume: that judgment is the analyst's job. A first-time event has no baseline but little breadth, and a burst across every privileged group is not explained away by guessing at a misconfigured script without verifying the source.",
      xp: 15,
    },

    // ── Reading 4: adjacent techniques ───────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r4",
      heading: "Two Close Cousins You'll Meet in the Same Investigations: T1018 and T1046",
      content:
        "Two more Discovery techniques sit right alongside the ones above in almost every real investigation.\n\n" +
        "**T1018, Remote System Discovery** asks \"what other machines exist that I could reach.\" Example commands: ping sweeps, net view and net view /domain (available remote systems, and every machine in the domain), arp -a (the local ARP cache of recently-contacted IP-to-MAC mappings), and nltest /dclist (specifically which machines are Domain Controllers). This turns 'I have one compromised host' into a map of what to pivot to next.\n\n" +
        "**T1046, Network Service Discovery** goes one layer deeper: not just that a host exists, but WHAT is running on it. MITRE names port scanning generally, and tools such as nmap, alongside SMB enumeration and CrackMapExec.\n\n" +
        "Both share a detection headache that becomes this room's closing subject: legitimate vulnerability scanners (Nessus, Qualys, Rapid7) perform port scans and host sweeps as their literal, sanctioned job, every day, often against the entire IP range. An nmap-shaped pattern from an unauthorized workstation at 2 AM is a strong signal; the identical pattern from the security team's own scanner appliance, on schedule, is exactly what it is supposed to look like. Telling the two apart is not a technical problem (the packets look the same) it is an asset and identity management problem.",
      xp: 5,
    },

    // ── Log analysis 1 ───────────────────────────────────────────────────────
    {
      type: "log_analysis" as const,
      id: "disc-la1",
      heading: "Investigate: Local Admin Group Check on WKS-FIN22",
      context:
        "j.ramos, an Accounts Payable Clerk at Meridian Capital, clicked a link in an email at 14:05 that the mail gateway later flagged as phishing. Two minutes later, the event below was recorded on her workstation. Her account has never run an administrative console (mmc.exe) on this machine, and IT has no ticket or scheduled task associated with any activity on this host today.",
      event: localAdminEnumEvent,
      questions: [
        {
          question:
            "What single field in this event is the strongest indicator that this enumeration was NOT performed through a normal administrative tool?",
          options: [
            "TargetDomainName, since the value Builtin shows the query reached the domain rather than this host",
            "CallerProcessName, showing net1.exe rather than an administrative console such as mmc.exe",
            "SubjectLogonId, since 0x8a3f21 ties the query to a remote session rather than the console",
            "SubjectUserName, since a standard user like j.ramos cannot read the Administrators group",
          ],
          answer: 1,
          explanation:
            "CallerProcessName recording net1.exe (the helper net.exe starts, a command-line tool) rather than the expected admin console mmc.exe is exactly the tell this room's reading teaches. “TargetDomainName … Builtin” misreads the field: Builtin is the name for the machine's own built-in local groups, which is why this is local, not domain, enumeration. “SubjectLogonId … remote session” over-reads a value: a logon ID is a session handle you use to join this event to its 4624, and on its own it says nothing about the logon type. “A standard user cannot read the Administrators group” is false. Ordinary users can enumerate local group membership, which is exactly why this event appears under j.ramos's name.",
          xp: 15,
        },
        {
          question:
            "Given everything in the context above, what is the most defensible next analytic step, consistent with this room's detection discipline?",
          options: [
            "Close it: one 4799 with no follow-on activity seen yet does not justify further analyst time",
            "Declare a confirmed compromise and hand it to incident response without reviewing other telemetry",
            "Correlate with j.ramos's timeline: the phishing click, then any discovery, privilege or process activity after it",
            "Re-tag it as T1087.002 and start by hunting the Domain Controller logs for domain-wide enumeration",
          ],
          answer: 2,
          explanation:
            "Discovery is a leading indicator, not a verdict by itself: the defensible move is correlating this event against the rest of the timeline (the phishing click, and whatever follows from this host or account). “Close it” ignores a genuinely suspicious combination: a phishing click followed two minutes later by command-line enumeration. “Declare a confirmed compromise … without reviewing other telemetry” skips the correlation step that tells you what actually happened and how far it went. “Re-tag it as T1087.002” mis-attributes the event: net localgroup administrators is local-group enumeration (T1069.001), which leaves no trace in the DC's logs, so starting there looks in the wrong place.",
          xp: 15,
        },
      ],
    },

    // ── Reading 5: cloud discovery ───────────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r5",
      heading: "Discovery in the Cloud: Infrastructure, Services, and Storage (T1580, T1526, T1619)",
      content:
        "A huge share of real intrusions start with a stolen cloud API key or a compromised IAM (Identity and Access Management) identity instead of a Windows foothold. Cloud discovery is the exact same idea (ask the environment what exists) executed through API calls instead of net.exe.\n\n" +
        "**T1580: Cloud Infrastructure Discovery** covers enumerating compute, storage, and database resources inside an IaaS environment. Real API calls: AWS's DescribeInstances (every instance in EC2, Elastic Compute Cloud), ListBuckets and HeadBucket (every S3 bucket, and access to a specific one), GetPublicAccessBlock (a bucket's public-exposure configuration), DescribeDBInstances (RDS, Relational Database Service, databases); GCP's gcloud compute instances list; Azure's az vm list. MITRE names Pacu (an AWS-specific post-exploitation framework) and TruffleHog as offensive tooling here.\n\n" +
        "**T1526: Cloud Service Discovery** maps higher-level services and identity configuration: applications registered in the tenant, management groups, policy definitions, OAuth app registrations, through Microsoft Graph and Azure Resource Manager APIs. MITRE names Stormspotter (Azure resource-graph enumeration), ROADTools (discovers Azure AD applications and service principals), and AADInternals (Office 365/OpenID enumeration).\n\n" +
        "**T1619: Cloud Storage Object Discovery** is narrower still: not 'does this bucket exist' but 'what objects are actually inside it.' Defining calls: AWS S3's ListObjectsV2 and Azure's List Blobs. This is the step that turns a discovered bucket into a worthwhile exfiltration target.\n\n" +
        "A single CloudTrail record for one of these calls is completely unremarkable on its own: Terraform, cost dashboards, and CI/CD pipelines call DescribeInstances constantly, and readOnly: true confirms nothing was changed. What turns it into a Discovery-tactic finding is the SAME identity making dozens of Describe*/List* calls across multiple services within minutes, especially from a role that has never previously called half of them.\n\n" +
        "The identity fields need the same care. In a CloudTrail record, userIdentity shows which credentials were presented, not who is holding them. Type AssumedRole only means temporary role credentials were used, and the session name at the end of the ARN was set when those credentials were issued, so it stays the same wherever they are used. Whoever holds them can call AWS from any machine until they expire, which is why you compare userAgent (the client software) and sourceIPAddress (where the call came from) with how that role normally runs.\n\n" +
        "AWS GuardDuty ships purpose-built findings for exactly this: **Discovery:S3/MaliciousIPCaller** (an S3 API commonly used for discovery, such as ListBuckets, GetBucketAcl, ListObjects or GetObjectAcl, invoked from a known-malicious IP; which technique it is depends on the call, so read the matching CloudTrail record), **Discovery:IAMUser/AnomalousBehavior** (behavioral anomaly on enumeration-style API usage), and **Recon:IAMUser/MaliciousIPCaller** (account-level reconnaissance from a threat-listed IP).",
      checkpoint: {
        question: "What is the actual difference between T1580 and T1619, per this reading?",
        options: [
          "T1580 lists the objects inside storage; T1619 checks whether a bucket is publicly exposed",
          "T1580 finds that buckets, instances and databases exist; T1619 lists objects inside a found bucket",
          "T1580 covers compute such as EC2 and VMs; T1619 covers every storage call, including ListBuckets",
          "T1619 is Collection, since listing a bucket's objects already counts as gathering its data",
        ],
        answer: 1,
        explanation: "T1580 (Cloud Infrastructure Discovery) is the broader existence check across compute, storage and database resources; T1619 (Cloud Storage Object Discovery) is the narrower follow-up of listing what objects sit inside a bucket already found. “T1580 lists objects; T1619 checks exposure” swaps the two, and GetPublicAccessBlock, the exposure check, is one of T1580's calls. “T1619 covers every storage call, including ListBuckets” is wrong: ListBuckets and HeadBucket are T1580 calls; T1619 is defined by ListObjectsV2 and List Blobs. “T1619 is Collection” confuses listing with taking. All three techniques in this reading sit on the Discovery tactic; Collection begins when files are actually read.",
      },
      xp: 5,
    },

    // ── Question 3 ────────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "disc-q3",
      question:
        "GuardDuty raises Discovery:S3/MaliciousIPCaller against an IAM role in your AWS account. What activity did it observe, and what is the right next question for the investigation?",
      options: [
        "Bucket enumeration (T1580) from a Tor exit node: next, list which buckets the role can reach",
        "S3 discovery calls from a threat-listed IP: next, find the exact API in CloudTrail and whether GetObject followed",
        "Object downloads from a threat-listed IP: treat the listed objects as already exfiltrated",
        "Account-level reconnaissance (T1526) from a threat-listed IP: next, review the role's IAM policy",
      ],
      answer: 1,
      explanation:
        "The finding name reads Category:Resource/Name: Discovery on S3, from a MaliciousIPCaller: the reading defines it as an S3 discovery-type API (ListBuckets, GetBucketAcl, ListObjects, GetObjectAcl and similar) called from a known-malicious IP. The finding does not settle the technique on its own: the CloudTrail record behind it does, ListBuckets or GetBucketAcl being T1580 (Cloud Infrastructure Discovery) and ListObjects or ListObjectsV2 being T1619 (Cloud Storage Object Discovery). Because discovery is the step that turns a bucket into a target, the key follow-up is whether Collection followed: GetObject calls by the same identity. “From a Tor exit node” describes a different finding (TorIPCaller). “Object downloads … already exfiltrated” jumps the Discovery/Collection boundary: this finding is about listing, not retrieval. “Account-level reconnaissance” is what Recon:IAMUser/MaliciousIPCaller reports, not an S3 finding.",
      xp: 20,
    },

    // ── Log analysis 2 ───────────────────────────────────────────────────────
    {
      type: "log_analysis" as const,
      id: "disc-la2",
      heading: "Investigate: An Overnight API Burst from lambda-reporting-role",
      context:
        "SecureLedger Financial's cloud team receives an automated summary: the IAM role lambda-reporting-role (normally invoked twice daily by a scheduled Lambda function to generate a cost report) made 47 distinct Describe/List API calls spanning EC2, S3, IAM, and RDS between 02:06 and 02:14 this morning, all from the same source IP address. The event below is the first of those 47 calls.",
      event: cloudDescribeEvent,
      questions: [
        {
          question:
            "The raw event alone shows aws.cloudtrail.readOnly: true and a syntactically valid, successfully-authenticated API call. Why is that NOT sufficient to clear this activity as benign, given the context above?",
          options: [
            "readOnly: true means IAM rejected the call, so the record says nothing about what the role can reach",
            "One read-only call is unremarkable; the signal is 47 calls across four services in eight minutes at 2 AM",
            "The record has no errorCode, so CloudTrail failed to capture the outcome and the call's result is unknown",
            "Describe calls are data events that return resource contents, so even one call is a data exposure",
          ],
          answer: 1,
          explanation:
            "A single read-only call is exactly what routine automation looks like: the signal is the burst: dozens of Describe/List calls across four services in eight minutes, from a role whose normal pattern is two scheduled invocations a day. “readOnly: true means IAM rejected the call” misreads the flag: it means the call changed no state, not that it was denied. “No errorCode means CloudTrail failed” is backwards: CloudTrail writes errorCode only when a call fails, so its absence means the call succeeded. “Describe calls are data events” is contradicted by the record itself: managementEvent is true, and DescribeInstances returns configuration metadata, not stored data.",
          xp: 15,
        },
        {
          question:
            "What about this event's userIdentity and sourceIPAddress fields is most worth flagging for follow-up, independent of the volume pattern?",
          options: [
            "Its normal trigger is a scheduled Lambda, yet this call used a command-line client from an outside IP",
            "userIdentity.type AssumedRole shows AWS's Lambda service made the call, so the source IP is AWS's own",
            "The session name in the ARN is the Lambda function's name, which confirms the function made this call",
            "readOnly and managementEvent both being true mark this as an interactive console session by a person",
          ],
          answer: 0,
          explanation:
            "The role's known pattern is a scheduled Lambda run twice a day, but this call carries an aws-cli user agent from an outside source IP at 2 AM: the role's temporary credentials are being used from somewhere they normally never are, which is an independent tell. “AssumedRole shows AWS's Lambda service made the call” over-reads the type: AssumedRole only means temporary role credentials were presented, and anyone holding them can call from anywhere. “The session name … confirms the function made this call” makes the same mistake: the session name travels with the issued credentials, so it names who obtained them, not who is using them now. “readOnly and managementEvent … console session” misreads both flags: they describe the API call (no state change, control-plane operation), not how the caller connected.",
          xp: 15,
        },
      ],
    },

    // ── Reading 6: share discovery to collection ─────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r6",
      heading: "From Discovery to Collection: Network Share Discovery Feeds Data Theft (T1135 to T1039)",
      content:
        "Every technique so far has been about LOOKING. This reading is about the moment looking turns into TAKING.\n\n" +
        "**T1135: Network Share Discovery** (still Discovery, TA0007) is finding shared folders and drives reachable from wherever the attacker currently stands, over SMB. Commands: net view \\\\remotesystem (what does this ONE remote system share), net share (what does THIS machine share), and on macOS, sharing -l. CrackMapExec and PowerView automate scanning many hosts for shares at once.\n\n" +
        "**T1039: Data from Network Shared Drive** is a DIFFERENT tactic: Collection, TA0009, not Discovery: covering actually reading and harvesting files FROM shares that T1135 already found. MITRE's real-world examples: APT28 collected files directly from network shared drives; menuPass used net use to mount a discovered share and Robocopy to pull data off it in bulk; Gamaredon Group specifically collected Microsoft Office documents from mapped network drives.\n\n" +
        "This tactic boundary matters operationally, not just academically: Discovery and Collection represent genuinely different points of attacker commitment, and different points where a defender can intervene at very different cost. Stopping an attacker still running net view against every host on the subnet means stopping them before they've taken anything. Stopping them after Robocopy has already pulled ten thousand files off a finance share means the exposure has already happened. Detection strategies for this pairing correlate the two stages: net view/net share activity against multiple hosts, from one source, in a short window is the early, cheap signal; a subsequent burst of large file reads or copies off a UNC path by the SAME source in the following minutes confirms Discovery became Collection. Watch also for unusual read/copy activity against admin shares (C$, ADMIN$) rather than ordinary user shares, and atypical processes (PowerShell, certutil) accessing mounted drives instead of a user double-clicking a file in Explorer.",
      xp: 5,
    },

    // ── Ordering task ──────────────────────────────────────────────────────
    {
      type: "ordering" as const,
      id: "disc-o1",
      heading: "Order the Recon-to-Collection Chain on a Freshly Compromised Host",
      instructions:
        "Place these six steps of a discovery-to-collection chain in the order they actually occur, from the moment an attacker lands on one host to the point data leaves the network.",
      items: [
        { id: "step-host", text: "The attacker runs whoami and whoami /groups on the freshly compromised host to identify the current account and its local privileges (T1033)" },
        { id: "step-localgroup", text: "The attacker runs net localgroup administrators to see who else has local admin rights on this specific machine" },
        { id: "step-domain", text: "Having found no useful local admin rights on this host, the attacker runs net user /domain and net group \"domain admins\" /domain against the Domain Controller to find which domain accounts hold power (T1087.002, T1069.002)" },
        { id: "step-share", text: "Using a domain account found in the previous step, the attacker runs net view \\\\fileserver01 and net share to find which network shares are reachable and what they expose (T1135)" },
        { id: "step-collect", text: "The attacker mounts a discovered share with net use and copies files off it in bulk using Robocopy (T1039, now Collection rather than Discovery)" },
        { id: "step-exfil", text: "The attacker compresses and exfiltrates the collected files to attacker-controlled infrastructure" },
      ],
      correct_order: ["step-host", "step-localgroup", "step-domain", "step-share", "step-collect", "step-exfil"],
      explanation:
        "This is the full arc this room teaches: recon scales from the single host outward (T1033, then local group checks) to the whole domain (T1087.002/T1069.002), before shifting to shares (T1135) and finally crossing the tactic boundary into Collection (T1039) and Exfiltration. In this scenario each step depends on what the previous one revealed: the domain sweep follows the local check because the attacker first learned this host gives them no useful admin rights, and a share cannot be targeted before it is found. In real intrusions local and domain enumeration are sometimes run in either order; it is the stated finding in step three that fixes the order here.",
      xp: 20,
    },

    // ── Reading 7: detection methodology ─────────────────────────────────────
    {
      type: "reading" as const,
      id: "disc-r7",
      heading: "Detecting Discovery Like an Analyst: Baselining, Velocity, and the Benign-True-Positive Problem",
      content:
        "Every reading above has pointed at the same underlying principle from a different angle. This reading makes it explicit: a single discovery-shaped event is baseline noise; a pattern is the signature.\n\n" +
        "Three questions turn noise into signal. (1) **Is this identity or host EXPECTED to do this?** A helpdesk service account running net user /domain at 3 AM as part of a nightly audit script is baseline: IT can confirm the scheduled task that owns it. The identical command from a marketing laptop, once, is not expected. (2) **Is the VOLUME and BREADTH consistent with a human, an automated tool, or an attacker's sweep?** A person manually checking a handful of accounts touches a handful of objects over minutes. A legitimate inventory tool touches everything, on a fixed schedule, from a documented service identity. An attacker's enumeration tool touches dozens-to-thousands of objects in a tight burst, from an identity with no scheduled reason to do so. (3) **Does this activity correlate with something else in the timeline?** Discovery almost never IS the incident by itself: it's the leading indicator. Did it follow a phishing click or an anomalous sign-in? Is it followed by Lateral Movement, Privilege Escalation, or Collection?\n\n" +
        "Discovery generates more benign true positives than almost any other tactic: alerts where the rule correctly sees real discovery activity that is authorized, which is different from a false positive, where the rule misfires on something it was not meant to catch. It happens because so much of the SOC's own tooling performs discovery as its actual job: vulnerability scanners (Nessus, Qualys, Rapid7) run port/service scans across the entire IP range: literally T1046's signature, on purpose, on schedule. RMM (remote monitoring and management) and asset-management tools such as SCCM (Microsoft Configuration Manager) and Intune enumerate installed software, local groups, and logged-on users across every managed endpoint. Infrastructure-as-code tools (Terraform, CloudFormation) run Describe*/List* sweeps on every apply to detect drift: exactly T1580's signature. Backup software enumerates network shares to know what to back up: exactly T1135's signature. IT helpdesk scripts run nightly domain account audits.\n\n" +
        "None of these are edge cases: they are the majority of the volume a real discovery-focused rule will fire on. The professional discipline is maintaining an allowlist of the specific accounts, hosts, and schedules authorized to generate this traffic, and alerting on everything OUTSIDE that allowlist rather than on the raw pattern alone.",
      diagram:
        "flowchart TD\n" +
        "  A[Discovery-shaped event fires] --> B{Is this identity/host\\nexpected to do this?}\n" +
        "  B -->|Yes, matches allowlist| C[Baseline, close, no escalation]\n" +
        "  B -->|No, or unclear| D{Volume and breadth\\nconsistent with a sweep?}\n" +
        "  D -->|Single query, narrow| E[Lead, log, watch for repeats]\n" +
        "  D -->|Burst across many objects/services| F{Correlates with a\\nsuspicious precursor or follow-on?}\n" +
        "  F -->|Yes| G[Escalate, likely reconnaissance]\n" +
        "  F -->|No known correlation yet| H[Investigate further before verdict]\n",
      diagramCaption: "The three-question decision framework this reading teaches",
      checkpoint: {
        question: "Why does this reading insist that vulnerability scanners, RMM tools, and IT audit scripts are 'the majority of the volume,' not edge cases to ignore?",
        options: [
          "Because a compromised scanner is worse than a compromised laptop, so its traffic deserves top-priority alerts",
          "Because discovery rules fire on this legitimate traffic far more than on attackers, so an accurate allowlist is essential",
          "Because their volume means a discovery rule should only alert when Domain Admins or other admin groups are targeted",
          "Because ATT&CK classifies by who acted, so authorized tools' activity falls outside the Discovery tactic entirely",
        ],
        answer: 1,
        explanation: "This is the practical weight of the benign-true-positive problem: legitimate scanning, audit and IaC tools generate the bulk of discovery-shaped telemetry, so an accurate allowlist of authorized accounts, hosts and schedules is what makes the detection usable rather than a flood of tickets. “A compromised scanner … deserves top-priority alerts” confuses asset value with alert volume; the reading's point is that the tools' routine runs are the noise. “Only alert when admin groups are targeted” is the wrong fix. Attackers target exactly those groups too, and legitimate audits read them nightly, so narrowing by target does not separate the two; the allowlist of who and when does. “ATT&CK classifies by who acted” is wrong: techniques are classified by behavior, which is exactly why authorized tools look identical to attackers.",
      },
      xp: 5,
    },

    // ── Question 4 ─────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "disc-q4",
      question:
        "A burst of 200 net group /domain queries fires from two different sources in the same hour: Source A is a documented IAM-governance service account running its Tuesday 2 AM access-review job from its usual server; Source B is a marketing department laptop with no prior domain-query history. Per this room's detection discipline, how should these be triaged?",
      options: [
        "Identically: both sources ran the same command at the same volume within the hour, so source identity cannot change the verdict",
        "Source A first: an access-review account with broad domain read access is a higher-value target than an employee laptop",
        "Source A is confirmed against the allowlist and closed; Source B falls outside any authorized pattern and warrants investigation",
        "Source B can be closed as noise: a standard marketing laptop lacks the privileges to enumerate privileged groups usefully",
      ],
      answer: 2,
      explanation:
        "This is the allowlist discipline applied directly: Source A matches a documented, authorized account/host/schedule and should be confirmed and closed; Source B has no such match and no prior history, which is exactly the profile worth investigating. Identical command and volume do not mean identical risk once source and expectation are considered: that is the whole point of baselining. Service accounts with broad read access are worth securing, but an allowlisted, scheduled run is not the priority here; and ordinary domain users CAN enumerate domain groups (net group /domain does it over SAMR; other tools use LDAP), so low privilege on the laptop does not make Source B harmless.",
      xp: 20,
    },

    // ── Analyst choice: benign true positive control case ──────────────────────────────────────
    {
      type: "analyst_choice" as const,
      id: "disc-ac1",
      heading: "Triage: Domain Account Enumeration on SRV-ITAUDIT01",
      scenario:
        "An alert fires for 'domain account enumeration command executed' on SRV-ITAUDIT01. The rule watches for any net user /domain or Get-ADUser execution anywhere in the environment, with no allowlist. Review the process event and the IT verification note, and apply the room's three detection questions before you decide.",
      event: nightlyAuditEvent,
      correct_verdict: "benign_true_positive",
      explanation:
        "This is the allowlist principle from the detection-discipline reading applied directly: a scheduled, IT-confirmed nightly audit script, from a service account with no interactive logon capability, running from the one server it always runs from, at the time it always runs. There is no volume anomaly, no unexpected source, and IT verification confirms the scheduled task by name. This is the control case: a real domain-enumeration command that is not an attack. That makes it a benign true positive: the rule correctly caught a real net user /domain execution, and the IT-confirmed scheduled task is the justification; it is not a false positive, because calling it a misfire would invite weakening the rule instead of adding a narrow, owned allowlist entry for this one task.",
      fp_trap:
        "The alert rule fires on ANY execution of this command anywhere in the environment, with no allowlist for the very source this room's detection-discipline reading names explicitly: a scheduled, IT-confirmed nightly audit script. Escalating this without checking source, schedule, and IT verification is the textbook mistake this room is built to correct.",
      xp: 20,
    },

    // ── Matching task ──────────────────────────────────────────────────────
    {
      type: "matching" as const,
      id: "disc-m1",
      heading: "Match Each Discovery Technique to Its Real Example Command or API",
      instructions:
        "Match each MITRE ATT&CK technique ID from this room to a real, documented example command or API call for that technique.",
      pairs: [
        { id: "p1", left: "T1033: System Owner/User Discovery", right: "whoami, query user, net config workstation" },
        { id: "p2", left: "T1087.002: Domain Account Discovery", right: "net user /domain, Get-ADUser" },
        { id: "p3", left: "T1069.002: Permission Groups Discovery: Domain Groups", right: "net group \"domain admins\" /domain, Get-ADGroup" },
        { id: "p4", left: "T1018: Remote System Discovery", right: "net view /domain, nltest /dclist, arp -a" },
        { id: "p5", left: "T1580: Cloud Infrastructure Discovery", right: "DescribeInstances, az vm list, gcloud compute instances list" },
        { id: "p6", left: "T1526: Cloud Service Discovery", right: "Microsoft Graph / Azure Resource Manager enumeration via Stormspotter" },
        { id: "p7", left: "T1619: Cloud Storage Object Discovery", right: "ListObjectsV2, Azure List Blobs" },
        { id: "p8", left: "T1135: Network Share Discovery", right: "net view \\\\remotesystem, net share" },
      ],
      explanation:
        "This is the full technique map this room covers, host to cloud: T1033 establishes local identity, T1087.002/T1069.002 scale that to the whole domain, T1018 maps reachable machines, and T1580/T1526/T1619 are the cloud-native equivalents of the same questions asked through APIs instead of net.exe. T1135 sits apart as the final Discovery step before T1039 crosses into the Collection tactic, covered separately in this room's reading on that boundary.",
      xp: 25,
    },

    // ── Flag ──────────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "disc-f1", logTask: "disc-la2",
      prompt:
        "In the overnight API burst you investigated, the role's temporary credentials were used from somewhere its scheduled Lambda never runs. Their session name stays the same wherever they are used. Enter that session name: pivoting on it across CloudTrail, not only on the source IP, shows whether those credentials were used from anywhere else.",
      answer: "cost-report-generator",
      hint: "An assumed-role ARN ends with the role name and then one more value, set when the credentials were issued.",
      xp: 15,
    },
  ],
};

export const roomsBatch42 = [discoveryEnumerationRoom];

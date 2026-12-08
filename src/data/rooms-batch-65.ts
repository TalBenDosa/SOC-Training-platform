/**
 * Learning Rooms -- Batch 65
 *
 * Gap closed: Active Directory weak spots that defenders routinely miss. The
 * platform's active-directory, kerberos-authentication and
 * unsecured-credentials-practice rooms cover Kerberoasting, basic LLMNR
 * poisoning and GPP cpassword. Nothing taught Print Spooler coercion combined
 * with unconstrained delegation, credentials stored in AD object attributes
 * (description, info, userPassword, unixUserPassword) and how to audit them,
 * GPO permission abuse with its 5136/5145 evidence, the network and log
 * evidence of LLMNR/NBT-NS/mDNS poisoning in depth, or credentials in SYSVOL
 * scripts, unattend.xml and deployment shares beyond GPP.
 *
 * Rooms in this batch:
 *  1. ad-weak-spots
 *
 * TECHNIQUES cited in structured fields (ATT&CK v19, verified):
 *   - T1187 Forced Authentication (Credential Access): MS-RPRN coercion.
 *   - T1558 Steal or Forge Kerberos Tickets (Credential Access): the DC TGT
 *     captured on an unconstrained-delegation host.
 *   - T1552 Unsecured Credentials (Credential Access): passwords stored in AD
 *     attributes.
 *   - T1484.001 Domain or Tenant Policy Modification: Group Policy
 *     Modification (Stealth, with Privilege Escalation).
 *   - T1557.001 Adversary-in-the-Middle: Name Resolution Poisoning and SMB
 *     Relay (Credential Access, Collection).
 *   - T1552.001 Unsecured Credentials: Credentials In Files; T1552.006 Group
 *     Policy Preferences (cross-referenced, owned by batch 43).
 *
 * Fictional organisations: Marlowe Credit Union (graded tasks,
 * marlowecu.local) and Tessaly Engineering (briefing labs only,
 * tessaly.local). Lab data never repeats a graded value.
 *
 * Primary sources consulted (never shown to learners): Microsoft [MS-RPRN]
 * RpcRemoteFindFirstPrinterChangeNotificationEx (Opnum 65); Microsoft Learn
 * Kerberos unconstrained delegation and Protected Users; Microsoft guidance on
 * disabling the Print Spooler on domain controllers; Microsoft Learn events
 * 4624, 4662, 5136, 5145 and 4769; [MS-ADA3] userPassword and
 * unixUserPassword attribute definitions and dSHeuristics fUserPwdSupport;
 * Microsoft Learn Event 1644 expensive and inefficient LDAP search logging;
 * Group Policy client-side extension GUIDs and gPCMachineExtensionNames;
 * Zeek dce_rpc, dns and ntlm log documentation; Microsoft Learn LLMNR, NetBIOS
 * over TCP/IP and mDNS configuration; Microsoft Learn NTLM auditing events;
 * Windows Setup unattend.xml AutoLogon and the MDT Bootstrap.ini reference;
 * MITRE ATT&CK T1187, T1558, T1552, T1484.001 and T1557.001.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { ADW_CHANGE_CHECK } from "@/lib/missions/rooms/changeCalendarChecks";

/** Authoring helper: String.raw keeps Windows paths readable; § stands for a backtick. */
const md = (s: TemplateStringsArray, ...v: unknown[]) => String.raw(s, ...v).replace(/§/g, "`");

// Log analysis 1: the DC's machine account logs on to an unconstrained-
// delegation member server with a delegation-level token.
const dcLogonOnDelegationHost: TelemetryEvent = {
  id: "evt-adw-la1-001",
  ts: "2026-11-17T02:14:05.000Z",
  source: "windows_security",
  vendor: "Windows Security",
  event_type: "auth_success",
  severity: "high",
  mitre_technique: "T1558",
  mitre_tactic: "Credential Access",
  hostname: "MCU-APP07.marlowecu.local",
  src_ip: "10.30.0.10",
  description:
    "Network logon recorded on MCU-APP07, the legacy reporting server, for a machine account. MCU-APP07 is configured as trusted for delegation to any service.",
  raw: {
    "event.code": "4624",
    "winlog.channel": "Security",
    "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
    "winlog.computer_name": "MCU-APP07.marlowecu.local",
    "winlog.event_id": "4624",
    "winlog.event_data.SubjectUserSid": "S-1-0-0",
    "winlog.event_data.SubjectUserName": "-",
    "winlog.event_data.SubjectDomainName": "-",
    "winlog.event_data.SubjectLogonId": "0x0",
    "winlog.event_data.TargetUserSid": "S-1-5-21-3920184471-2208813790-1468252034-1001",
    "winlog.event_data.TargetUserName": "MCU-DC01$",
    "winlog.event_data.TargetDomainName": "MARLOWECU.LOCAL",
    "winlog.event_data.TargetLogonId": "0x9e44f1a",
    "winlog.event_data.LogonType": "3",
    "winlog.event_data.LogonProcessName": "Kerberos",
    "winlog.event_data.AuthenticationPackageName": "Kerberos",
    "winlog.event_data.WorkstationName": "-",
    "winlog.event_data.LogonGuid": "{6b1f9e2a-48c3-0d7e-21a5-c94f03b8e761}",
    "winlog.event_data.TransmittedServices": "-",
    "winlog.event_data.LmPackageName": "-",
    "winlog.event_data.KeyLength": "0",
    "winlog.event_data.ProcessId": "0x0",
    "winlog.event_data.ProcessName": "-",
    "winlog.event_data.IpAddress": "10.30.0.10",
    "winlog.event_data.IpPort": "50114",
    "winlog.event_data.ImpersonationLevel": "%%1840",
    "winlog.event_data.RestrictedAdminMode": "-",
    "winlog.event_data.VirtualAccount": "%%1843",
    "winlog.event_data.TargetLinkedLogonId": "0x0",
    "winlog.event_data.ElevatedToken": "%%1842",
  },
};

// Analyst choice: a honey account's description is read by the identity
// governance connector during its nightly sync.
const honeyAttributeRead: TelemetryEvent = {
  id: "evt-adw-ac1-001",
  ts: "2026-11-18T01:00:14.000Z",
  source: "windows_security",
  vendor: "Windows Security",
  event_type: "privileged_operation",
  severity: "high",
  mitre_technique: "T1552",
  mitre_tactic: "Credential Access",
  hostname: "MCU-DC02.marlowecu.local",
  it_verify_result: "confirmed",
  it_verify_message:
    "Identity team: svc-idsync is the connector account of the identity governance platform on MCU-IGA01. Its nightly full import (standard change CHG-47310) runs at 01:00 and reads description, title and manager for every user object in OU=Staff. The decoy account was created in OU=Staff on 14 Nov and was not excluded from the import; change CHG-51204 moves it to a separate OU on 19 Nov.",
  description:
    "Directory Service Access event on MCU-DC02 for the user object with GUID 7d3e91a4-2c5b-4f60-8e1d-93a6b0c4f2e7, the decoy account svc-backup-old, whose SACL audits reads of its description.",
  raw: {
    "event.code": "4662",
    "winlog.channel": "Security",
    "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
    "winlog.computer_name": "MCU-DC02.marlowecu.local",
    "winlog.event_id": "4662",
    "winlog.event_data.SubjectUserSid": "S-1-5-21-3920184471-2208813790-1468252034-6627",
    "winlog.event_data.SubjectUserName": "svc-idsync",
    "winlog.event_data.SubjectDomainName": "MARLOWECU",
    "winlog.event_data.SubjectLogonId": "0x2b7f1c4",
    "winlog.event_data.ObjectServer": "DS",
    "winlog.event_data.ObjectType": "%{bf967aba-0de6-11d0-a285-00aa003049e2}",
    "winlog.event_data.ObjectName": "%{7d3e91a4-2c5b-4f60-8e1d-93a6b0c4f2e7}",
    "winlog.event_data.OperationType": "Object Access",
    "winlog.event_data.HandleId": "0x0",
    "winlog.event_data.AccessList": "%%7684",
    "winlog.event_data.AccessMask": "0x10",
    "winlog.event_data.Properties": "%%7684 {bf967950-0de6-11d0-a285-00aa003049e2} {bf967aba-0de6-11d0-a285-00aa003049e2}",
    "winlog.event_data.AdditionalInfo": "-",
    "winlog.event_data.AdditionalInfo2": "",
  },
};

// Log analysis 2: a helpdesk account adds the Scheduled Tasks preference
// extension to a GPO linked to every branch workstation.
const gpoExtensionChange: TelemetryEvent = {
  id: "evt-adw-la2-001",
  ts: "2026-11-19T19:42:37.000Z",
  source: "windows_security",
  vendor: "Windows Security",
  event_type: "policy_modification",
  severity: "high",
  mitre_technique: "T1484.001",
  mitre_tactic: "Stealth",
  hostname: "MCU-DC01.marlowecu.local",
  description:
    "Directory Service Changes event on MCU-DC01: an attribute of the Group Policy container for 'Branch Workstations Baseline', which is linked to OU=Branches, was modified by hd-t.nkosi.",
  raw: {
    "event.code": "5136",
    "winlog.channel": "Security",
    "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
    "winlog.computer_name": "MCU-DC01.marlowecu.local",
    "winlog.event_id": "5136",
    "winlog.event_data.OpCorrelationID": "{c0a7e31d-5b29-4f84-b6d2-91e04a7c3f58}",
    "winlog.event_data.AppCorrelationID": "-",
    "winlog.event_data.SubjectUserSid": "S-1-5-21-3920184471-2208813790-1468252034-4418",
    "winlog.event_data.SubjectUserName": "hd-t.nkosi",
    "winlog.event_data.SubjectDomainName": "MARLOWECU",
    "winlog.event_data.SubjectLogonId": "0x7f2a91c",
    "winlog.event_data.DSName": "marlowecu.local",
    "winlog.event_data.DSType": "%%14676",
    "winlog.event_data.ObjectDN": "CN={4F2C9A1E-7B3D-4C8E-9A51-2E6D0B7C3F18},CN=Policies,CN=System,DC=marlowecu,DC=local",
    "winlog.event_data.ObjectGUID": "{d1e0c6b2-5a47-4e19-8c3f-60b2a9d7e415}",
    "winlog.event_data.ObjectClass": "groupPolicyContainer",
    "winlog.event_data.AttributeLDAPDisplayName": "gPCMachineExtensionNames",
    "winlog.event_data.AttributeSyntaxOID": "2.5.5.12",
    "winlog.event_data.AttributeValue": "[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]",
    "winlog.event_data.OperationType": "%%14674",
  },
};

const adWeakSpotsRoom = {
  id: "ad-weak-spots",
  title: "Active Directory Weak Spots Defenders Miss: Coercion, Stored Secrets, GPO Rights and Name Poisoning",
  description:
    "Most Active Directory compromises do not need an exploit. They use features left in a weak default or a forgotten configuration: a Print Spooler that lets any user make a domain controller authenticate on demand, a legacy server trusted for unconstrained delegation that catches the controller's ticket, a password typed into a user's description field, an edit right on a Group Policy Object, a name lookup any workstation can answer, and a script or answer file in a share that every user can read. For each weak spot this room teaches the attack mechanics, then the evidence in its native format (Security events 4624, 4662, 5136 and 5145, Directory Service event 1644, Zeek dce_rpc, dns and ntlm logs), then detection logic in Sigma, KQL and SPL, then the hardening that closes it.",
  difficulty: "advanced" as const,
  category: "Identity",
  estimatedMinutes: 105,
  xp: 410,
  icon: "🧩",
  prerequisites: ["active-directory", "kerberos-authentication"],
  tasks: [
    // ── Station 1: coercion and unconstrained delegation ────────────────────
    {
      type: "reading" as const,
      id: "adw-r1",
      heading: "Coercion Meets Unconstrained Delegation: How a DC Hands Over Its Ticket",
      content: md`Authentication coercion is making a Windows machine authenticate to a host you choose, on demand, by calling an RPC function that legitimately connects back; combined with a server trusted for unconstrained delegation, it hands an attacker a domain controller's own Kerberos ticket.
After this reading you can explain unconstrained delegation and why it caches tickets, describe the MS-RPRN "PrinterBug" call and its siblings, find delegation hosts in your domain, and walk the full chain from a normal user to DCSync.

### Unconstrained delegation in one paragraph

Delegation lets a service act as the user who connected to it, for example a web server reading a database as that user. There are three kinds. **Unconstrained** delegation is the oldest: the computer account carries the TRUSTED_FOR_DELEGATION flag (userAccountControl bit 0x80000, decimal 524288). When anyone authenticates with Kerberos to a service on that computer, the domain controller marks the service ticket OK-AS-DELEGATE, the client includes a forwardable copy of its own TGT (ticket-granting ticket) in the request, and LSASS on the server keeps that TGT so the service can request tickets as the client to ANY service. **Constrained** delegation (msDS-AllowedToDelegateTo) limits the services; **resource-based constrained delegation** (msDS-AllowedToActOnBehalfOfOtherIdentity) lets the target decide who may delegate to it.

An analogy: unconstrained delegation is handing the valet your whole key ring, house keys included, so he can park the car. Whoever controls the valet stand holds a copy of every key ring handed over.

Domain controllers are trusted for unconstrained delegation by design. Any OTHER computer with the flag is a high-value target, because anyone with local administrator rights on it can read the TGTs cached in its memory.

§§§
# Every computer trusted for unconstrained delegation, DCs removed
Get-ADComputer -Filter { TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516 } -Properties TrustedForDelegation, servicePrincipalName, OperatingSystem

# The same as a raw LDAP filter (the bitwise-AND matching rule)
(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516)))
§§§

### Coercion: the PrinterBug

The Print System Remote Protocol (MS-RPRN) has a function, **RpcRemoteFindFirstPrinterChangeNotificationEx** (opnum 65), that asks a print server to send change notifications to a client. The caller supplies the client's name. The target's Print Spooler then connects back to that name over SMB and authenticates as its own machine account. Any authenticated domain user can make the call, through the §\pipe\spoolss§ named pipe, to any host where the Spooler service runs, and for years it ran by default on domain controllers.

Public tools wrap it: SpoolSample, printerbug.py and Coercer. It has siblings that do the same through other protocols: MS-EFSR (the PetitPotam family, EfsRpcOpenFileRaw and related calls), MS-DFSNM (NetrDfsRemoveStdRoot) and MS-FSRVP. ATT&CK files all of them under T1187 Forced Authentication.

### The chain

1. The attacker gets local administrator on a member server trusted for unconstrained delegation (a legacy app server, say) and starts watching its LSASS (Local Security Authority Subsystem Service) ticket cache (a tool such as Rubeus in monitor mode).
2. From any domain account, the attacker calls RpcRemoteFindFirstPrinterChangeNotificationEx on a domain controller, naming the delegation server as the client.
3. The DC's Spooler connects to the delegation server and authenticates with Kerberos as the DC's machine account, for example DC01$. Because the target is trusted for unconstrained delegation, DC01$'s TGT travels with the request and is cached.
4. The attacker extracts DC01$'s TGT from memory and injects it into their own session (pass-the-ticket).
5. A DC machine account holds the directory replication rights, so the attacker runs DCSync (a replication request that asks a DC for password data, the way another DC would) and receives every password hash in the domain, including krbtgt.

Coercion has a second common payoff that needs no delegation host: relaying the coerced NTLM authentication to another service, such as an AD CS web enrollment page. The same coercion evidence in the next reading applies to both.

### Why this matters in an investigation

- **Question it answers:** "Could an ordinary user have made a domain controller hand over its ticket?" Yes, if the Print Spooler runs on the DC and any non-DC computer is trusted for unconstrained delegation.
- **First pivots:** list delegation hosts with the query above, then check each one's logons from DC machine accounts (DC01$) and its EDR for ticket-extraction tools.
- **Pitfall:** treating a DC machine account logging on to a member server as routine noise. On an unconstrained-delegation host, that logon leaves the DC's TGT in memory.`,
      diagram: "sequenceDiagram\n  participant U as Any domain user\n  participant DC as DC01 Print Spooler\n  participant D as Delegation server (unconstrained)\n  participant K as KDC on DC01\n  U->>DC: RpcRemoteFindFirstPrinterChangeNotificationEx via pipe spoolss, client = D\n  DC->>K: TGS-REQ for a service on D as DC01$\n  K-->>DC: service ticket marked OK-AS-DELEGATE\n  DC->>D: SMB auth with service ticket plus forwarded DC01$ TGT\n  Note over D: LSASS caches DC01$ TGT\n  D->>K: attacker reuses DC01$ TGT\n  D->>DC: DCSync replication request as DC01$",
      diagramCaption: "PrinterBug coercion into an unconstrained-delegation host",
      image: {
        src: "/lesson-images/ad/coercion-delegation-flow.svg",
        alt: "Flow of a coercion attack: a domain user calls the print spooler RPC on the domain controller, the controller authenticates to a member server trusted for unconstrained delegation, its forwarded TGT is cached in that server's LSASS, and the attacker reuses the ticket to replicate secrets from the directory",
        caption: "Two weak defaults in one chain: a Spooler that answers anyone, and a server that keeps a copy of every TGT it is given.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Why is a member server trusted for unconstrained delegation dangerous once a domain controller authenticates to it?",
        options: [
          "The DC's forwardable TGT is sent with the request and cached in the server's LSASS, where a local admin can take it and act as the DC",
          "The server receives the DC's NTLM hash in the SMB session setup and stores it in the registry, where any domain user can read it",
          "The server becomes a domain controller for the duration of the session, so it can replicate directory secrets with its own account",
          "The DC disables Kerberos pre-authentication for the server's account, so anyone can request and crack the server's AS-REP offline",
        ],
        answer: 0,
        explanation: "With unconstrained delegation the client's TGT travels inside the service request and LSASS keeps it, so whoever is admin on that server can reuse the DC's TGT. Kerberos does not hand over an NTLM hash, and nothing is written to the registry. The server never becomes a DC; it borrows the DC account's identity through the stolen ticket. Pre-authentication settings are unrelated to delegation.",
      },
      xp: 5,
    },
    {
      type: "reading" as const,
      id: "adw-r2",
      heading: "PrinterBug Evidence, Detection and Hardening",
      content: md`The coercion-plus-delegation chain leaves evidence in four places: the coerced domain controller, the delegation server, the network, and the replication that follows.
After this reading you can name each native record, write detections for them in Sigma, KQL and SPL, and list the hardening that removes each link.

### On the coerced DC: the spoolss pipe

With "Audit Detailed File Share" enabled, opening the pipe writes Event 5145 on the DC:

§§§
EventID            5145   (A network share object was checked to see whether client can be granted desired access)
SubjectUserName    j.doe
SubjectDomainName  EXAMPLE
IpAddress          10.20.40.15
IpPort             51322
ShareName          \\*\IPC$
ShareLocalPath     (empty for IPC$)
RelativeTargetName spoolss
AccessMask         0x3
AccessList         %%4416 %%4417
§§§

IPC$ access in general is noisy, but RelativeTargetName spoolss on a DOMAIN CONTROLLER, from a workstation, is not: print clients talk to print servers, not to DCs. The same caller also appears in a 4624 logon type 3 on the DC from that IP just before.

### On the delegation server: the DC logs on

Event 4624 on the member server, with three details that together are rare:

§§§
TargetUserName             DC01$
LogonType                  3
AuthenticationPackageName  Kerberos
IpAddress                  10.20.0.10        (the DC)
ImpersonationLevel         %%1840            (Delegation)
§§§

A DC's machine account seldom logs on to an application server at all; ImpersonationLevel Delegation (%%1840, against %%1833 Impersonation) means a forwardable TGT came with it. On the DC side, a 4769 shows DC01$ requesting a service ticket for the server's account. Tools that read tickets from LSASS add process access to lsass.exe (Sysmon 10) on the server.

### On the network: Zeek

Zeek decodes the RPC call. dce_rpc.log fields are ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, rtt, named_pipe, endpoint and operation:

§§§
1763345632.104  CxT2aQ1  10.20.40.15  51322  10.20.0.10  445  0.000611  \pipe\spoolss  spoolss  RpcRemoteFindFirstPrinterChangeNotificationEx
§§§

Then conn.log shows the DC opening TCP 445 to the delegation server within a second or two: a DC initiating SMB to a member server is itself unusual.

### What follows: replication from the wrong address

With the TGT the attacker runs DCSync. On a DC that writes Event 4662 with AccessMask 0x100 (Control Access) and Properties containing DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2) and DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2). The usual DCSync rule ("replication by a non-DC account") does NOT fire here, because the account IS a DC. The tell is the source: the 4624 that opened the session came from the delegation server's IP, not from another DC.

### Detection logic

Sigma, for the coerced DC:

§§§
title: Print spooler pipe opened on a domain controller
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\*\IPC$'
    RelativeTargetName: 'spoolss'
  condition: selection
fields: [SubjectUserName, IpAddress]
level: high
# Deploy only to the domain controllers' Security logs.
§§§

KQL, for the delegation server side:

§§§
let DCs = dynamic(["DC01$", "DC02$"]);
SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "Kerberos" and ImpersonationLevel == "%%1840"
| where TargetUserName in~ (DCs)
| where Computer !startswith "DC0"
| project TimeGenerated, Computer, TargetUserName, IpAddress
§§§

SPL, for the network:

§§§
index=zeek sourcetype=zeek_dce_rpc endpoint=spoolss operation="RpcRemoteFindFirstPrinterChangeNotification*"
| lookup dc_hosts.csv ip AS id.resp_h OUTPUT is_dc
| where is_dc="true"
| stats count values(id.orig_h) AS callers BY id.resp_h
§§§

### Hardening, link by link

- **Turn the Spooler off on domain controllers** and on every server that does not print (§Stop-Service Spooler; Set-Service Spooler -StartupType Disabled§, or the policy "Allow Print Spooler to accept client connections" set to Disabled where local printing must stay).
- **Remove unconstrained delegation** from every computer except DCs; move the application to constrained delegation or resource-based constrained delegation. Treat any host that keeps it as Tier 0.
- **Protect privileged user accounts**: members of Protected Users, and accounts flagged "Account is sensitive and cannot be delegated", never have their TGTs forwarded, so an admin who logs on to a delegation server does not leave a usable TGT behind. This does not protect computer accounts such as DC01$; for those the first two fixes are what count.
- **Block the other coercion paths** where a service must stay on: RPC filters (netsh rpc filter) on the MS-RPRN and MS-EFSR interfaces, and patches for the EFS calls.
- **Stop the relay payoff**: SMB signing, LDAP signing and channel binding, and Extended Protection for Authentication on web services such as AD CS enrollment.

### Why this matters in an investigation

- **Work the chain in order:** the spoolss call on the DC, the DC's logon on the delegation server, then replication from a non-DC address. Each link you confirm tells you how far the attacker got.
- **Blast radius:** if the replication step happened, treat every hash as stolen, krbtgt included, and plan the double krbtgt reset.
- **Pitfall:** stopping at the first link. Coercion without a delegation host or a relay target achieves nothing; coercion with one is a domain compromise.`,
      image: {
        src: "/lesson-images/ad/printerbug-evidence-map.svg",
        alt: "Evidence map for the coercion chain: Event 5145 on the domain controller for the spoolss pipe, a Zeek dce_rpc record of the printer notification call, a Zeek conn record of the controller opening SMB to the delegation server, Event 4624 with delegation impersonation on that server, and Event 4662 replication rights used from the server's address",
        caption: "Four places, five records. Any one can be missed; together they tell the whole chain.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Which field in a 4624 on the delegation server shows that a forwardable TGT arrived with the logon?",
        options: [
          "ImpersonationLevel with the value %%1840, which Windows renders as Delegation rather than Impersonation",
          "LogonProcessName with the value Kerberos, which Windows only writes when the client forwards its own TGT",
          "ElevatedToken with the value %%1842, which marks a token built from a TGT forwarded by the connecting client",
          "TargetLinkedLogonId with the value 0x0, which shows that the session was created from a forwarded TGT",
        ],
        answer: 0,
        explanation: "%%1840 is the Delegation impersonation level, which means the server received credentials it can use onward, here the forwarded TGT. Every Kerberos network logon shows LogonProcessName Kerberos, forwarded or not. ElevatedToken %%1842 (Yes) is about administrative token elevation. TargetLinkedLogonId 0x0 only says the logon has no linked split-token session.",
      },
      xp: 5,
    },
    {
      type: "log_analysis" as const,
      id: "adw-la1",
      heading: "Investigate: The Controller Logs On to the Reporting Server",
      context:
        "Marlowe Credit Union's SIEM raised 'Domain controller machine account logs on to a member server' at 02:14 on MCU-APP07, a legacy reporting server. A 2019 change made MCU-APP07 trusted for delegation to any service for an old reporting product. 10.30.0.10 is MCU-DC01.",
      event: dcLogonOnDelegationHost,
      questions: [
        {
          question: "Which reading of this record is supported by its fields?",
          options: [
            "MCU-DC01's machine account made a Kerberos network logon to MCU-APP07 at delegation level, so the DC's TGT is now cached in MCU-APP07's LSASS",
            "A user on MCU-DC01 browsed a share on MCU-APP07 with NTLM, and the empty WorkstationName shows the user typed the server's IP address",
            "MCU-APP07 performed a routine Group Policy refresh from MCU-DC01, which always logs the DC account on the member server at delegation level",
            "MCU-DC01 replicated the directory to MCU-APP07, because a machine account logon with Kerberos from a DC is how replication partners connect",
          ],
          answer: 0,
          explanation:
            "TargetUserName MCU-DC01$, LogonType 3, Kerberos as the package, IpAddress 10.30.0.10 and ImpersonationLevel %%1840 (Delegation) on a host trusted for unconstrained delegation mean the DC's forwarded TGT arrived and is cached. The package is Kerberos, not NTLM, and the account is the DC's machine account, not a user. Group Policy refresh is the member contacting the DC, not the DC logging on to the member. MCU-APP07 is not a domain controller, so there is no replication partnership.",
          xp: 20,
        },
        {
          question: "What should you do next?",
          options: [
            "Look on MCU-DC01 for a 5145 spoolss access and Zeek dce_rpc call just before 02:14, check for 4662 replication sessions opened from MCU-APP07's IP, and isolate MCU-APP07 as possibly compromised",
            "Remove the delegation flag from MCU-APP07 and close the alert, because without the flag no future DC logon will forward a TGT, which ends the risk",
            "Reset MCU-DC01's machine account password from the DC itself and close the case, since the stolen TGT becomes useless the moment that password changes",
            "Disable the Print Spooler on MCU-APP07, because the spooler on the delegation server is the component that issued the coercion call to MCU-DC01",
          ],
          answer: 0,
          explanation:
            "First establish how the DC was made to connect (5145 and dce_rpc on the DC give the caller and source), then whether the ticket was used (replication from MCU-APP07's address), and contain the host where the ticket sits. Removing the flag is part of hardening, but it does nothing about a TGT already stolen and maybe already used. A TGT stays valid until it expires (10 hours by default), so a machine password reset alone does not end the case, and if DCSync happened the response is much larger. The coercion call targets the DC's Spooler; the delegation server's Spooler plays no part.",
          xp: 20,
        },
      ],
    },
    {
      type: "ordering" as const,
      id: "adw-o1",
      heading: "Rebuild the Coercion Chain in Order",
      instructions:
        "Order the steps of a PrinterBug coercion into an unconstrained-delegation server, from the attacker's first foothold to the domain-wide result.",
      items: [
        { id: "admin", text: "The attacker gains local administrator on a member server trusted for unconstrained delegation and watches its ticket cache" },
        { id: "call", text: "From an ordinary domain account the attacker calls RpcRemoteFindFirstPrinterChangeNotificationEx on a DC, naming that server" },
        { id: "auth", text: "The DC's Spooler authenticates to the server with Kerberos as the DC's machine account, forwarding its TGT" },
        { id: "steal", text: "The attacker extracts the DC account's TGT from the server's LSASS and injects it into their own session" },
        { id: "sync", text: "Acting as the DC account, the attacker requests directory replication and receives the domain's password hashes" },
      ],
      correct_order: ["admin", "call", "auth", "steal", "sync"],
      explanation:
        "Admin rights on the delegation server come first, otherwise the cached TGT cannot be read. The coercion call makes the DC authenticate; the authentication is what delivers the TGT; extraction and pass-the-ticket turn the ticket into a usable identity; replication rights of the DC account then give DCSync. Coercing before controlling the server would hand the TGT to a machine the attacker cannot read.",
      xp: 30,
    },
    {
      type: "question" as const,
      id: "adw-q1",
      question:
        "After the MCU-APP07 alert, Marlowe's IT manager proposes one fix: 'add every administrator to Protected Users and we are done'. Which response is accurate?",
      options: [
        "Protected Users stops members' TGTs being forwarded, which protects admins, but it does not protect the DC's machine account; the Spooler on DCs and unconstrained delegation on MCU-APP07 must also go",
        "It is complete, because Protected Users membership for administrators also stops domain controllers from authenticating to any server trusted for unconstrained delegation",
        "It is the wrong control entirely, because Protected Users only affects NTLM logons and has no effect on how Kerberos tickets are forwarded or cached on servers",
        "It is complete once the DC computer accounts are added to Protected Users as well, since the group then blocks every coercion call made to those DCs",
      ],
      answer: 0,
      explanation:
        "Protected Users (like 'Account is sensitive and cannot be delegated') prevents its members' TGTs from being delegated, so an admin logging on to MCU-APP07 leaves no usable TGT, but the attack here used MCU-DC01$'s ticket. Disabling the Spooler on DCs removes the coercion, and removing unconstrained delegation removes the ticket cache. Protected Users does not change how DCs authenticate. It affects Kerberos heavily (no delegation, no DES or RC4, short TGT lifetime), not only NTLM. Computer accounts are not meant to be members, and membership does not block RPC calls.",
      xp: 25,
    },

    // ── Station 2: secrets in object attributes ─────────────────────────────
    {
      type: "reading" as const,
      id: "adw-r3",
      heading: "Passwords in Plain Sight: description, info, userPassword and unixUserPassword",
      content: md`Some Active Directory attributes end up holding passwords: the free-text description and info fields, and the userPassword and unixUserPassword attributes kept for older UNIX and LDAP integrations. Who can read them depends on the directory's permissions, and in many domains the first three are readable by every authenticated user.
After this reading you can name each attribute and why it leaks, recognize the LDAP queries attackers use to find them, audit your own directory with PowerShell, and detect the searching with Event 1644 and with Event 4662, which a SACL (system access control list, the audit part of an object's security descriptor) turns on.

### Where the secrets hide

| Attribute | What it is | Why passwords end up there |
|---|---|---|
| description | Free text shown in the General tab of ADUC (Active Directory Users and Computers) | "Temp pw Spring!2026, change at logon", service-account notes |
| info | The Notes box on ADUC's Telephones tab | Helpdesk notes, vendor account details |
| userPassword | An LDAP-standard (RFC 2256) attribute | Written by LDAP-based apps and scripts that expect it to be the password |
| unixUserPassword | From Identity Management for UNIX (RFC 2307 era), schema GUID 612cb747-c0e8-4f92-9221-fdd5f15b550d | Crypt hashes or cleartext for UNIX logins |

None of these is the real AD password (that lives in unicodePwd, which cannot be read over LDAP). But by default AD treats userPassword as an ordinary attribute: whatever a tool writes into it is stored as written and returned to anyone allowed to read it. Only when the ninth character of the forest's dSHeuristics value (fUserPwdSupport) is set to 1 does AD treat userPassword as a write-only alias of the real password.

Who can read them is a question of permissions, so check rather than assume. description, info and userPassword are not marked confidential, so any account with Read Property on them gets the value. In many domains that is every authenticated user, through "Read all properties" grants such as the one the Pre-Windows 2000 Compatible Access group holds on user objects, or through broad delegations; there, one phished account is enough. unixUserPassword is different: from the Windows Server 2008 schema onward it is marked confidential (searchFlags 0x80), so only accounts with Control Access on it (Domain Admins and anyone granted full control or all extended rights on the object) can read it, and an ordinary user's search cannot even match on it. It still matters, because over-broad delegations are common and every admin or compromised privileged account can read it.

### How attackers find them

Every method is an ordinary LDAP search by any domain account: no failed logons, no exploit.

§§§
ldapsearch -H ldap://dc01.example.local -D "j.doe@example.local" -W -b "DC=example,DC=local" "(&(objectCategory=person)(description=*pass*))" sAMAccountName description
ldapsearch ... "(|(userPassword=*)(unixUserPassword=*))" sAMAccountName userPassword unixUserPassword
Get-DomainUser -Properties samaccountname, description, info | Where-Object { $_.description -or $_.info }
nxc ldap dc01.example.local -u j.doe -p '...' -M get-desc-users
nxc ldap dc01.example.local -u j.doe -p '...' -M get-userPassword
§§§

Collectors such as BloodHound and ldapdomaindump pull description for every object too, so one collection run gives the attacker the whole list to read offline.

### Auditing your own directory

§§§
# Free-text fields that mention a password
Get-ADUser -LDAPFilter "(|(description=*pass*)(description=*pwd*)(description=*kennwort*)(info=*pass*)(info=*pw*))" -Properties description, info |
  Select-Object SamAccountName, Enabled, description, info

# Any object, any class, holding the two password attributes
Get-ADObject -LDAPFilter "(|(userPassword=*)(unixUserPassword=*))" -Properties userPassword, unixUserPassword |
  ForEach-Object {
    [pscustomobject]@{
      Object = $_.DistinguishedName
      Class  = $_.ObjectClass
      Value  = if ($_.userPassword) { [System.Text.Encoding]::UTF8.GetString($_.userPassword) } else { '(unixUserPassword set)' }
    }
  }
§§§

userPassword comes back as a byte array, which is why the second query decodes it. Use Get-ADObject rather than Get-ADUser for the password attributes, because contacts, computers and inetOrgPerson objects can carry them too. Every hit means: rotate the real password of that account, clear the attribute, and fix the process that wrote it.

### Detecting the search: Event 1644

A domain controller can log the LDAP searches it serves. Set §HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics§ "15 Field Engineering" to 5, and Event 1644 appears in the Directory Service log for searches that are expensive, inefficient or slow (thresholds under NTDS\Parameters, such as "Expensive Search Results Threshold" and "Inefficient Search Results Threshold"). A leading-wildcard substring filter like §(description=*pass*)§ cannot use an index, visits every user and returns a few, which is exactly what "inefficient" means:

§§§
Event ID   1644   (Microsoft-Windows-ActiveDirectory_DomainService, Field Engineering)
Client:              10.20.40.15:53311
Starting node:       DC=example,DC=local
Filter:              ( &  (objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=example,DC=local)  (description=*pass*) )
Search scope:        subtree
Attribute selection: [all_with_list]sAMAccountName,description
Visited entries:     2214
Returned entries:    3
§§§

The Filter line is the detection: alert on searches for *pass*, *pwd*, userPassword=* or unixUserPassword=* from anything that is not your own audit host.

### Detecting the read: SACLs and Event 4662

Event 4662 ("An operation was performed on an object") is written only when the object's SACL asks for it and "Audit Directory Service Access" is on. Auditing reads of description on every user would bury the log, so the practical design is a decoy: a believable account whose description holds a fake password, with a SACL auditing Read Property on description. Any 4662 for that object is someone reading it:

§§§
ObjectServer   DS
ObjectType     %{bf967aba-0de6-11d0-a285-00aa003049e2}        (user class)
ObjectName     %{<objectGUID of the decoy>}
AccessList     %%7684                                          (Read Property)
AccessMask     0x10
Properties     %%7684 {bf967950-0de6-11d0-a285-00aa003049e2} {bf967aba-0de6-11d0-a285-00aa003049e2}
§§§

bf967950-... is the description attribute's schemaIDGUID (userPassword is bf967a6e-..., info is bf96793e-...). The source IP is not in 4662; join it to the 4624 with the same SubjectLogonId. Exclude, by account and schedule, the tools that legitimately read every object (identity sync, backup, inventory), or the decoy will fire on them every night.

### Hardening

Remove the values and rotate the real passwords; stop processes that write them; use group Managed Service Accounts and Windows LAPS instead of shared passwords; mark sensitive custom attributes confidential (searchFlags 0x80) so only privileged readers see them; set fUserPwdSupport if userPassword must be used as a real password alias; and rerun the audit queries on a schedule.

### Why this matters in an investigation

- **Question it answers:** "Did someone harvest passwords from the directory itself?" Event 1644 (expensive or inefficient LDAP searches, when diagnostics are on) and 4662 on audited attributes show the search and the read.
- **Next steps:** list every account whose description, info, userPassword or unixUserPassword holds a secret, rotate those passwords, then check each account's logons since the secret was written.
- **Pitfall:** assuming a password in a description field is stale. Test nothing yourself; ask the owner and rotate anyway.`,
      image: {
        src: "/lesson-images/ad/ldap-attribute-secrets.svg",
        alt: "A user object card with its attributes: description and info holding typed notes, userPassword and unixUserPassword holding stored values, unixUserPassword marked confidential, and unicodePwd shown as never readable over LDAP; arrows show an attacker's LDAP search reading the attributes its ACL allows and the domain controller logging Event 1644 for the search and Event 4662 for a read audited by a SACL",
        caption: "unicodePwd cannot be read. Four other attributes can be, by whoever the ACL allows, and people put passwords in them.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "Why does an attacker's search for (description=*pass*) tend to appear in Event 1644 when field-engineering logging is on?",
        options: [
          "A leading-wildcard substring filter cannot use an index, so it visits every user and returns few, which crosses the inefficient-search threshold",
          "Every search that names the description attribute is logged by default because description is marked as a confidential attribute",
          "Event 1644 records every LDAP bind made with an ordinary user account, and the search can only run after such a bind",
          "The search triggers the SACL on each user object it visits, and Event 1644 is the summary written after those 4662 events",
        ],
        answer: 0,
        explanation: "1644 logs searches that are expensive, inefficient or slow; an unindexed *pass* substring search visits many entries and returns few, which is the inefficient pattern. description is not confidential by default. 1644 records searches, not binds. 4662 comes only from SACLs and is a separate event, not something 1644 summarizes.",
      },
      xp: 5,
    },
    {
      type: "query_fill" as const,
      id: "adw-qf1",
      heading: "Audit Marlowe's Directory for Stored Passwords",
      language: "powershell" as const,
      context:
        "Before the auditors arrive, audit marlowecu.local yourself. The first command lists user accounts whose free-text fields mention a password. The second must find every object of ANY class that has a value in the two stored-password attributes, not only user objects.",
      template:
        "Get-ADUser {{param}} \"(|(description=*pass*)(description=*pwd*)(info=*pass*))\" -Properties description, info |\n  Select-Object SamAccountName, description, info\n\n{{cmdlet}} -LDAPFilter \"(|({{attr}}=*)(unixUserPassword=*))\" -Properties userPassword, unixUserPassword |\n  Select-Object DistinguishedName, ObjectClass",
      blanks: [
        { id: "param", answers: ["-LDAPFilter"], placeholder: "parameter that takes a raw LDAP filter" },
        { id: "cmdlet", answers: ["Get-ADObject"], placeholder: "cmdlet that returns objects of any class" },
        { id: "attr", answers: ["userPassword"], placeholder: "the RFC 2256 password attribute" },
      ],
      explanation:
        "-LDAPFilter passes an LDAP filter string straight to the DC, which is how the substring searches on description and info are written. Get-ADObject returns objects of every class, so contacts, computers and inetOrgPerson objects holding a stored password are found too; Get-ADUser would miss them. userPassword is the RFC 2256 attribute that AD stores as written unless fUserPwdSupport is set, and unixUserPassword is its UNIX-integration sibling. -Filter takes PowerShell-style expressions, not an LDAP string.",
      xp: 30,
    },
    ADW_CHANGE_CHECK,
    {
      type: "analyst_choice" as const,
      id: "adw-ac1",
      heading: "Triage: The Decoy Account Was Read at 01:00",
      scenario:
        "Marlowe planted a decoy account, svc-backup-old, with a fake password in its description and a SACL auditing reads of that attribute. Its rule fired on MCU-DC02. Decoy alerts are usually high-fidelity. You matched the read to a change record in the calendar. Read the event and the identity team's answer when you verify with IT before choosing a verdict.",
      event: honeyAttributeRead,
      correct_verdict: "benign_true_positive",
      explanation:
        "The 4662 is real: svc-idsync read the decoy's description (Read Property %%7684 on the description schemaIDGUID bf967950-...). But the reader is the identity platform's documented connector account, the time matches its nightly 01:00 full import, standard change CHG-47310 authorizes that import, and the identity team confirms the decoy sits in the OU that import reads and will be moved under CHG-51204. The rule fired on exactly what it was built to catch, a read of the decoy, and the read is authorized: a benign true positive. Record the change and make sure the exclusion is by account AND schedule, so a read by svc-idsync at 15:00 or from another host would still alert. It is not a false positive, because nothing misfired.",
      fp_trap:
        "Decoy rules are rarely wrong, which pushes toward escalation by reflex. The discriminators are who read it (a known bulk reader), when (its schedule) and whether the decoy was placed where that reader looks. Escalating would page the identity team for their own nightly job.",
      xp: 25,
    },

    // ── Station 3: GPO rights ───────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "adw-r4",
      heading: "GPO Permission Abuse: Write Access on a Policy Is Code Execution",
      content: md`A Group Policy Object is two things kept in step: a groupPolicyContainer object in Active Directory and a folder of files in SYSVOL, and anyone who can write to either can make every computer the GPO applies to run their command as SYSTEM.
After this reading you can describe both halves, find who has write access, explain the scheduled-task and startup-script abuses, read the 5136 and 5145 evidence, and write detections and hardening for it.

### The two halves

| Half | Where | What matters in it |
|---|---|---|
| Group Policy Container (GPC) | §CN={GUID},CN=Policies,CN=System,DC=...§ in AD | versionNumber, gPCFileSysPath, gPCMachineExtensionNames, gPCUserExtensionNames, and the object's ACL |
| Group Policy Template (GPT) | §\\domain\SYSVOL\domain\Policies\{GUID}\§ | GPT.INI (with a Version line), Machine\ and User\ folders, Preferences XML, Scripts and scripts.ini |

The GUID is the same in both. The extension-names attributes list which client-side extensions (CSEs) a computer must run for this GPO, as pairs of GUIDs. A computer at its next refresh (every 90 minutes with a random offset of up to 30 for members, every 5 minutes for DCs) sees the version change, runs the listed extensions and reads their files from SYSVOL.

### Who can write

Rights that matter on the GPC: GenericAll, GenericWrite, WriteProperty, WriteDacl and WriteOwner; on the GPT folder: NTFS write. They are granted on purpose ("helpdesk can edit the printer GPO") and forgotten, or inherited by accident. BloodHound draws them as edges into the GPO; defenders read them directly:

§§§
Get-GPPermission -Name "Branch Printers" -All | Where-Object Permission -match "Edit|Custom"
(Get-Acl "AD:CN={GUID},CN=Policies,CN=System,DC=example,DC=local").Access |
  Where-Object ActiveDirectoryRights -match "Write|GenericAll" | Select-Object IdentityReference, ActiveDirectoryRights
icacls "\\example.local\SYSVOL\example.local\Policies\{GUID}"
§§§

### The abuse

**Immediate scheduled task.** The attacker writes §Machine\Preferences\ScheduledTasks\ScheduledTasks.xml§ with an ImmediateTaskV2 element (run once, as NT AUTHORITY\System), adds the Scheduled Tasks CSE pair §[{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]§ to gPCMachineExtensionNames, and increments versionNumber and the GPT.INI Version. Public tools (SharpGPOAbuse with --AddComputerTask, pyGPOAbuse) do all three in one go.

**Startup script.** Write a script under §Machine\Scripts\Startup\§, reference it in §Machine\Scripts\scripts.ini§ (§0CmdLine=§ and §0Parameters=§), add the Scripts CSE pair §[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]§, and bump the version. It runs as SYSTEM at the next boot.

Other variants add a user to local Administrators through Restricted Groups or change a security setting. ATT&CK: T1484.001 Group Policy Modification.

### The evidence

On the DC, "Audit Directory Service Changes" writes Event 5136 for each attribute change on the GPC:

§§§
EventID                   5136
SubjectUserName           helpdesk-x
ObjectDN                  CN={GUID},CN=Policies,CN=System,DC=example,DC=local
ObjectClass               groupPolicyContainer
AttributeLDAPDisplayName  gPCMachineExtensionNames
AttributeValue            [...][{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]
OperationType             %%14674   (Value Added; %%14675 is Value Deleted)
§§§

A versionNumber change arrives as a pair: %%14675 for the old value, %%14674 for the new. On the DC that holds SYSVOL, Event 5145 with ShareName §\\*\SYSVOL§, RelativeTargetName ending §\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml§ and AccessList containing §%%4417§ (WriteData) records the file write. On each target computer: Microsoft-Windows-GroupPolicy/Operational 4016 and 5016 for the Scheduled Tasks extension starting and finishing, then Security 4698 (a scheduled task was created) and the task's process, all within one refresh cycle.

### Detection logic

Sigma for the SYSVOL write:

§§§
title: Scheduled task preference written into a GPO
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 5145
    ShareName: '\\*\SYSVOL'
    RelativeTargetName|endswith: '\ScheduledTasks\ScheduledTasks.xml'
    AccessList|contains: '%%4417'
  condition: selection
level: high
§§§

SPL for GPC changes, rare per account:

§§§
source="XmlWinEventLog:Security" EventCode=5136 ObjectClass=groupPolicyContainer
| stats values(AttributeLDAPDisplayName) AS attributes, values(ObjectDN) AS gpos, count BY SubjectUserName
| lookup gpo_admins.csv account AS SubjectUserName OUTPUT approved
| where isnull(approved)
§§§

The pattern that ties it together: gPCMachineExtensionNames gaining the Scheduled Tasks or Scripts pair, a SYSVOL write to the matching file by the same account, then 4698 on many computers at once.

### Hardening

Review GPO delegation and remove edit rights nobody needs; let only Tier 0 administrators edit GPOs linked to the Domain Controllers OU or to admin workstations; check SYSVOL folder ACLs match the GPC ACLs; run GPO changes through change control and back up and diff GPOs (Get-GPOReport) so a change can be read before it is trusted; alert on 5136 for groupPolicyContainer by anyone outside the GPO administrators.

### Why this matters in an investigation

- **Question it answers:** "Who could have pushed this command to every machine?" Anyone with write rights on the GPO's container or its SYSVOL folder, not only Domain Admins.
- **Evidence order:** 5136 on the groupPolicyContainer (who changed it), 5145 on SYSVOL (which file was written), then 4698 or new services on the computers that applied it.
- **Pitfall:** checking only the GPO's settings report. The change can sit in a file in SYSVOL that the report summarizes badly; compare the files themselves with a known-good copy.`,
      image: {
        src: "/lesson-images/ad/gpo-two-halves.svg",
        alt: "The two halves of a Group Policy Object: the container object in Active Directory with its versionNumber and extension-name attributes, and the template folder in SYSVOL with GPT.INI and the ScheduledTasks.xml preference file; write points an attacker uses are marked, with Event 5136 logged for the container change and Event 5145 for the SYSVOL write, and Event 4698 on the computers that apply it",
        caption: "Same GUID, two places to write. Each write leaves its own event.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "An account adds the Scheduled Tasks extension pair to a GPO's gPCMachineExtensionNames. What does that change make computers do?",
        options: [
          "Run the Scheduled Tasks extension for this GPO at their next refresh, which reads ScheduledTasks.xml from the GPO's SYSVOL folder",
          "Delete every scheduled task that is not defined in this GPO, which is why the change is used to remove an EDR's update task",
          "Send their own scheduled-task list to the DC at the next refresh, so the GPO can compare it against an approved baseline",
          "Nothing until an administrator links the GPO again, because extension changes only take effect when gPLink is rewritten",
        ],
        answer: 0,
        explanation: "gPCMachineExtensionNames tells clients which client-side extensions to run for this GPO; with the Scheduled Tasks pair present, they process the Preferences ScheduledTasks.xml from SYSVOL at the next refresh. The extension creates or updates tasks defined in the XML; it does not delete unrelated tasks. Clients do not report task lists to the DC. An existing link keeps applying; nothing needs relinking.",
      },
      xp: 5,
    },
    {
      type: "log_analysis" as const,
      id: "adw-la2",
      heading: "Investigate: A Helpdesk Account Changes a Branch GPO",
      context:
        "Marlowe's SIEM flagged a 5136 on MCU-DC01 at 19:42. 'Branch Workstations Baseline' is linked to OU=Branches (about 340 workstations). In 2023 the helpdesk group was granted Edit settings on it to manage printer mappings through the Printers preference.",
      event: gpoExtensionChange,
      questions: [
        {
          question: "What does this change do, and why does it matter?",
          options: [
            "It adds the Scheduled Tasks client-side extension to the GPO, so every branch workstation will process ScheduledTasks.xml from its SYSVOL folder at the next refresh",
            "It links the GPO to a new organizational unit, so branch workstations will start applying the baseline for the first time at their next restart",
            "It removes the printer preference extension from the GPO, so branch workstations will lose their printer mappings at the next Group Policy refresh",
            "It changes the GPO's SYSVOL path to a share on another server, so workstations will fetch every policy file from that server from now on",
          ],
          answer: 0,
          explanation:
            "AttributeLDAPDisplayName gPCMachineExtensionNames with OperationType %%14674 (Value Added) and the pair {AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72} means the Scheduled Tasks extension is now listed, so all 340 linked workstations will run whatever ScheduledTasks.xml defines, as SYSTEM. Linking changes gPLink on the OU, not this attribute. The value was added, not removed, and it is the tasks pair, not printers. The SYSVOL path is gPCFileSysPath, which was not changed.",
          xp: 20,
        },
        {
          question: "What is the most important next step?",
          options: [
            "Read the GPO's Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml now, check 5145 SYSVOL writes by hd-t.nkosi, look for 4698 on branch workstations since 19:42, and decide quickly whether to unlink the GPO",
            "Wait for the next 4698 events from branch workstations before acting, because the change alone does not prove a task was defined in SYSVOL",
            "Remove hd-t.nkosi from the helpdesk group and close the case, because the change was made with legitimately delegated rights",
            "Restore the GPO from last week's backup tomorrow during the maintenance window, so the branches see no disruption during business hours",
          ],
          answer: 0,
          explanation:
            "The change runs on every linked workstation within the next refresh cycle, so the clock is short: read the XML to learn the command, confirm the SYSVOL write and its author, find workstations that already applied it, and be ready to unlink or roll back. Waiting for 4698 lets the task run fleet-wide. Delegated rights explain how the change was possible, not whether it was legitimate, and the account may be compromised. A rollback tomorrow is far too late for a change that applies within about two hours.",
          xp: 20,
        },
      ],
    },
    {
      type: "flag" as const,
      id: "adw-f1",
      logTask: "adw-la2",
      prompt:
        "The 5136 names the GPO only by its GUID. That GUID is also the name of the GPO's folder in SYSVOL, where you will find ScheduledTasks.xml. Enter the GUID without the curly braces.",
      answer: "4F2C9A1E-7B3D-4C8E-9A51-2E6D0B7C3F18",
      hint: "Read the first CN= in ObjectDN. The value between { and } is what you need.",
      xp: 15,
    },
    {
      type: "query_fill" as const,
      id: "adw-qf2",
      heading: "Write the GPO Change Hunt in SPL",
      language: "spl" as const,
      context:
        "Marlowe forwards DC Security logs to Splunk as XmlWinEventLog. Write the search that lists Group Policy container changes that added a value (only the new half of each change, never the deleted old value), grouped by the account that made them, so accounts outside the GPO administrators stand out.",
      template:
        "source=\"XmlWinEventLog:Security\" EventCode={{eid}} ObjectClass={{cls}} OperationType=\"{{op}}\"\n| stats values(AttributeLDAPDisplayName) AS attributes, values(AttributeValue) AS added, values(ObjectDN) AS gpos, count BY {{who}}\n| lookup gpo_admins.csv account AS SubjectUserName OUTPUT approved\n| where isnull(approved)",
      blanks: [
        { id: "eid", answers: ["5136"], placeholder: "directory service change event" },
        { id: "cls", answers: ["groupPolicyContainer"], placeholder: "object class of a GPO in AD" },
        { id: "op", answers: ["%%14674"], placeholder: "OperationType code for Value Added" },
        { id: "who", answers: ["SubjectUserName"], placeholder: "field naming the account that made the change" },
      ],
      explanation:
        "Event 5136 records each attribute change on a directory object when Directory Service Changes auditing is on. The GPC object class is groupPolicyContainer. OperationType %%14674 is Value Added; %%14675, Value Deleted, is the old half of each change, so keeping only %%14674 shows what was put in. SubjectUserName is the account that made the change, and it must also be the BY field because the lookup that follows matches on it. Grouping by ObjectDN instead would show which GPOs changed but lose who changed them, and 5145 is the file-share event for the SYSVOL half, not the directory half.",
      xp: 30,
    },

    // ── Station 4: name poisoning ───────────────────────────────────────────
    {
      type: "reading" as const,
      id: "adw-r5",
      heading: "LLMNR, NBT-NS and mDNS Poisoning: The Network and Log Evidence",
      content: md`Name-resolution poisoning is answering a Windows machine's broadcast or multicast name lookup with your own address, so the machine connects to you and offers its user's NTLM authentication.
After this reading you can explain the three protocols and WPAD, read the poisoning in a packet capture and in Zeek's dns and ntlm logs, spot a relayed logon in Security 4624, use NTLM auditing, and switch all of it off.

### Why Windows asks the whole subnet

When DNS cannot resolve a name (a typo like "fileshr01", a decommissioned server, a short name with no suffix match), Windows falls back to asking the local network:

| Protocol | Transport | Asked how |
|---|---|---|
| LLMNR (Link-Local Multicast Name Resolution) | UDP 5355 | Multicast to 224.0.0.252 (IPv6 FF02::1:3) |
| NBT-NS (NetBIOS Name Service) | UDP 137 | Broadcast to the subnet |
| mDNS (multicast DNS) | UDP 5353 | Multicast to 224.0.0.251, names ending .local |

Anyone on the segment may answer, and the first answer wins. A poisoning tool (Responder, Inveigh) answers every such query with its own address. The victim then opens SMB or HTTP to the poisoner, which asks for NTLM authentication; the client sends its NTLMv2 challenge-response for the logged-on user. The poisoner either cracks it offline (hashcat mode 5600) or relays it live to another server where SMB signing is not required, logging in as the victim. **WPAD** (Web Proxy Auto-Discovery) makes it worse: browsers look up "wpad" to find a proxy configuration, and a poisoner answering it serves a proxy configuration that names itself as the proxy, then asks for proxy authentication (HTTP 407), which Windows answers with NTLM on its own. (Since 2016 Windows no longer sends credentials for the wpad.dat file itself, so the 407 is the modern route.)

An analogy: shouting in an office corridor "where is the finance room?", and believing the first person who points.

### On the wire

A poisoned lookup in a packet capture:

§§§
No. Source         Destination    Proto  Info
 1  10.20.40.31    224.0.0.252    LLMNR  Standard query 0x8c1d A fileshr01
 2  10.20.40.77    10.20.40.31    LLMNR  Standard query response 0x8c1d A fileshr01 A 10.20.40.77
 3  10.20.40.31    10.20.40.77    TCP    61844 > 445 [SYN]
 4  10.20.40.31    10.20.40.77    SMB2   Session Setup Request, NTLMSSP_NEGOTIATE
 5  10.20.40.77    10.20.40.31    SMB2   Session Setup Response, NTLMSSP_CHALLENGE
 6  10.20.40.31    10.20.40.77    SMB2   Session Setup Request, NTLMSSP_AUTH, User: EXAMPLE\j.doe
§§§

The tell is packet 2: a WORKSTATION answering a name lookup, with its own address as the answer, followed at once by SMB to that workstation.

### In Zeek

Zeek's DNS analyzer also parses LLMNR (5355), mDNS (5353) and NetBIOS name service (137), so poisoned answers land in dns.log. The query goes to the multicast address, but the answer comes back unicast from the poisoner's port 5355, which Zeek logs as its own connection. Because 5355 is a known server port and the victim's port is not, Zeek flips that connection around: the victim is id.orig_h and the poisoner is id.resp_h on port 5355. A record whose responder is a workstation on port 5355, answering with its own IP, is the pattern (a zeek-cut selection of the columns):

§§§
ts             uid      id.orig_h    id.orig_p  id.resp_h    id.resp_p  proto  trans_id  rtt  query      qclass_name  qtype_name  rcode_name  AA  answers
1763290411.88  C9pYw31  10.20.40.31  61802      10.20.40.77  5355       udp    35869     -    fileshr01  C_INTERNET   A           NOERROR     F   10.20.40.77
§§§

rtt is empty because Zeek saw no query on that connection, only the reply. Do not filter on AA: LLMNR has no authoritative-answer bit (that header position is its conflict bit), and poisoning tools leave it clear, so AA reads F. A non-empty answers field is what marks a response.

ntlm.log then records the authentication with fields ts, uid, id.orig_h, id.resp_h, username, hostname, domainname, server_nb_computer_name, server_dns_computer_name and success. NTLM to a WORKSTATION's IP, or to a server name nobody owns, is the second half.

### In Windows logs

- **Relay target, Security 4624**: LogonType 3, AuthenticationPackageName NTLM, TargetUserName the victim, WorkstationName the victim's computer, but IpAddress the POISONER's IP. The name says one machine, the address says another. A 4776 on the DC validates that NTLM logon.
- **Victim, NTLM auditing**: with "Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers" set to Audit all, Microsoft-Windows-NTLM/Operational Event 8001 records each outgoing NTLM authentication with TargetName, ClientUserName, ClientDomainName and ProcessName, which shows the victim authenticating to a name that should not exist.
- **Victim, explicit credentials**: when a poisoned HTTP or WPAD prompt makes the user type credentials, the process using them can leave Event 4648 with the unexpected TargetServerName.

### Detection logic

SPL on Zeek: any host outside the known name servers answering LLMNR, NBT-NS or mDNS.

§§§
index=zeek sourcetype=zeek_dns id.resp_p IN (5355, 137, 5353) answers=*
| search NOT id.resp_h IN (10.20.0.10, 10.20.0.11)
| stats count dc(id.orig_h) AS victims values(query) AS names BY id.resp_h
§§§

KQL on Security events: one workstation name arriving from more than one address in the same hour (check DHCP before calling it, since a laptop that changes network also moves).

§§§
SecurityEvent
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName == "NTLM"
| where isnotempty(WorkstationName) and WorkstationName != "-"
| summarize Addresses = make_set(IpAddress), Users = make_set(TargetUserName), Targets = make_set(Computer) by WorkstationName, bin(TimeGenerated, 1h)
| where array_length(Addresses) > 1
§§§

A canary is the most reliable trick of all: a script that regularly asks LLMNR and NBT-NS for a name that cannot exist. Any answer is a poisoner.

### Switching it off

- **LLMNR**: Group Policy "Turn off multicast name resolution" (Computer Configuration > Administrative Templates > Network > DNS Client), which sets §EnableMulticast = 0§ under §HKLM\Software\Policies\Microsoft\Windows NT\DNSClient§.
- **NBT-NS**: "Disable NetBIOS over TCP/IP" on each adapter, set at scale through the DHCP Microsoft vendor option or §NetbiosOptions = 2§ under each §HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{GUID}§.
- **mDNS**: §EnableMDNS = 0§ (DWORD) under §HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters§.
- **WPAD**: turn off automatic proxy detection where it is not used, and keep "wpad" on the DNS server's global query block list.
- **Limit the payoff**: require SMB signing, enforce LDAP signing and channel binding, enable Extended Protection for Authentication on web services, and reduce NTLM use.

### Why this matters in an investigation

- **Question it answers:** "Is a device on this subnet answering name lookups it does not own?" The answer is in the network, not on any one host: LLMNR, NBT-NS and mDNS responses from a host that is not a name server.
- **Next steps:** list every NTLM logon from the poisoner's address (each is a victim), reset those accounts, and find how the device got on the network.
- **Pitfall:** blaming the workstation named in WorkstationName. The victim's machine only lent its name.`,
      image: {
        src: "/lesson-images/ad/name-poisoning-flow.svg",
        alt: "Name poisoning on one subnet: a workstation's failed DNS lookup falls back to an LLMNR multicast, a second workstation answers with its own address, the victim opens SMB and sends NTLM authentication, which is either cracked offline or relayed to a file server whose 4624 shows the victim's workstation name with the poisoner's IP address",
        caption: "The first answer wins. The evidence is a workstation that answers, and a logon whose name and address disagree.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "On a file server targeted by an NTLM relay, which 4624 detail gives the relay away?",
        options: [
          "WorkstationName is the victim's computer, but IpAddress belongs to a different host, the one that relayed the authentication",
          "LogonType is 10, because relayed NTLM sessions are always recorded as Remote Desktop logons by the target server",
          "AuthenticationPackageName is Kerberos, because a relay tool converts the captured NTLM response into a Kerberos ticket",
          "TargetUserName ends with a dollar sign, because a relay can only forward a computer account's authentication",
        ],
        answer: 0,
        explanation: "The NTLM message carries the victim's workstation name, but the TCP connection comes from the relay, so name and address disagree. Relayed SMB is a network logon, type 3, not type 10. Relay forwards NTLM as NTLM; it does not turn it into Kerberos. User accounts are relayed all the time; nothing limits it to computer accounts.",
      },
      xp: 5,
    },
    {
      type: "question" as const,
      id: "adw-q2",
      question:
        "Marlowe's Zeek sensor on the branch subnet shows 10.30.40.77, a teller workstation, answering LLMNR queries on UDP 5355 for 'printsrv2' and 'fileshr', each time with 10.30.40.77 as the answer. What should the analyst check next to know whether credentials were taken or used?",
      options: [
        "Zeek ntlm.log for authentications sent to 10.30.40.77, and 4624 NTLM logons on servers whose IpAddress is 10.30.40.77 while WorkstationName names another machine",
        "The DNS server's query log for 'printsrv2', because a poisoned LLMNR answer is always copied into the DNS server's cache within a few seconds",
        "Event 4625 on the domain controller for 10.30.40.77, because a poisoner has to fail one logon per victim before the victim's response is captured",
        "Kerberos 4769 events for 10.30.40.77, because a poisoner captures the victim's service tickets rather than any NTLM authentication",
      ],
      answer: 0,
      explanation:
        "Poisoning only matters if victims then authenticated to the poisoner (ntlm.log shows that, with usernames) and whether those authentications were relayed (4624 type 3 NTLM elsewhere with the poisoner's IP and someone else's workstation name). LLMNR answers never reach the DNS server. A poisoner does not need failed logons; it collects the challenge-response from a normal session setup. The protocol captured here is NTLM, because the victim reached the poisoner by IP after an LLMNR answer, not through a Kerberos service ticket.",
      xp: 25,
    },
    {
      type: "matching" as const,
      id: "adw-m1",
      heading: "Match Each Protocol or Control to How It Is Switched Off or What It Does",
      instructions:
        "Marlowe's hardening plan must name the exact setting for each poisoning path, and what the remaining control does. Match each item to its description.",
      pairs: [
        { id: "p1", left: "LLMNR", right: "UDP 5355 multicast; off with 'Turn off multicast name resolution', which sets EnableMulticast to 0" },
        { id: "p2", left: "NBT-NS", right: "UDP 137 broadcast; off per adapter with NetbiosOptions 2 or the DHCP option that disables NetBIOS over TCP/IP" },
        { id: "p3", left: "mDNS", right: "UDP 5353 multicast; off with EnableMDNS set to 0 under Dnscache\\Parameters" },
        { id: "p4", left: "WPAD", right: "Proxy auto-discovery a poisoner answers to demand HTTP logons; off by disabling auto-detect and blocking the name in DNS" },
        { id: "p5", left: "Required SMB signing", right: "Does not stop the poisoning, but makes a relayed SMB authentication fail on the target" },
      ],
      explanation:
        "Each broadcast or multicast protocol has its own switch: the DNS Client policy for LLMNR, the per-adapter NetBIOS setting for NBT-NS, and the Dnscache EnableMDNS value for mDNS. WPAD is closed by not auto-detecting proxies and keeping 'wpad' on the DNS global query block list. SMB signing does not prevent a victim from being fooled, but a relayed session cannot sign, so the relay fails where signing is required.",
      xp: 25,
    },

    // ── Station 5: secrets in shares ────────────────────────────────────────
    {
      type: "reading" as const,
      id: "adw-r6",
      heading: "Beyond GPP: Credentials in SYSVOL Scripts, unattend.xml and Deployment Shares",
      content: md`Group Policy Preferences cpassword values are the famous case of credentials in SYSVOL, but logon scripts, answer files and deployment shares readable by every domain user hold just as many, and they are rarely audited.
After this reading you can list where these files live, recognize the credential formats in them (including the Base64 in unattend.xml), detect someone harvesting them, and remove the problem.

### What every user can read

SYSVOL (also shared as NETLOGON for the scripts folder) is readable by all authenticated users, by design: every computer and user must read policies and logon scripts. GPP cpassword values (AES-encrypted with a key Microsoft published, creation blocked by MS14-025) are covered in this platform's unsecured-credentials room. The rest of the share is where the overlooked secrets are:

| Location | What turns up |
|---|---|
| §\\domain\NETLOGON\*.bat, *.cmd, *.vbs, *.ps1§ | §net use Z: \\fs01\finance /user:EXAMPLE\svc-map Pa55w0rd§, §ConvertTo-SecureString 'Pa55w0rd' -AsPlainText -Force§ |
| §\\domain\SYSVOL\domain\Policies\{GUID}\Machine\Scripts\§ | Startup scripts with the same patterns |
| §scripts.ini§ / §psscripts.ini§ | Script parameters, sometimes including /user and a password |

Outside SYSVOL, operating-system deployment leaves answer files:

| File | Where | What it holds |
|---|---|---|
| Unattend.xml / autounattend.xml | §C:\Windows\Panther\§, §C:\Windows\Panther\Unattend\§, §C:\Windows\System32\Sysprep\§ and the deployment server | Local Administrator password, AutoLogon account, domain-join credentials |
| Bootstrap.ini (MDT, the Microsoft Deployment Toolkit) | §\\deploy\DeploymentShare$\Control\§ | UserID, UserDomain, UserPassword for the account that connects to the share |
| CustomSettings.ini (MDT) | Same folder | DomainAdmin, DomainAdminDomain, DomainAdminPassword for joining machines |
| WDS (Windows Deployment Services) answer files | §\\wds\REMINST\...§ | The same unattend elements |

The unattend password format deserves one line. With §<PlainText>false</PlainText>§ the value is NOT encrypted: it is Base64 of the UTF-16 text of the password with the element name appended. This AutoLogon block:

§§§
<AutoLogon>
  <Password>
    <Value>SABhAHIAYgBvAHUAcgAhADIAMAAyADYAUABhAHMAcwB3AG8AcgBkAA==</Value>
    <PlainText>false</PlainText>
  </Password>
  <Enabled>true</Enabled>
  <Username>Administrator</Username>
</AutoLogon>
§§§

decodes with one line, §[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('SABh...'))§, to "Harbour!2026Password": the password is Harbour!2026. Treat it as cleartext.

### How it is harvested

§findstr /S /I /M "password /user: cpassword" \\domain\SYSVOL\domain\*.bat *.vbs *.ps1 *.xml *.ini§ on a workstation, or a share crawler such as Snaffler that walks every readable share and classifies files by name and content. A crawler reads hundreds of files in minutes.

### The evidence

- **Event 5145** on the file server or DC (Detailed File Share auditing): one account, one source IP, many DISTINCT RelativeTargetName values on SYSVOL, NETLOGON or DeploymentShare$, with AccessList §%%4416§ (ReadData), in a short window. Normal logon-script reads are a handful of fixed files per computer at boot or logon; a crawl is hundreds of different files from one session.
- **Event 5140** (a network share was accessed) for the shares touched, once per session.
- **4688 / Sysmon 1** with findstr, Select-String or a crawler's command line on the source host.
- **A decoy file**: a believable §deploy_creds.ini§ in a deployment share, with a SACL auditing reads, turns any read into Event 4663 on a file nobody legitimately opens.

SPL for the crawl pattern:

§§§
source="XmlWinEventLog:Security" EventCode=5145 ShareName IN ("\\\\*\\SYSVOL", "\\\\*\\NETLOGON", "\\\\*\\DeploymentShare$")
| bin _time span=10m
| stats dc(RelativeTargetName) AS files BY _time, SubjectUserName, IpAddress
| where files > 100
§§§

### Hardening

Remove credentials from scripts and replace them with group Managed Service Accounts, scheduled tasks running as gMSAs, or drive mappings that use the user's own identity. Use Windows LAPS for local Administrator passwords instead of an answer-file password. In MDT, use a dedicated low-privilege account that can only read the share and join computers to one OU, and restrict who can read DeploymentShare$. Delete answer files from built machines after setup. Rotate every credential found, because a file being removed does not mean nobody copied it. Then schedule the same findstr sweep defenders just learned, so the next script with a password is found by you first.

### Why this matters in an investigation

- **Question it answers:** "Which credentials could any domain user have read from shared files?" Every password found in SYSVOL, NETLOGON, answer files or deployment shares counts as exposed to the whole domain.
- **Next steps:** rotate each exposed credential, then search 5145 share-access events for bulk reads of those paths by unusual accounts or hosts.
- **Pitfall:** deleting the file and calling it fixed. The password was readable for as long as the file existed; rotate it.`,
      image: {
        src: "/lesson-images/ad/sysvol-share-secrets.svg",
        alt: "Shares every domain user can read, SYSVOL, NETLOGON and a deployment share, with the files that hold credentials in each: logon scripts with net use and a password, unattend.xml with a Base64 AutoLogon password, and MDT Bootstrap.ini and CustomSettings.ini with account names and passwords; a crawler reading many files produces a burst of Event 5145 records",
        caption: "Readable by everyone, by design. The files inside are the problem, and a crawl leaves a burst of 5145.",
        credit: "Figure authored for this course.",
      },
      checkpoint: {
        question: "An unattend.xml AutoLogon password has <PlainText>false</PlainText>. How should you treat the value?",
        options: [
          "As cleartext: it is only Base64 of the UTF-16 password with the element name appended, and decodes in one line",
          "As safe to leave: it is encrypted with the machine's DPAPI key, so it cannot be decoded on any other computer",
          "As a hash: it is the NT hash of the password, so it can only be cracked offline and not read back directly",
          "As a placeholder: Windows Setup replaces the value with asterisks once setup has finished on the machine",
        ],
        answer: 0,
        explanation: "PlainText false only means the value is Base64-encoded; decoding gives the password followed by the element name. It is not DPAPI-protected, not a hash, and Windows Setup does not blank the file afterwards, which is why answer files left in Panther are found on built machines.",
      },
      xp: 5,
    },
    {
      type: "question" as const,
      id: "adw-q3",
      question:
        "Marlowe's file server logged, from 10.30.40.52 and the account j.pereira, 5145 ReadData events for 412 different files on NETLOGON and DeploymentShare$ between 14:02 and 14:09, including Control\\Bootstrap.ini and Control\\CustomSettings.ini. What is the right assessment?",
      options: [
        "A share crawl for credentials; treat the accounts in Bootstrap.ini and CustomSettings.ini as exposed, rotate them, and investigate j.pereira's session and host",
        "Normal logon-script processing, because every computer reads NETLOGON at each logon and the 5145 volume simply reflects a busy morning",
        "A Group Policy refresh on 10.30.40.52, because clients read every file in the deployment share when they reapply computer policy",
        "Harmless, because files on a share readable by all users contain nothing an attacker could not already obtain another way",
      ],
      answer: 0,
      explanation:
        "Hundreds of distinct files from one account in minutes, across NETLOGON and the deployment share, including the two MDT files that hold account names and passwords, is the crawl pattern. Logon-script processing reads a few fixed files per logon, not 412. Group Policy reads the policy folders in SYSVOL, never a deployment share. 'Readable by everyone' is exactly why the credentials inside are exposed; it does not make them harmless.",
      xp: 25,
    },
    {
      type: "written_report" as const,
      id: "adw-wr1",
      heading: "Write the Incident Summary for the MCU-APP07 Coercion",
      context:
        "Your evidence for the MCU-APP07 case, in UTC on 17 Nov 2026:\n\n- 02:13:52, MCU-DC01 Security 5145: ShareName \\\\*\\IPC$, RelativeTargetName spoolss, SubjectUserName j.pereira, IpAddress 10.30.40.114 (MCU-WKS-2214).\n- 02:13:52, Zeek dce_rpc: 10.30.40.114 to 10.30.0.10:445, named_pipe \\pipe\\spoolss, operation RpcRemoteFindFirstPrinterChangeNotificationEx.\n- 02:13:53, Zeek conn: 10.30.0.10 opens TCP 445 to 10.30.5.27 (MCU-APP07).\n- 02:14:05, MCU-APP07 Security 4624 (the record you analyzed): MCU-DC01$, Kerberos, type 3, ImpersonationLevel %%1840.\n- 02:21:40, MCU-DC02 Security 4624 for MCU-DC01$ from 10.30.5.27, followed by 4662 with Control Access on DS-Replication-Get-Changes-All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}.\n- MCU-APP07 has been trusted for unconstrained delegation since 2019; the Print Spooler runs on both DCs.",
      prompt:
        "Write the incident summary for the security manager: what happened in order, the evidence for each step with times and hosts, the impact, the immediate response, and the hardening that closes each weak spot used.",
      rubricHints: [
        "Walk the chain in order: coercion call, DC authentication, TGT on the delegation host, replication from its address",
        "Cite hosts, IPs, accounts and event IDs for each step",
        "State the impact of replication rights being used, and why the usual DCSync rule would not have fired",
        "Give immediate response steps, including what to do about krbtgt and the exposed hashes",
        "Name the hardening: Spooler off on DCs, no unconstrained delegation, Protected Users for admins, detections",
      ],
      referenceIocs: [
        "j.pereira",
        "10.30.40.114",
        "MCU-WKS-2214",
        "MCU-DC01",
        "MCU-APP07",
        "10.30.5.27",
        "spoolss",
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
      ],
      minWords: 150,
      explanation:
        "A strong summary: \"At 02:13:52 UTC j.pereira's account on MCU-WKS-2214 (10.30.40.114) called RpcRemoteFindFirstPrinterChangeNotificationEx on MCU-DC01 through \\pipe\\spoolss (5145 on DC01, Zeek dce_rpc), naming MCU-APP07. DC01 connected to MCU-APP07 (10.30.5.27) a second later and logged on with Kerberos at delegation level (4624, %%1840, 02:14:05), leaving its TGT in MCU-APP07's memory, because MCU-APP07 is trusted for unconstrained delegation. At 02:21:40 a session as MCU-DC01$ from 10.30.5.27 used DS-Replication-Get-Changes-All on MCU-DC02 (4662): a DCSync. Our non-DC replication rule did not fire because the account is a DC; the source address is the tell. Impact: assume every domain hash, including krbtgt, is exposed. Response: isolate MCU-WKS-2214 and MCU-APP07, disable j.pereira pending review, reset krbtgt twice with replication between resets, reset privileged and service account passwords, and hunt for use of forged tickets. Hardening: disable the Spooler on all DCs, remove unconstrained delegation from MCU-APP07 and any other non-DC, put administrators in Protected Users, and deploy the 5145-spoolss, delegation-logon and replication-source detections.\" Citing each record keeps the summary verifiable.",
      xp: 40,
    },
  ],
};

export const roomsBatch65 = [adWeakSpotsRoom];

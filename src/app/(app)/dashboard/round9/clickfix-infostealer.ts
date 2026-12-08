/**
 * Round 9, Team Training: family clickfix-infostealer (team only, foundation).
 *
 * Defender-side telemetry only (Tal, 2026-12-08): what a SOC sees, nothing that runs. No pasted text and no
 * command arguments appear anywhere: the Run-dialog history row shows the key and that a value was written (its
 * data is a redaction marker), process rows show image names and the parent chain, and the endpoint product's own
 * alerts carry the detection.
 *
 *  clickfix-meeting-stealer-session  A finance user opens an outside meeting link from webmail. A value is written
 *                                    to her Run-dialog history, explorer.exe starts mshta.exe, which starts
 *                                    PowerShell, which writes and starts an unsigned program in Temp. The program
 *                                    posts to an outside host twice; the endpoint product flags browser-credential
 *                                    access. Later her own Entra session ID signs in from a hosting address abroad on
 *                                    an unmanaged device, and Exchange records that session reading her mailbox.
 *
 * Look-alikes: a sales user follows the service desk's Teams cache KB through the same Run box (same RunMRU row
 * shape, explorer.exe starting PowerShell), and the victim's own laptop reuses her session from the office.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { csAlert, csFile, csNetwork, csProcess, csRegistry } from "@/lib/sim/emitters/crowdstrike";
import { entraSignIn } from "@/lib/sim/emitters/entra";
import { m365Operation } from "@/lib/sim/emitters/m365";
import { makeSha256 } from "@/lib/sim/iocs";
import { placeDocAddresses, PLACES } from "@/lib/geo/docGeo";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, benign, ticket, web, withIncident } from "../ai-stories/wave4-shared";

const at = (sec: number) => new Date(Date.parse("2026-11-24T07:45:00Z") + sec * 1000).toISOString();

const MS = "Microsoft Corporation";
const EXPLORER = "C:\\Windows\\explorer.exe";
const MSHTA = "C:\\Windows\\System32\\mshta.exe";
const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const PS_SHA = makeSha256("windows_powershell_v1_signed_microsoft");
const MSHTA_SHA = makeSha256("windows_mshta_exe_signed_microsoft");
const RUNMRU = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU";
/** The Run-dialog value's data is not shown in this training feed. */
const REDACTED = "[redacted]";
const UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.3520.46";
const UA_REPLAY = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";

function buildMeetingStealer(): TelemetryEvent[] {
  const fin = { host: "WS-FIN-2847", ip: "10.10.20.47", user: "j.chen@nexacorp.com" };
  const kb = { host: "WS-SALES-1876", ip: "10.10.20.76", user: "a.kaplan@nexacorp.com" };
  const lure = "meet-videobridge-join.example", lureIp = "203.0.113.143";
  const stage = "cdn-mediafix.example", stageIp = "203.0.113.61";
  const relay = "edge-sync-relay.example", relayIp = "203.0.113.137";
  const replayIp = "198.51.100.83";
  const binPath = "C:\\Users\\j.chen\\AppData\\Local\\Temp\\AudioDriverFix.exe";
  const binSha = makeSha256("r9:clickfix-stealer:audiodriverfix");
  const session = "5e81c2d4-7a39-4f06-b8d2-c41e9a7f3b60";
  const deviceId = "c3a90f5e-2d17-4b8a-9e64-7f1d0b2c8a45";
  const ca = [{ id: "1f0b6c93-7d24-4a5e-8b90-c3f27a641e58", displayName: "Require MFA for all users", result: "success", enforcedGrantControls: ["Mfa"], enforcedSessionControls: [] }];
  // A session reuse prints the multifactor step only (the Primary authentication row is not always logged).
  const reuse = (sec: number) => [{ authenticationStepDateTime: at(sec), authenticationMethod: "Previously satisfied", authenticationMethodDetail: null, succeeded: true,
    authenticationStepResultDetail: "MFA requirement satisfied by claim in the token", authenticationStepRequirement: "Multifactor authentication" }];
  const c = { companyId: CX, host: fin.host, user: fin.user, srcIp: fin.ip };
  const k = { companyId: CX, host: kb.host, user: kb.user, srcIp: kb.ip };

  const events: TelemetryEvent[] = [
    benign(entraSignIn({
      companyId: CX, id: "r9cf01", ts: at(0), user: fin.user, srcIp: OFFICE_EGRESS, app: "OfficeHome", resource: "OfficeHome",
      mfa: true, isInteractive: true, managed: true, compliant: true, deviceId, deviceName: fin.host, os: "Windows 11", browser: "Edge 150.0.3520",
      trustType: "Azure AD joined", userAgent: UA_EDGE, tokenIssuerType: "AzureAD", incomingTokenType: "none", riskLevel: "none", conditionalAccess: "success",
      sessionId: session, severity: "low", extra: { "azure.signinlogs.properties.appliedConditionalAccessPolicies": ca },
      description: `Entra ID interactive sign-in for ${fin.user} to OfficeHome from the office egress on her Entra-joined, compliant laptop ${fin.host}, password and MFA.`,
    }), "Her own start of day: office egress, her compliant laptop, password and MFA. This sign-in opens the session whose ID later rows carry."),
    ticket({
      id: "r9cf02", ts: at(540), number: "INC0071346", state: "In Progress", caller: kb.user, severity: "informational",
      shortDescription: "Teams: no audio in meetings after update",
      description: `ServiceNow incident INC0071346 (In Progress) for ${kb.user}: no audio in Teams meetings. Service desk work note: sent KB0012045, clear the Teams cache from the Run box.`,
    }),
    benign(csRegistry({
      ...k, id: "r9cf03", ts: at(780), keyPath: RUNMRU, valueName: "a", valueData: REDACTED, writerProcess: "explorer.exe", severity: "low",
      description: `A new value was written under the Run-dialog history key (RunMRU) on ${kb.host} by explorer.exe.`,
    }), "The service desk's KB0012045 (INC0071346): the user typed the Teams cache step into the Run box, as Microsoft's own cache article tells users to."),
    benign(csProcess({
      ...k, id: "r9cf04", ts: at(781), processName: "powershell.exe", pid: 6904, processPath: PS, cmdline: "powershell.exe",
      parentName: "explorer.exe", parentPid: 3368, sha256: PS_SHA, signed: true, signatureSubject: MS, integrity: "medium", severity: "low",
      description: `explorer.exe started powershell.exe on ${kb.host} one second after the Run-dialog history value was written.`,
    }), "The KB step itself: PowerShell from the Run box during the open incident INC0071346, no network connection and no file written afterwards."),
    benign(entraSignIn({
      companyId: CX, id: "r9cf05", ts: at(1500), user: fin.user, srcIp: OFFICE_EGRESS, app: "Office 365 Exchange Online", resource: "Office 365 Exchange Online",
      mfa: true, isInteractive: true, managed: true, compliant: true, deviceId, deviceName: fin.host, os: "Windows 11", browser: "Edge 150.0.3520",
      trustType: "Azure AD joined", userAgent: UA_EDGE, tokenIssuerType: "AzureAD", incomingTokenType: "none", riskLevel: "none", conditionalAccess: "success",
      sessionId: session, severity: "low", extra: { "azure.signinlogs.properties.appliedConditionalAccessPolicies": ca, "azure.signinlogs.properties.authenticationDetails": reuse(1500) },
      description: `Entra ID sign-in for ${fin.user} to Exchange Online from the office egress on ${fin.host}, MFA satisfied by a claim in the token.`,
    }), "Her own laptop reusing her morning session from the office: same device ID, compliant, office egress."),
    benign(m365Operation({
      companyId: CX, id: "r9cf06", ts: at(1530), user: fin.user, operation: "MailItemsAccessed", workload: "Exchange", srcIp: OFFICE_EGRESS, userAgent: UA_EDGE,
      sessionId: session, extra: { MailAccessType: "Bind", OperationCount: "6", "AppAccessContext.AADSessionId": session }, severity: "low",
      description: `Exchange audit: MailItemsAccessed, 6 items of ${fin.user}'s mailbox bound from the office egress.`,
    }), "Her own Outlook on the web from the office, a handful of items, in her own session."),

    web(fin, {
      id: "r9cf07", ts: at(5400), url: `https://${lure}/kfz-pqwm-tyr`, domain: lure, dstIp: lureIp, category: "newly-registered-domain",
      method: "GET", action: "alert", status: 200, bytesIn: 48_210, referer: "https://outlook.office.com/", userAgent: UA_EDGE,
      severity: "low", mitre: "T1566.002", tactic: "Initial Access",
      description: `Firewall URL log: ${fin.host} opened a page on ${lure}, a newly registered domain, referred by Outlook on the web.`,
    }),
    csRegistry({
      ...c, id: "r9cf08", ts: at(5490), keyPath: RUNMRU, valueName: "a", valueData: REDACTED, writerProcess: "explorer.exe", severity: "low",
      mitre: "T1204.004", tactic: "Execution",
      description: `A new value was written under the Run-dialog history key (RunMRU) on ${fin.host} by explorer.exe.`,
    }),
    csProcess({
      ...c, id: "r9cf09", ts: at(5491), processName: "mshta.exe", pid: 7344, processPath: MSHTA, cmdline: "mshta.exe",
      parentName: "explorer.exe", parentPid: 4120, sha256: MSHTA_SHA, signed: true, signatureSubject: MS, integrity: "medium", severity: "low",
      mitre: "T1218.005", tactic: "Stealth",
      description: `explorer.exe started mshta.exe on ${fin.host} one second after the Run-dialog history value was written.`,
    }),
    { ...csAlert({
      ...c, id: "r9cf10", ts: at(5496), threatName: "Suspicious command in RunMRU registry", severity: "medium", action: "detected",
      mitre: "T1204.004", tactic: "Execution", technique: "User Execution: Malicious Copy and Paste",
      processName: "mshta.exe", processPath: MSHTA, sha256: MSHTA_SHA, pid: 7344, parentPath: "C:\\Windows\\explorer.exe", processTree: "explorer.exe > mshta.exe",
      description: `Endpoint alert on ${fin.host}: a Run-dialog history value written by explorer.exe was followed by mshta.exe. Detected, not blocked.`,
    }), edr_scope: "hybrid" as const },
    csNetwork({
      ...c, id: "r9cf11", ts: at(5497), remoteIp: stageIp, remotePort: 443, domain: stage, application: "tls",
      processName: "mshta.exe", processPath: MSHTA, pid: 7344, parentName: "explorer.exe", parentPid: 4120, severity: "low", mitre: "T1105", tactic: "Command and Control",
      description: `mshta.exe on ${fin.host} connected to ${stageIp}:443 (${stage}).`,
    }),
    csProcess({
      ...c, id: "r9cf12", ts: at(5503), processName: "powershell.exe", pid: 7480, processPath: PS, cmdline: "powershell.exe",
      parentName: "mshta.exe", parentPid: 7344, sha256: PS_SHA, signed: true, signatureSubject: MS, integrity: "medium", severity: "low",
      mitre: "T1059.001", tactic: "Execution",
      description: `mshta.exe (pid 7344) started powershell.exe on ${fin.host}.`,
    }),
    web(fin, {
      id: "r9cf13", ts: at(5505), url: `https://${stage}/fx/rt.bin`, domain: stage, dstIp: stageIp, category: "newly-registered-domain",
      method: "GET", action: "alert", status: 200, bytesIn: 3_184_640, file: { name: "rt.bin", path: "/fx/rt.bin", sha256: binSha, size: 3_184_640 }, fileType: "pe",
      severity: "medium", mitre: "T1105", tactic: "Command and Control",
      description: `Firewall URL log: ${fin.host} downloaded a 3.0 MB Windows executable (rt.bin) from ${stage}.`,
    }),
    csFile({
      ...c, id: "r9cf14", ts: at(5508), path: binPath, sha256: binSha, size: 3_184_640, signed: false, action: "file_create",
      actorProcess: "powershell.exe", actorPid: 7480, actorPath: PS, actorParentName: "mshta.exe", actorParentPid: 7344, severity: "medium", mitre: "T1105", tactic: "Command and Control",
      description: `powershell.exe (pid 7480) wrote AudioDriverFix.exe (3.0 MB, unsigned) to ${fin.host}'s Temp folder, the same hash as the download.`,
    }),
    csProcess({
      ...c, id: "r9cf15", ts: at(5510), processName: "AudioDriverFix.exe", pid: 7612, processPath: binPath, cmdline: `"${binPath}"`,
      parentName: "powershell.exe", parentPid: 7480, sha256: binSha, signed: false, integrity: "medium", severity: "medium",
      description: `powershell.exe (pid 7480) started the unsigned AudioDriverFix.exe from the Temp folder on ${fin.host}.`,
    }),
    csNetwork({
      ...c, id: "r9cf16", ts: at(5514), remoteIp: relayIp, remotePort: 443, domain: relay, application: "tls", bytesOut: 2_180, bytesIn: 18_420,
      processName: "AudioDriverFix.exe", processPath: binPath, pid: 7612, parentName: "powershell.exe", parentPid: 7480, sha256: binSha, severity: "medium", mitre: "T1071.001", tactic: "Command and Control",
      description: `AudioDriverFix.exe (pid 7612) connected to ${relayIp}:443 (${relay}).`,
    }),
    web(fin, {
      id: "r9cf17", ts: at(5515), url: `https://${relay}/api/v1/sync`, domain: relay, dstIp: relayIp, category: "unknown",
      method: "POST", action: "alert", status: 200, bytesOut: 2_180, bytesIn: 18_420, severity: "medium", mitre: "T1071.001", tactic: "Command and Control",
      description: `Firewall URL log: ${fin.host} sent a POST of about 2 KB to ${relay} and received 18 KB back.`,
    }),
    web(fin, {
      id: "r9cf18", ts: at(5541), url: `https://${relay}/api/v1/sync`, domain: relay, dstIp: relayIp, category: "unknown",
      method: "POST", action: "alert", status: 200, bytesOut: 2_214_880, bytesIn: 310, severity: "high", mitre: "T1041", tactic: "Exfiltration",
      description: `Firewall URL log: ${fin.host} sent a second POST to ${relay}, about 2.1 MB out and 310 bytes back.`,
    }),
    { ...csAlert({
      ...c, id: "r9cf19", ts: at(5570), threatName: "Possible theft of passwords and other sensitive web browser information", severity: "high", action: "detected",
      mitre: "T1555.003", tactic: "Credential Access", technique: "Credentials from Password Stores: Credentials from Web Browsers",
      processName: "AudioDriverFix.exe", processPath: binPath, cmdline: `"${binPath}"`, sha256: binSha, pid: 7612, parentPath: PS, processTree: "mshta.exe > powershell.exe > AudioDriverFix.exe",
      description: `Endpoint alert on ${fin.host}: AudioDriverFix.exe accessed the browser's saved passwords and session data. Detected, not blocked.`,
    }), edr_scope: "hybrid" as const },
    entraSignIn({
      companyId: CX, id: "r9cf20", ts: at(7320), user: fin.user, srcIp: replayIp, app: "Office 365 Exchange Online", resource: "Office 365 Exchange Online",
      mfa: true, isInteractive: true, managed: false, compliant: false, deviceId: "", os: "Windows 10", browser: "Chrome 147.0.0",
      userAgent: UA_REPLAY, tokenIssuerType: "AzureAD", incomingTokenType: "none", riskLevel: "none", conditionalAccess: "success",
      sessionId: session, severity: "low", mitre: "T1550.004", tactic: "Lateral Movement",
      geo: { country: PLACES.bucharest.country, city: PLACES.bucharest.city, latitude: PLACES.bucharest.latitude, longitude: PLACES.bucharest.longitude },
      extra: { "azure.signinlogs.properties.appliedConditionalAccessPolicies": ca, "azure.signinlogs.properties.authenticationDetails": reuse(7320) },
      description: `Entra ID sign-in for ${fin.user} to Exchange Online from ${replayIp} in Bucharest on an unmanaged Windows 10 device, MFA satisfied by a claim in the token.`,
    }),
    m365Operation({
      companyId: CX, id: "r9cf21", ts: at(7380), user: fin.user, operation: "MailItemsAccessed", workload: "Exchange", srcIp: replayIp, userAgent: UA_REPLAY,
      sessionId: session, extra: { MailAccessType: "Bind", OperationCount: "41", "AppAccessContext.AADSessionId": session }, severity: "low",
      mitre: "T1114.002", tactic: "Collection",
      description: `Exchange audit: MailItemsAccessed, 41 items of ${fin.user}'s mailbox bound from ${replayIp}.`,
    }),
    m365Operation({
      companyId: CX, id: "r9cf22", ts: at(7560), user: fin.user, operation: "MailItemsAccessed", workload: "Exchange", srcIp: replayIp, userAgent: UA_REPLAY,
      sessionId: session, extra: { MailAccessType: "Bind", OperationCount: "23", "Folders.Path": "Sent Items", "AppAccessContext.AADSessionId": session }, severity: "low",
      mitre: "T1114.002", tactic: "Collection",
      description: `Exchange audit: MailItemsAccessed, 23 items in Sent Items of ${fin.user}'s mailbox bound from ${replayIp}.`,
    }),
  ];
  // explorer.exe writes the Run-dialog history: give both RunMRU rows their writer, so the record names an initiating process.
  for (const e of events) {
    if (e.id === "r9cf03") e.process = { name: "explorer.exe", pid: 3368, path: EXPLORER };
    if (e.id === "r9cf08") e.process = { name: "explorer.exe", pid: 4120, path: EXPLORER };
  }
  placeDocAddresses(events, { [replayIp]: PLACES.bucharest });
  return withIncident(events, "inc:r9:clickfix-stealer");
}

export const ROUND9_CLICKFIX_STORIES: AiStoryDef[] = [
  {
    id: "clickfix-meeting-stealer-session", family: "clickfix-infostealer", mode: "team", complexity: "foundation", seat: "finance",
    title: "Meeting Audio Fix: Run-Box Paste, Browser Stealer, Session Replayed to the Mailbox",
    companies: ["nexacorp", "globallogis"], officeEgress: OFFICE_EGRESS,
    events: buildMeetingStealer(),
  },
];

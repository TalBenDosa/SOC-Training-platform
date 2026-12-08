# clickfix-infostealer: Meeting Audio Fix (Team Training only, foundation)

Story id `clickfix-meeting-stealer-session`, family `clickfix-infostealer`, `mode: "team"`, seat `finance`.
Companies: nexacorp (Defender for Endpoint, Palo Alto), globallogis (Sophos + Sysmon, Cisco FTD). Named
organizations: always offered (workplace telemetry only, no cloud platform needed).
Code: `src/app/(app)/dashboard/round9/clickfix-infostealer.ts`.

**Scope (Tal, 2026-12-08): defender-side telemetry only.** No pasted text, no command arguments, no download
line anywhere (rows, notes, this file). The Run-dialog history row shows the key and that a value was written;
its data is the marker `[redacted]`. Process rows show the image and the parent chain only. The endpoint
product's own alerts carry the detection. A first draft that carried command lines was stopped by a safety
filter and was not rephrased; this is the narrower rebuild.

## One-family plan (no batch plan for round 9)

- Coverage in the team pool: the team pool has no user-driven infostealer. The two endpoint stories are
  `core-dll-sideload` and `core-rmm-first-stage`. The solo pool has `clickfix-fake-captcha` (fake CAPTCHA,
  explorer to PowerShell, blocked C2) and `infostealer-session-theft` (free converter, file copies of the
  browser stores, replay into SharePoint with a new session). Neither is in the team pool, and Team Training
  and solo never share a story, so this is built team only with no solo twin.
- Differences from both solo stories: the lure is a fake meeting page that offers an audio "fix" (Sekoia
  2024). The chain is explorer.exe to mshta.exe to PowerShell (Microsoft, May 2025). No files are staged
  on the host (CISA AA25-141B: LummaC2 works in memory). The follow-on is the victim's own session ID
  reused from a hosting address and read into the mailbox (MailItemsAccessed with the same AADSessionId).
- Data sources (all have native modules and schema cards): EDR (`edr-defender-endpoint`, `edr-sophos`,
  `host-sysmon`), firewall URL log (`fw-paloalto`, `fw-cisco`), Entra sign-in (`idp-entra-id`), Microsoft 365
  audit (`collab-m365`), ServiceNow (`itsm-servicenow`). medcore was dropped because SentinelOne has no
  native registry module, so the RunMRU row would render as a legacy block.

## Premise

A finance user signs in at the start of the day, which opens her Entra session. Later she opens an outside
"meeting" link from Outlook on the web. The page claims the microphone is blocked and walks her through a
"fix" in the Windows Run box. That writes a Run-dialog history value, and explorer.exe starts mshta.exe,
which starts PowerShell, which writes and starts an unsigned program in Temp. The program posts to an
outside host twice: a small exchange, then about 2 MB out. The endpoint product flags browser-credential
access. Half an hour later her session ID signs in to Exchange Online from a hosting address in Bucharest,
on an unmanaged Windows 10 device, with MFA "Previously satisfied". Exchange then records that session
binding 41 Inbox items and 23 Sent Items.

## Kill chain

| # | Step | ATT&CK | Source | Record / operation | Actor as printed | Address | Alone, the row tells |
|---|---|---|---|---|---|---|---|
| r9cf07 | Opens the meeting page from webmail | T1566.002 | Firewall URL | THREAT/url GET | domain\user | host to lure, newly-registered-domain | an outside page reached from Outlook on the web |
| r9cf08 | Run-dialog history value written | T1204.004 | EDR registry | RegistryValueSet / Sysmon 13 on `...\Explorer\RunMRU` | explorer.exe | host | something was run from Win+R |
| r9cf09 | explorer.exe starts mshta.exe | T1218.005 | EDR process | ProcessCreated | user | host | an HTML application host started from the shell |
| r9cf10 | Alert: Suspicious command in RunMRU registry | T1204.004 | EDR alert | AlertEvidence | user | host | the product judged the Run entry suspicious |
| r9cf11 | mshta.exe connects out | T1105 | EDR network | ConnectionSuccess | mshta.exe | host to stage :443 | mshta talks to the internet |
| r9cf12 | mshta.exe starts PowerShell | T1059.001 | EDR process | ProcessCreated | user | host | a script host chain |
| r9cf13 | A 3.0 MB PE is downloaded | T1105 | Firewall URL | THREAT/file | domain\user | host to stage | an executable from the same stage host |
| r9cf14 | PowerShell writes AudioDriverFix.exe in Temp | T1105 | EDR file | FileCreated | powershell.exe | host | the same SHA-256 as the download, unsigned |
| r9cf15 | The program starts | (none) | EDR process | ProcessCreated | user | host | an unsigned binary from Temp, parent PowerShell |
| r9cf16 | The program connects out | T1071.001 | EDR network | ConnectionSuccess | AudioDriverFix.exe | host to relay :443 | ties the process to the relay address |
| r9cf17 | First POST, 2 KB out, 18 KB back | T1071.001 | Firewall URL | THREAT/url POST | domain\user | host to relay | a check-in |
| r9cf18 | Second POST, 2.1 MB out | T1041 | Firewall URL | THREAT/url POST | domain\user | host to relay | data left the host |
| r9cf19 | Alert: Possible theft of passwords and other sensitive web browser information | T1555.003 | EDR alert | AlertEvidence | user | host | what was taken: saved passwords and session data |
| r9cf20 | Her session ID signs in from abroad | T1550.004 | Entra sign-in | Sign-in activity, Exchange Online | UPN | 198.51.100.x, Bucharest | same sessionId as r9cf01, unmanaged device, MFA by claim |
| r9cf21 | Mailbox read, Inbox, 41 items | T1114.002 | M365 audit | MailItemsAccessed Bind | UPN | same outside address | same AADSessionId |
| r9cf22 | Mailbox read, Sent Items, 23 items | T1114.002 | M365 audit | MailItemsAccessed Bind | UPN | same outside address | same AADSessionId |

## What is deliberately not logged

- The clipboard write by the page and the paste itself. No product in the stack logs them, and the scope
  rule keeps the pasted text out anyway. The RunMRU row is the trace.
- The stealer reading the browser's Login Data, Cookies and Local State. The EDR telemetry streams have no
  file-read event, and CISA says LummaC2 stages nothing on disk. The product alert (r9cf19) is the
  evidence, together with the 2.1 MB POST and the later session reuse.
- The session cookie itself. The sessionId and AADSessionId show its use.
- Entra ID Protection "Anomalous token" is an offline detection and would arrive after the shift.
  `riskLevelDuringSignIn` stays `none`, which is a teaching point.

## Benign look-alikes

- r9cf02, r9cf03 and r9cf04: incident INC0071346 ("Teams: no audio in meetings"). The service desk sends
  KB0012045. On WS-SALES-1876 the same RunMRU key is written by explorer.exe with the same redaction, and
  explorer.exe starts powershell.exe one second later. Same row shapes as r9cf08 and r9cf09. Microsoft's own
  "Clear the Teams client cache" article tells users to use Win+R. Telling the two apart takes context: an
  open ticket, no network connection, no file and no alert after it.
- r9cf05 and r9cf06: the victim's own laptop reuses the same session from the office. Same sessionId,
  "Previously satisfied", MailItemsAccessed with the same AADSessionId. It differs only in device ID,
  compliance, office egress and a handful of items.
- r9cf01: her interactive morning sign-in, which establishes the session (baseline).

## Pivots

| Value | Rows |
|---|---|
| Entra session ID `5e81c2d4-...` | r9cf01, r9cf05, r9cf06, r9cf20, r9cf21, r9cf22 |
| Outside sign-in address | r9cf20, r9cf21, r9cf22 |
| Stage host and address | r9cf11, r9cf13 |
| AudioDriverFix.exe SHA-256 | r9cf13 (filedigest), r9cf14, r9cf15, r9cf16, r9cf19 |
| Relay host and address | r9cf16, r9cf17, r9cf18 |
| Host and user | r9cf07 to r9cf19 |
| Process chain (pids) | explorer to mshta (r9cf09, r9cf10, r9cf11, r9cf12), PowerShell (r9cf12, r9cf14, r9cf15), program (r9cf15, r9cf16, r9cf19) |

## Roles

- **Tier-1** first sees the Medium alert "Suspicious command in RunMRU registry" on the finance laptop.
  They must not close it by analogy with the sales laptop's RunMRU plus PowerShell rows, which match the
  service desk ticket. Alternatively they see a sign-in from Bucharest on an unmanaged device for the same
  user.
- **Tier-2** walks the chain explorer.exe, mshta.exe, PowerShell, unsigned Temp binary, with the matching
  hash on the firewall download. They tie the two POSTs to the binary by address, then link the host to the
  identity: same user, the replay comes after the 2.1 MB POST, and the replay's sessionId equals her
  morning session.
- **Tier-3** confirms what was taken: browser passwords and session data (r9cf19), about 2.1 MB out
  (r9cf18), and which mailbox folders the replayed session bound (Inbox 41, Sent Items 23). They confirm
  that no other host talked to the stage or relay hosts (scope), and that the replay touched only Exchange.
- **SOC Manager** approves isolating the laptop and revoking the user's sessions (revokeSignInSessions),
  then a password reset, and resetting the credentials saved in the browser. The hard call: she is a finance
  user in the middle of a meeting on that laptop. Isolation cuts her off, and revoking sessions signs her
  out everywhere, while the outside session is reading her mail right now.

## Real cases

- Sekoia, "ClickFix tactic: The Phantom Meet" (Oct 2024): fake Google Meet pages show a microphone or
  headset problem and a "Try Fix" button. The copied command uses mshta and an HTA. Payloads were StealC
  and Rhadamanthys.
- Microsoft Threat Intelligence, "Think before you Click(Fix)" (Aug 2025): RunMRU, Win+R, Lumma as the most
  common payload, and Defender alert names including "Suspicious command in RunMRU registry" and
  "Information stealing malware activity".
- Microsoft Threat Intelligence, Lumma Stealer (May 2025): ClickFix chains through mshta then PowerShell,
  theft of passwords and session cookies, and the alerts "Suspicious mshta process launched" and "Possible
  theft of passwords and other sensitive web browser information".
- CISA/FBI AA25-141B (May 2025): LummaC2 runs in memory, steals browser data and posts to its C2.
- Microsoft DCU, May 2025 takedown: about 394,000 infected Windows computers and about 2,300 domains.
- Proofpoint, ClickFix flooding the threat landscape. Unit 42, a Lumma chain led by mshta. Red Canary 2025
  Threat Detection Report: Malicious Copy and Paste ranked #8, 13.9% of customers.
- Microsoft token theft playbook and linkable identifiers: one session ID across all tokens of one root
  sign-in, carried into Exchange as AADSessionId.

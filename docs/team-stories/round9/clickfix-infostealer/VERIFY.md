# VERIFY: clickfix-meeting-stealer-session

## Level 1: each row

Each row was checked against its schema card, the vendor page that was fetched, and the native validator. The
round test renders all 22 rows natively, with zero `validateNative` violations, on nexacorp, on globallogis and
in a pinned named-organization timeline.

- Run-dialog history row: on Defender this is DeviceRegistryEvents RegistryValueSet. Its columns were checked
  against MS Learn and `InitiatingProcessFileName` is explorer.exe. On Sysmon it is Event 13 SetValue, with
  Image explorer.exe and TargetObject `...\Explorer\RunMRU\a`. The data field is the marker `[redacted]`, by
  owner decision and not a product value. This is the one deliberate departure from R1.
- Process rows: ProcessCreated, with each command line holding only the image name. The R6 checker ignores
  such a command line. The parent chain matches pid for pid.
- Alert titles: "Suspicious command in RunMRU registry" and "Possible theft of passwords and other
  sensitive web browser information" are Defender for Endpoint alert titles quoted in Microsoft's ClickFix
  and Lumma posts. Defender renders them verbatim; Sophos renders them as its own detection rows.
- Firewall rows: PAN THREAT/url and THREAT/file, with categories `newly-registered-domain` and `unknown`
  (PAN-DB slugs from the card) and `http_method` get/post.
- Entra sign-in rows: `authenticationMethod` "Previously satisfied" is listed on the Graph authenticationDetail
  page. "MFA requirement satisfied by claim in the token" comes from the card. The Primary authentication row
  is left out, and MS Learn documents that this row is not always logged. `sessionId` comes from the Graph
  beta signIn page and the card. `riskLevelDuringSignIn` is `none`.
- MailItemsAccessed: RecordType 50, Bind, with `AppAccessContext.AADSessionId`. These fields come from the
  card and from MS Learn's linkable-identifiers page.

## Level 2: the story

- **Tier-1 first sign.** The Medium RunMRU alert on the finance laptop is the first sign, or the Bucharest
  sign-in. The trap is real: the sales laptop shows the same RunMRU row and explorer.exe starting
  powershell.exe. Only the open ticket, the lack of any network activity or file afterwards, and the lack
  of an alert tell it apart.
- **Every step proven.** Every kill-chain step has its row. The pivots match in the render:
  - the session ID is identical in r9cf01, r9cf05 and r9cf20 (`sessionId`) and in r9cf06, r9cf21 and
    r9cf22 (`SessionId` and `AADSessionId`), on both companies;
  - the binary's hash matches across the firewall filedigest, the file row, the process row and the alert;
  - the relay domain re-drawn by the engine is the same in r9cf16, r9cf17 and r9cf18.
- **Order is physically possible.**
  - The session exists before it is reused (07:45, then 09:47 authored).
  - The download comes before the file write, and the file write before the process start.
  - The theft alert follows the POSTs, and the replay comes 30 minutes after the 2.1 MB POST.
- **No row contradicts another.** On each render one host has one address, and the outside address is the
  same across the replay and both mailbox reads. The replay is the only row from an unmanaged device.
- **No claim without a row.** No description claims a step without a row. Clipboard, file reads and cookie
  content are stated as not logged in STORY.md.
- **The real product would alert.** Both alert titles are ones Microsoft lists for this exact activity.
  "Detected, not blocked" matches the chain continuing.

## Team-variant render (nexacorp, pinned timeline, abridged)

```
r9cf01 entra    j.chen OfficeHome 192.0.2.150 sessionId 5e81c2d4-7a39-4f06-b8d2-c41e9a7f3b60
r9cf02 servicenow INC0071346 (In Progress): Teams: no audio in meetings after update
r9cf03 mde      DeviceRegistryEvents RegistryValueSet ...\Explorer\RunMRU  a = [redacted]  (WS-SALES-1876, explorer.exe)
r9cf04 mde      DeviceProcessEvents explorer.exe > powershell.exe (WS-SALES-1876)
r9cf05 entra    j.chen Exchange Online 192.0.2.150, Previously satisfied, same sessionId, compliant device
r9cf06 m365     MailItemsAccessed Bind 6, AADSessionId 5e81c2d4-...
r9cf07 paloalto THREAT/url GET <lure>.example newly-registered-domain, referer outlook.office.com
r9cf08 mde      RegistryValueSet ...\Explorer\RunMRU a = [redacted]  (WS-FIN-2847, explorer.exe)
r9cf09 mde      ProcessCreated explorer.exe > mshta.exe
r9cf10 mde      AlertEvidence "Suspicious command in RunMRU registry" Execution, T1204.004
r9cf11 mde      ConnectionSuccess mshta.exe > 203.0.113.x:443
r9cf12 mde      ProcessCreated mshta.exe > powershell.exe
r9cf13 paloalto THREAT/file rt.bin pe 3184640 bytes
r9cf14 mde      FileCreated AudioDriverFix.exe in Temp (same SHA-256)
r9cf15 mde      ProcessCreated powershell.exe > AudioDriverFix.exe
r9cf16 mde      ConnectionSuccess AudioDriverFix.exe > relay:443
r9cf17 paloalto THREAT/url POST relay/api/v1/sync 2180 out / 18420 in
r9cf18 paloalto THREAT/url POST relay/api/v1/sync 2214880 out / 310 in
r9cf19 mde      AlertEvidence "Possible theft of passwords and other sensitive web browser information" CredentialAccess
r9cf20 entra    j.chen Exchange Online 198.51.100.x Bucharest RO, deviceId "", isManaged false, Previously satisfied, same sessionId
r9cf21 m365     MailItemsAccessed Bind 41 \Inbox, AADSessionId 5e81c2d4-..., 198.51.100.x
r9cf22 m365     MailItemsAccessed Bind 23 \Sent Items, AADSessionId 5e81c2d4-..., 198.51.100.x
```

Globallogis renders the endpoint rows as Sysmon (registry, network, file) and Sophos (process, alerts), and
the web rows as Cisco FTD. The pivots are the same.

## Notes

- The Entra module derives `autonomousSystemNumber` for the outside address. That is module behaviour, not
  authored; the story does not name an ASN.
- Defender prints `RegistryValueData` as `[redacted]`. The real product would print the data; the redaction
  is the owner's scope rule.

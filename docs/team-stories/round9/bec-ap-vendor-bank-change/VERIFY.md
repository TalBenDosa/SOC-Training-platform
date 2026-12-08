# VERIFY: bec-ap-vendor-bank-change (team only, foundation)

Rendered with `buildTeamTimeline(TENANT_TEMPLATE, "medium", ..., "bec-ap-vendor-bank-change", ..., env("azure"))` and
`nativeView(applyStack(row), ...)`, and through `instantiateStory` on nexacorp, medcore and globallogis. All 17 rows
render natively with zero `validateNative` violations on every company and in the team timeline (round test).

## Level 1: each row on its own

| Row | Native source | Checked against | Result |
|---|---|---|---|
| bvb01 | entra signIn | S23, idp-entra-id card | interactive, compliant Entra-joined device, office egress, own sessionId. OK |
| bvb02 | defender_o365 EmailEvents | S15, email-defender-o365 card | Inbound, Delivered, Inbox/folder, IsFirstContact 0, auth pass. OK |
| bvb03 | servicenow sc_req_item | itsm-servicenow card | state 3 Closed Complete, approval approved, work note with callback. OK |
| bva04, bva05 | defender_o365 EmailEvents | S15 | one message id, two recipients, UrlCount 1, first contact. OK |
| bva06 | defender_o365 UrlClickEvents | S16 | ActionType ClickAllowed, IsClickedThrough false, UrlChain, IPAddress is the office egress (the public address the click came from). OK |
| bva07 | entra signIn | S8, S13, S23 | interactive OfficeHome, password + Authenticator push, unmanaged device, riskEventTypes_v2 [unfamiliarFeatures], medium, location state authored (Virginia) so the module does not fall back to the city. OK |
| bva08 | entra signIn | S13, S23 | nonInteractiveUser, second step "Previously satisfied / MFA requirement satisfied by claim in the token", same sessionId as bva07, a different address and browser. OK (primary-step shape: see unverified) |
| bva09 | m365 ExchangeItem | S14, S3 | MailItemsAccessed, MailAccessType Bind, OperationCount 2, two FolderItems with the thread InternetMessageIds, AppAccessContext.AADSessionId = the Entra sessionId, IssuedAtTime = bva08 time. OK |
| bva10 | m365 ExchangeAdmin | S4, S14 | New-InboxRule, ObjectId mailbox\\., Parameters Name, From, MoveToFolder, MarkAsRead, StopProcessingRules; ClientIP with port as Exchange prints it. OK |
| bva11 | sentinel_alert SecurityAlert | S6, sentinel card | scheduled analytic (ProductName Azure Sentinel, ASI Scheduled Alerts), StartTime = EndTime = bva10 time, entities account + ip, custom details name the rule, folder, sender, address. Tactics column prints the product's own value. OK |
| bvb12 | m365 ExchangeAdmin | S4, S5 | same operation and field set as bva10. OK |
| bva13 | defender_o365 EmailEvents | S15, S12 | look-alike domain, first contact, auth pass for its own domain (a registered look-alike passes SPF/DKIM/DMARC). OK |
| bva14 | m365 ExchangeItem | S14, S3 | Send, Item.Subject, Item.InternetMessageId, ParentFolder Sent Items, AADSessionId. No recipient field (the record does not carry one). OK |
| bva15 | defender_o365 EmailEvents | S15 | EmailDirection Intra-org, same InternetMessageId as bva14, sender the clerk, recipient Vendor Master. OK |
| bvb16 | defender_o365 EmailEvents | S15 | genuine supplier, Delivered Inbox/folder (the rule's move is not visible in EmailEvents and is not claimed). OK |
| bva17 | servicenow sc_req_item | itsm-servicenow card | state 2 Work in Progress, approval requested, work note says callback not performed, invoice in today's run. OK |

## Level 2: the rows as a story

- **Tier-1 first sign without the answer.** Two entry points stand out on their own: the medium-risk OfficeHome
  sign-in from a hosting address on an unmanaged device (bva07) and the Sentinel alert on an RSS rule (bva11). The trap
  is real: bvb12 is the same New-InboxRule operation, same field set, same severity, a mark-as-read move to a folder,
  from the office. It differs only by context (office address, a newsletter sender, a folder the user made, a real
  name versus ".", and an alert that did not fire on it). bvb02/bvb03 are the same "bank details changed" story done
  by the book, so "a supplier changed bank details" is not by itself the answer.
- **Every kill-chain step is provable.** Lure (bva04/05) -> click (bva06) -> relayed sign-in (bva07) -> replay under the
  same sessionId from another address (bva08) -> thread read in that session (bva09) -> rule hiding the real supplier
  (bva10, alert bva11) -> look-alike mail (bva13) -> forward sent in that session (bva14) and delivered internally
  (bva15) -> bank change raised on the forward (bva17). The pivots in evidence.json carry identical values in every
  row (checked in the round test for the session id, the forward message id, the supplier address, the replay address
  and the invoice number).
- **Order is physical.** Click before the relayed sign-in; the replay after it; mailbox actions after the replay; the
  alert after the rule; the forward after the look-alike mail; the ticket after the forward. Gaps of minutes between
  steps fit a person working the mailbox by hand.
- **No contradictions.** One replay address for every mailbox action and the alert; the AiTM address appears only on
  the relayed sign-in, as in S1/S2. One UPN, one object id, one Entra session for the attacker, another for the
  clerk. Office egress is the company's own on every company (src_ip and the native record). Region-less sources only.
- **Claims with no row.** None. The rule's moves of later mail are not claimed (Move is not audited); the Send's
  recipient is proven by bva15, not by the Send record.
- **Would the product alert this way?** The Defender for Cloud Apps inbox-manipulation anomaly was retired in 2025
  (S7), so the alert is a customer's scheduled Sentinel analytic written on the documented pattern (S5, S6). The Entra
  risk is the real-time unfamiliarFeatures detection (S8); the offline AiTM detections are deliberately absent.
- **Team roles.** Tier-1: bva07 or bva11. Tier-2: ties bva10 (From the real supplier) to bva13/bva14/bva15 and sees
  why the genuine reply bvb16 went unseen by the clerk. Tier-3: scope via the lure message id (bva05: m.levi got it,
  no click row), what was read (bva09) and sent (bva14/15) in the attacker session. Manager: hold RITM0071436 and the
  payment, call the supplier on the number on file, revoke sessions and reset the clerk, remove the rule; the hard call
  is that invoice KF-20931 is in today's payment run and the genuine supplier is waiting to be paid.

## Team render (template organization, abridged)

```
bvb01 entra          j.chen to Office 365 Exchange Online from 192.0.2.150, compliant WS-FIN-2847, risk none
bvb02 defender_o365  remittance@alderpackaging.example -> j.chen, Inbound Delivered, IsFirstContact 0
bvb03 servicenow     RITM0071402 state 3, approval approved, callback to number on file + Treasury
bva04 defender_o365  notifications@docvault-share-now.example -> j.chen, UrlCount 1, IsFirstContact 1
bva05 defender_o365  same InternetMessageId -> m.levi
bva06 defender_o365  UrlClickEvents ClickAllowed https://docvault-share-now.example/v/7Q2mK9/remittance-query
bva07 entra          OfficeHome 198.51.100.149 Ashburn/Virginia/US, unmanaged, risk medium [unfamiliarFeatures], sessionId 6b0e3f7a-...
bva08 entra          Exchange Online non-interactive 203.0.113.148 Stockholm, Chrome 140, "MFA requirement satisfied by claim in the token", sessionId 6b0e3f7a-...
bva09 m365           MailItemsAccessed Bind OperationCount 2, KF20931.inv / KF20931.due, AADSessionId 6b0e3f7a-..., 203.0.113.148
bva10 m365           New-InboxRule Name "." From accounts@kestrelfreight.example MoveToFolder "RSS Subscriptions" MarkAsRead True, 203.0.113.148
bva11 sentinel_alert "Inbox rule moves a sender's mail to RSS Subscriptions and marks it read", Medium, account j.chen, ip 203.0.113.148
bvb12 m365           New-InboxRule a.kaplan "Trade show updates" From updates@tradeshowdaily.example -> Newsletters, 192.0.2.150
bva13 defender_o365  accounts@kestrel-freight.example -> j.chen "RE: Invoice KF-20931 - updated remittance details", first contact
bva14 m365           Send "FW: RE: Invoice KF-20931 - updated remittance details", Sent Items, AADSessionId 6b0e3f7a-..., 203.0.113.148
bva15 defender_o365  Intra-org j.chen -> s.patel, same InternetMessageId
bvb16 defender_o365  accounts@kestrelfreight.example -> j.chen "payment confirmation", IsFirstContact 0
bva17 servicenow     RITM0071436 state 2, approval requested, "Callback not performed", opened by s.patel
```

Attacker addresses and the lure domain are re-drawn per render by the engine (here 198.51.100.149, 203.0.113.148,
docvault-share-now.example); the supplier domains appear in benign rows and stay fixed.

## Engine observation (not changed, reported)

On medcore and globallogis the flattened raw `data.office365.ClientIP` / `azure.signinlogs.properties.ipAddress` of the
office rows (bvb01, bvb12) is rewritten by the engine's other-tenant pairs to an address that differs from the row's
`src_ip`, while the native record (what the trainee sees) prints the company's office egress correctly from `src_ip`.
This comes from `instantiateStory` (shared code, pairs applied before the officeEgress pair) and affects every story
with `officeEgress`; left for the owner of that file.

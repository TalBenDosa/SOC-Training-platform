# Evidence ledger: qb-exchange-admin-cfo-mailbox (solo)

Kind: insider / privileged misuse (advanced; quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Learn, Add-MailboxPermission (AccessRights FullAccess, InheritanceType All, AutoMapping $false keeps the mailbox out of the grantee's Outlook).
  https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/add-mailboxpermission
- S2 Microsoft Learn, Manage mailbox auditing (Full Access = Delegate sign-in type; MailItemsAccessed audited by default for Delegate).
  https://learn.microsoft.com/en-us/purview/audit-mailboxes
- S3 MITRE ATT&CK T1098.002 Additional Email Delegate Permissions (Add-MailboxPermission).
  https://attack.mitre.org/techniques/T1098/002/
- S4 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- dxa00 RITM: the CEO asks Full Access for the assistant; dxa01 Add-MailboxPermission by the same administrator from the office, AutoMapping True; dxa02 the assistant's MailItemsAccessed (LogonType 2) (look-alikes).
- dxa05 Add-MailboxPermission by the administrator from a home address: self, FullAccess on the CFO mailbox, InheritanceType All, AutoMapping False - T1098.002.
- dxa06 MailItemsAccessed Bind (3 items) and dxa07 MailItemsAccessed Sync on the CFO mailbox as a delegate (LogonType 2) - T1114.002.
- dxa08 ServiceNow incident from the daily mailbox-permission review: a grant with no request.

## Pivots
- the administrator: dxa00 (fulfiller), dxa01, dxa05-dxa08
- home address: dxa05-dxa07
- CFO mailbox: dxa05-dxa08

## Not logged
- The administrator's sign-in is not in the story (an earlier session): an Okta session from the same address would, under an Entra-stack render, need the UAL token's AADSessionId to equal the converted sign-in session, which the engine does not thread. The M365 records carry the address and the token issue time (AppAccessContext.IssuedAtTime before the grant).

## Unverified
- MailItemsAccessed requires the audit license tier (E5 or add-on); the story assumes the bank has it.

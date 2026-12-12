# Evidence ledger: qb-deal-room-anyone-link (solo)

Kind: identity / data exposure (advanced; quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Learn, Use sharing auditing in the audit log (AnonymousLinkCreated: an Anyone link; AnonymousLinkUsed; SharePoint Sharing schema).
  https://learn.microsoft.com/en-us/purview/audit-log-sharing
- S2 MITRE ATT&CK T1213.002 Data from Information Repositories: Sharepoint (bulk access to SharePoint files).
  https://attack.mitre.org/techniques/T1213/002/
- S3 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S4 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- dlr00 Marketing's AnonymousLinkCreated on the published rates brochure, from the office (look-alike, same operation and record shape).
- dlr01 policy CHALLENGE (password accepted), dlr02 push sent, dlr03 push approved (one push), dlr04 session start, all one outside address - T1078.
- dlr05 user.authentication.sso to Microsoft Office 365.
- dlr06-08 SharePoint FileDownloaded x3 from the DealRoom-Orion site (RecordType 6) - T1213.002.
- dlr09 AnonymousLinkCreated on the valuation model (RecordType 14, EventData View, UniqueSharingId).
- dlr10 ServiceNow incident from the deal lead: an Anyone link nobody on the team made.

## Pivots
- outside address: dlr01-dlr09
- Okta externalSessionId: dlr01-dlr05
- file name Orion_Valuation_Model_v7.xlsx: dlr07, dlr09, dlr10

## Not logged
- How the password was obtained (reuse, an infostealer) leaves no company record.
- AnonymousLinkUsed (someone opening the link) is left out: the UserId the service records for an anonymous visitor was not verified, and the native module would print a person.

## Unverified
- MITRE has no exact technique for creating an Anyone link; the link row carries no ATT&CK tag rather than a misfit one.

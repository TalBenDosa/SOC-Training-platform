# Evidence ledger: okta-m365-inbox-rule-foreign-signin (solo)

Kind: BEC (foundation; quantumbank) - same family as m365-inbox-rule-foreign-signin. Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Security blog, Detecting and mitigating a multi-stage AiTM phishing and BEC campaign (2023-06-08: stolen session cookie, inbox rule moving mail to Archive and marking it read, mails to contacts, 'Suspicious inbox manipulation rule').
  https://www.microsoft.com/en-us/security/blog/2023/06/08/detecting-and-mitigating-a-multi-stage-aitm-phishing-and-bec-campaign/
- S2 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- mio00 the user's own newsletter rule from the office (look-alike).
- mio01 Okta session start from a hosting address abroad - T1078; mio02 user.authentication.sso to Microsoft Office 365.
- mio03 New-InboxRule '.', MoveToFolder Archive, MarkAsRead True from the same address - T1564.008.

## Pivots
- outside address and Okta session: mio01-mio03

## Not logged
- No Defender for Cloud Apps alert: the Okta shop's stack lists no Sentinel/MCAS; the rule itself is the evidence.

## Unverified
- none beyond the sources above

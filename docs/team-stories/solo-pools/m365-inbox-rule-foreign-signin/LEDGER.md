# Evidence ledger: m365-inbox-rule-foreign-signin (solo)

Kind: BEC (foundation; nexacorp, medcore, globallogis). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Security blog, Detecting and mitigating a multi-stage AiTM phishing and BEC campaign (2023-06-08: stolen session cookie, inbox rule moving mail to Archive and marking it read, mails to contacts, 'Suspicious inbox manipulation rule').
  https://www.microsoft.com/en-us/security/blog/2023/06/08/detecting-and-mitigating-a-multi-stage-aitm-phishing-and-bec-campaign/
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- mir00 the user's own New-InboxRule 'Newsletters' from the office (look-alike, same parameter keys).
- mir01 Entra sign-in from a hosting address abroad, MFA satisfied by claim in the token, unfamiliarFeatures - T1550.004.
- mir02 New-InboxRule '.', words invoice/payment/remittance/bank, MoveToFolder Archive, MarkAsRead True - T1564.008.
- mir03 Defender for Cloud Apps alert 'Suspicious inbox manipulation rule' (named in the Microsoft blog) in Sentinel.

## Pivots
- sessionId 7c2e91b4-...: mir01, mir02
- outside address: mir01-mir03

## Not logged
- How the session cookie was taken (an AiTM page) is outside the company's logs in this variant.

## Unverified
- none beyond the sources above

# Evidence ledger: okta-aitm-client-payment-redirect (solo)

Kind: BEC / fraud (advanced; quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 Microsoft Security blog, Detecting and mitigating a multi-stage AiTM phishing and BEC campaign (2023-06-08: stolen session cookie, inbox rule moving mail to Archive and marking it read, mails to contacts, 'Suspicious inbox manipulation rule').
  https://www.microsoft.com/en-us/security/blog/2023/06/08/detecting-and-mitigating-a-multi-stage-aitm-phishing-and-bec-campaign/
- S2 Okta Support, System Log queries for attempted account takeover (auth_via_mfa FAILURE, user.mfa.factor.reset_all, user.mfa.factor.activate, user.account.privilege.grant, system.api_token.create).
  https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover
- S3 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- apr00 the manager's own Send to another client from the office (look-alike).
- apr01 lure delivered (Proofpoint) - T1566.002; apr02 click - T1204.001.
- apr03-apr06 Okta CHALLENGE, push sent, approved, session start, all from the relay address - T1557.
- apr07 user.authentication.sso to Microsoft Office 365 with the same externalSessionId from a second address.
- apr08 New-InboxRule hiding transfer/IBAN/settlement replies - T1564.008; apr09 Send to the corporate client - T1534; apr10 ServiceNow call-back.

## Pivots
- Okta externalSessionId: apr03-apr07 (two addresses)
- replay address: apr07-apr09
- the manager: every row

## Not logged
- The relay page and the cookie theft itself.

## Unverified
- none beyond the sources above

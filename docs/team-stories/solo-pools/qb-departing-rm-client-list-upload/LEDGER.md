# Evidence ledger: qb-departing-rm-client-list-upload (solo)

Kind: insider (advanced; quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 MITRE ATT&CK T1567.002 Exfiltration to Cloud Storage.
  https://attack.mitre.org/techniques/T1567/002/
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.
- Reference: CISA, Insider Threat Mitigation Guide (resource page read; it frames loss of sensitive data by insiders but gives no indicator detail).

## Rows
- dru00 HR leaver request, last day ahead (context); dru01 a colleague's upload to the bank's client portal (look-alike).
- dru02 Okta session from home; dru03 SSO to the Client CRM app; dru04 Zscaler GET of the full client-book export, 18.9 MB - T1213.
- dru05 Zscaler POST of 18.9 MB to a personal file-sharing domain; dru06 share link created - T1567.002.

## Pivots
- the banker: every row
- byte counts: export received ~ upload sent
- home address: dru02-dru06

## Not logged
- The file on the laptop between download and upload (no EDR file rule in this story).

## Unverified
- Zscaler category 'Miscellaneous or Unknown' and 'Professional Services' are labels used in the catalog; the card marks storage category names as unverified, so no storage category is claimed.

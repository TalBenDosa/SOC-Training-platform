# Evidence ledger: web-card-testing-checkout (solo)

Kind: web / fraud (advanced; rocketstack, globallogis, quantumbank). Defender telemetry only; documentation addresses; keys end EXAMPLE.

## Sources
- S1 OWASP Automated Threats to Web Applications, OAT-001 Carding (multiple payment authorisation attempts to verify bulk stolen card data).
  https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-001_Carding
- S2 Repo schema cards read for field names: docs/log-schemas/cloud-aws-cloudtrail.md, idp-okta.md, idp-entra-id.md, collab-m365.md, proxy-zscaler-zia.md.

## Rows
- cct00-03 a customer loads /checkout, two 402 then 200 on the authorize endpoint, with the checkout page as referrer (look-alike).
- cct10-23 fourteen POSTs to /api/v2/checkout/authorize from four addresses, one browser string, no referrer, no page load: eleven 402, three 200 (T1657 on approvals).
- cct30 WAF rate rule blocks one address; cct31 ServiceNow incident from Finance on the processor's report (no count stated).

## Pivots
- browser string and missing referrer across the four addresses
- endpoint path
- WAF block names the busiest address

## Not logged
- Card numbers and amounts are not in an access log; the processor's report is the confirmation.

## Unverified
- The 402 status for a declined card is this application's choice (a common payment-API convention), not a standard.

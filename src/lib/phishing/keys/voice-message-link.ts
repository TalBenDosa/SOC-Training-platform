import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voice-message-link",
  verdict: "legitimate",
  summary:
    "A real voicemail notification from Brackwater Homes' hosted telephony provider, Dunwray Voice, on the first morning of its second notification platform. Everything the user noticed is true: the sender domain dunwray-alerts.com was registered on 12 November, one intel engine flags it as newly registered, no recording is attached, the Play button goes through a click-tracking host and the link expires. That is also exactly what a voicemail lure looks like, so the surface decides nothing. " +
    "The tools decide. Ownership: the WHOIS of dunwray-alerts.com names Dunwray Communications Ltd as registrant, at the same registrar and on the same name servers (ns1 and ns2.dunwray.co.uk) as dunwray.co.uk, registered in 2009; the OV certificate of link.dunwray-alerts.com names the same company; the SPF record includes _spf.dunwray.co.uk and DMARC reports go to dunwray.co.uk. " +
    "Sending: the message left mta2.dunwray.co.uk (198.51.100.51), the same relay as the earlier notices from voicemail@dunwray.co.uk in the mail search; DKIM d=dunwray-alerts.com verifies and aligns, and DMARC (p=reject) passes. " +
    "Change: the provider told our telephony administrator on 18 November that notifications move to dunwray-alerts.com on 7 December; CHG0007731 and the provider's settings audit show the platform move at 18:00 and the 'link only' delivery chosen by our own administrator at 18:12, after a data protection review. The provider's voicemail log holds this exact call (09:11:22, +44 113 496 0388, 0:38, message 7f3a91c2). " +
    "The decisive correlation is the sign-in. The proxy shows the tracker, the provider's portal, a SAML redirect to login.microsoftonline.com for our own tenant (the tenant id in that URL is the X-MS-Exchange-CrossTenant-Id of our own mail), her browser posting the SAML response to the reply URL registered in our enterprise application 'Dunwray Voice Portal', and then the audio file. Entra logged one interactive sign-in to that app at 09:31:51 from the office address 192.0.2.41, with her Edge, on her compliant laptop BWH-LT-0217 and inside the session that began with Windows Hello at 08:02; the token came from the device's sign-in session, so no password was typed. Nothing else signed in as her. A relay page would have produced a sign-in from the relay's address. " +
    "Tell her it is the voicemail service and thank her for checking; no password reset, nothing to block or purge. Blocking the sender or the tracking host would cut voicemail off for every member of staff.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "dunwray-alerts.com is the provider's name plus a word, registered four weeks ago: the shape of a combo-squat. Here the WHOIS registrant, the name servers, the SPF include and the OV certificate all tie it to Dunwray Communications Ltd, and the provider announced the address to our administrator on 18 November. New is not the same as foreign." },
    { spot: "s11", explain: "No recording attached. Our own telephony administrator switched delivery to 'Email with link only' on 7 December at 18:12 after a data protection review (CHG0007731 and the provider's settings audit). The earlier notices carried a WAV because the setting was different then." },
    { spot: "s12", explain: "The Play button goes through link.dunwray-alerts.com, a click tracker that marks the message as heard, and on to portal.dunwray.co.uk, the portal the earlier notices linked to directly. Click tracking that ends on the sender's own portal is not a redirect to somewhere else." },
    { spot: "s13", explain: "'For your security this link works for 14 days' is an ordinary expiry line: the recordings are deleted after 30 days anyway, and the line offers the desk phone as another way to listen. Lure pressure is minutes or hours and a threat." },
    { spot: "e8", explain: "The proxy files link.dunwray-alerts.com under Newly Registered Domains because of its age alone. The 302 goes to portal.dunwray.co.uk, the provider's portal she also used on 24 November, and nowhere else." },
    { spot: "w1", explain: "One engine rates it suspicious, with only the registration date as its note, and the others have no rating: that is true of every new domain, wanted or not. Read the rest of the same WHOIS block: the registrant, the registrar and the name servers are the provider's." },
    { spot: "e13", explain: "Her browser did send 12 KB to the portal. It is the SAML response our own identity provider issued, posted to the reply URL registered in our enterprise application; her password did not go to the portal, and Entra shows the token came from the device's sign-in session." },
  ],
  auth: {
    sendingIp: "198.51.100.51",
    envelopeDomain: "dunwray-alerts.com",
    fromDomain: "dunwray-alerts.com",
    dkimDomain: "dunwray-alerts.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta2.dunwray.co.uk (198.51.100.51)' is the hop into our Exchange Online (our stamp sits right above it; CIP:198.51.100.51 in X-Forefront-Antispam-Report). Below it, the provider's own Postfix took the message from notify-p2-04.int.dunwray.co.uk on its internal network. " +
      "Envelope: Return-Path bounces+vm2.7f3a91c2@dunwray-alerts.com; the SPF record of dunwray-alerts.com is 'include:_spf.dunwray.co.uk -all', and _spf.dunwray.co.uk lists 198.51.100.50/31, which holds .51: pass, and the same domain as From, so SPF counts for DMARC. " +
      "DKIM: one DKIM-Signature, d=dunwray-alerts.com s=dn2611; the key is published at dn2611._domainkey.dunwray-alerts.com and the signature verifies (our stamp: dkim=pass header.d=dunwray-alerts.com); aligned. " +
      "DMARC (RFC 9989): _dmarc.dunwray-alerts.com publishes p=reject; both identifiers pass aligned, so DMARC passes. This proves the owner of dunwray-alerts.com sent it; the WHOIS block and the relay show the owner is the telephony provider.",
  },
  actions: {
    required: ["notify_user", { action: "verify_out_of_band", optional: true }],
    wrong: ["block_sender", "block_url", "block_ip", "purge_mailboxes", "reset_credentials", "revoke_downstream", "isolate_host", "report_brand", "mark_spam"],
  },
  clears: [
    {
      spots: ["h1", "h2"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Our stamp: SPF passes for dunwray-alerts.com from 198.51.100.51 (inside _spf.dunwray.co.uk), DKIM d=dunwray-alerts.com s=dn2611 verifies against the published key and aligns, DMARC with p=reject passes. On its own that proves only that the domain's owner sent it; the WHOIS and the relay say who the owner is.",
    },
    {
      spots: ["w1", "w2"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "WHOIS: dunwray-alerts.com (registered 2026-11-12) and dunwray.co.uk (registered 2009-06-22) both name Dunwray Communications Ltd as registrant, use the same registrar (MarkMonitor) and the same name servers ns1 and ns2.dunwray.co.uk. The OV certificate of link.dunwray-alerts.com names the same company, and DMARC reports for the new domain go to dunwray.co.uk.",
    },
    {
      spots: ["h3", "h10", "e5", "e6"], reason: "real_infrastructure", accept: ["known_thread", "aligned_auth"],
      explain: "The message left mta2.dunwray.co.uk (198.51.100.51), the provider's relay, after its own Postfix took it from notify-p2-04 on the provider's internal network. The earlier notices to her from voicemail@dunwray.co.uk (24 November and 7 December, in the mail search) came through the same relay from notify-p1-02, with the same Message-ID form vm.<time>.2217.<message id> and DKIM d=dunwray.co.uk passed by our stamp.",
    },
    {
      spots: ["e23", "e24", "e7"], reason: "approved_change", accept: ["expected_by_user"],
      explain: "The provider told our telephony administrator on 18 November that notifications move to voicemail@dunwray-alerts.com on 7 December, with Play links through link.dunwray-alerts.com and a new 'link only' option. CHG0007731 (approved 1 December, implemented 7 December 18:25) and the provider's settings audit show the move at 18:00 and our administrator choosing link only at 18:12 after a data protection review.",
    },
    {
      spots: ["e21", "e25", "e26", "e12", "e15", "h11"], reason: "real_infrastructure", accept: ["usual_pattern", "approved_change"],
      explain: "The sign-in went to our own identity provider and only to the provider's app. The SAML redirect at 09:31:50 goes to login.microsoftonline.com for tenant 4b79d7b3-..., the same tenant id as X-MS-Exchange-CrossTenant-Id in our own mail; Entra logged one interactive sign-in to 'Dunwray Voice Portal' at 09:31:51 from 192.0.2.41, her Edge, BWH-LT-0217 and her own session; the enterprise application lists the portal's reply URL; the audio file followed at 09:31:55, and the provider's voicemail log records the same message 7f3a91c2 as started in the portal player by her single sign-on account (stopped after six seconds, as she says she stopped).",
    },
    {
      spots: ["e17", "e18", "e19", "e20", "e22"], reason: "usual_pattern",
      explain: "Her baseline: Windows Hello on BWH-LT-0217 at 08:02, Outlook and the Teams web client from the office address 192.0.2.41 in the same session, Outlook again at 09:34, and a sign-in to the same Dunwray Voice Portal app on 24 November from the same office and laptop, the day she played the voicemail of 24 November. Same session, same device, same address, her own browser.",
    },
  ],
  scope: {
    recipients: [], accounts: [], hosts: [],
    optional: { recipients: ["r.ashgrove@brackwater-homes.org.uk"] },
  },
  keyTerms: ["SAML ACS", "primaryRefreshToken"],
  skills: [
    "Telling a provider's new notification domain from a combo-squat (WHOIS registrant, name servers, SPF include, certificate organisation)",
    "Comparing a notice with the provider's earlier notices (relay, Message-ID form, DKIM domain)",
    "Following a click-tracking link to the provider's portal and a SAML sign-in to the organisation's own identity provider",
    "Correlating a proxy SAML flow with the identity provider's sign-in row (tenant, app, address, device, session)",
    "Why 'new domain, no attachment, tracked link, expiry line' is not a verdict",
  ],
  reference:
    "Hosted telephony platforms let administrators send voicemail emails with or without the audio file, and data protection reviews push organisations towards link-only delivery with single sign-on to the portal (for example the 'Include attachment with email' option in RingCentral's admin portal, support article 9740, and the organisation voicemail settings in Webex Calling, help article hc69wk). " +
    "Voicemail notifications are also a long-running lure theme that copies exactly this surface, a missing recording and a Play button to a sign-in page (Zscaler ThreatLabz, 'New Voicemail-Themed Phishing Attacks Use Evasion Techniques and Steal Credentials', July 2020, and 'Resurgence of Voicemail-themed Phishing Attacks Targeting Key Industry Verticals in the US', June 2022), which is why reported-phish queues receive real notices after every provider change. Organisation, provider and people are fictional.",
};

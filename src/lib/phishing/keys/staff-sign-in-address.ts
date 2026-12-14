import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "staff-sign-in-address",
  verdict: "legitimate",
  summary:
    "The cooperative's own new sign-in page. Everything the user noticed is true: the domain kaurivale-id.nz is a week old, its certificate is six days old, intel has nothing on it and one engine rates it suspicious with only its registration date as the note. A look-alike would look exactly like this on the surface, so the surface decides nothing. " +
    "The rows decide. WHOIS names Kaurivale Growers Cooperative Limited as registrant, at the same registrar as kaurivale.nz, and both zones sit on the same four Route 53 name servers (one reusable delegation set). The zone export shows login.kaurivale-id.nz as a CNAME to kaurivale.customdomains.okta.com, the cooperative's own identity provider tenant, with the verification TXT next to it; the identity provider's console lists the domain as verified and in use. " +
    "Change CHG0041187 registered the domain on 1 December and switched the intranet tile on 7 December at 22:40; IT announced it to all staff on 4 December and reminded them on 7 December. " +
    "The decisive correlation: her POST to /idp/idx/identify at 08:47:21 is followed by a session start at 08:47:22 and a successful push sign-in at 08:47:29 in our own Okta System Log, both from her own address 192.0.2.62 with her own browser, and her session then went only to our apps. A relay page would have produced a sign-in from the relay's address, not hers. " +
    "Tell her it is the real page and thank her for checking the address; nothing to reset, nothing to block. Blocking the domain would lock every member of staff out of sign-in.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "A domain registered last week is a strong signal for a link in a mail, but here WHOIS, the zone and the change record tie it to the cooperative itself. New is not the same as foreign." },
    { spot: "e1", explain: "The proxy files the host under 'Newly Registered Domains' because of its age alone. The referer is our own intranet: she reached it from the 'Staff apps' tile, not from a message." },
    { spot: "e2", explain: "She did send her password to this host, which would be a credential loss on a foreign page. On our own identity provider it is an ordinary sign-in, and the Okta row eight seconds later proves where it went." },
    { spot: "s5", explain: "The form posts to /idp/idx/identify on the same host. The path is the identity provider's standard one; on a copy it would prove nothing either way, and here the host is ours." },
    { spot: "s4", explain: "'From Tuesday 8 December staff sign in here' is the kind of line a copy could also carry. It is true here because the announcement and the change record say the same." },
  ],
  actions: {
    required: ["notify_user"],
    wrong: ["block_url", "block_ip", "reset_credentials", "block_sender", "purge_mailboxes", "isolate_host", "report_brand"],
  },
  clears: [
    {
      spots: ["e9", "s1", "w1", "w2"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "WHOIS: registrant Kaurivale Growers Cooperative Limited, registrar MarkMonitor, the same as kaurivale.nz. The Route 53 export shows the zone on the cooperative's own delegation set (the same four name servers as kaurivale.nz) and login.kaurivale-id.nz as a CNAME to kaurivale.customdomains.okta.com with the verification TXT.",
    },
    {
      spots: ["e3", "e4", "e20", "e21", "e10"], reason: "real_infrastructure", accept: ["brand_owned_domain", "usual_pattern"],
      explain: "The sign-in landed in the cooperative's own Okta tenant: a session start at 08:47:22, right after her password POST of 08:47:21, and the push sign-in at 08:47:29, both from 192.0.2.62 (the Te Puke office, AS64599) with her own Chrome, and SSO only to our own apps. The admin console lists the domain as verified and in use.",
    },
    {
      spots: ["e8", "e6", "e7"], reason: "expected_by_user",
      explain: "Change CHG0041187 (approved 26 November, implemented 7 December 22:41) registered the domain and moved the intranet tile; the all-staff announcement of 4 December and the reminder of 7 December named login.kaurivale-id.nz. She was told to expect this address; she had not read the mail.",
    },
  ],
  scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["j.mcalister@kaurivale.nz", "t.harland@kaurivale.nz", "r.devlin@kaurivale.nz"] } },
  keyTerms: ["CNAME"],
  skills: [
    "Telling an organisation's own new domain from a look-alike (WHOIS registrant, name servers, CNAME)",
    "Custom sign-in domains on an identity provider",
    "Correlating a proxy POST with the identity provider's own sign-in row",
    "Why 'new domain, fresh certificate, unrated' is not a verdict",
  ],
  reference:
    "Organisations move sign-in to custom or separate identity domains (Okta custom URL domain documentation: CNAME to <org>.customdomains.okta.com plus a TXT verification record; cookie isolation from marketing sites run by third parties). " +
    "Reported-phish queues carry a large share of legitimate look-alikes, and users trained on 'check the address' report genuine new addresses (APWG and vendor reporting on user-reported phishing volumes, 2024 and 2025). Organisation and people are fictional.",
};

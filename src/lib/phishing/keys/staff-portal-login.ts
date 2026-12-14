import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "staff-portal-login",
  verdict: "legitimate",
  summary:
    "The municipality's own staff sign-in, met for the first time on the rota. On 7 December ICT moved the rota app (rota.osmarby.se) behind the staff sign-in on sts.osmarby.se and gave that page a new 'Staff Portal' look (change CHG0041127), " +
    "so the rota link of this morning's mail now opens a sign-in page e.sjoberg had never seen for the rota, with her address already in the box and a request for her password. That is what a copied sign-in page looks like too, which is why she asked. " +
    "The look decides nothing; three checks do. The address bar shows sts.osmarby.se on TLS, and the domain lookup shows osmarby.se registered by Ösmarby kommun since 1998 with an organisation-validated certificate for sts.osmarby.se in the municipality's name. " +
    "The page source and the URLs tool show the form posts back to the same address on sts.osmarby.se, the AD FS sign-in, and the address is filled in from login_hint, which single sign-on puts in the link on purpose. " +
    "The proxy shows her POST at 09:15:07 went to our own sts.osmarby.se, followed by the hand-over to rota.osmarby.se and the rota itself, and AD FS logged a token for the Rota application to her usual workstation address and browser at the same second, as it did for her colleague at 07:51. " +
    "The rota mail came from the Scheduling Office's own mailbox on our Exchange server, and ICT announced the move on 3 December. Tell her it was the real sign-in and that typing her password there was right; no reset, no block.",
  indicators: [],
  decoys: [
    { spot: "s8", explain: "Her address is already in the box because the rota link carries it as login_hint, which single sign-on does on purpose. A copied page can do the same; on its own it decides nothing. Where the form posts decides." },
    { spot: "s2", explain: "The 'Staff Portal' logo is the theme ICT applied to the staff sign-in on 7 December (CHG0041127). A kit can copy a logo, so the look is not the check either way." },
    { spot: "s3", explain: "A notice that asks for the password is what a lure says too. Here it is the change ICT made: the rota now signs in with the staff account, and the change record says so." },
    { spot: "s14", explain: "'Sign in with your Ösmarby account' is the wording of the real staff sign-in. Wording can be copied; it decides nothing until the host and the form target are checked." },
    { spot: "s12", explain: "A copyright year from 2025 is common on real sign-in pages and is not a finding." },
  ],
  actions: {
    required: ["notify_user", { action: "confirm_with_user", optional: true }],
    wrong: ["block_url", "reset_credentials", "purge_mailboxes", "isolate_host", "report_brand", "block_sender"],
  },
  clears: [
    {
      spots: ["s1", "w1", "s7"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "The page is on sts.osmarby.se: osmarby.se has belonged to Ösmarby kommun since 1998 (Loopia, own name servers), and the certificate for sts.osmarby.se is an organisation-validated DigiCert certificate in the municipality's name. The form posts back to the same AD FS address on that host.",
    },
    {
      spots: ["e7", "e13", "e11"], reason: "usual_pattern", accept: ["real_infrastructure"],
      explain: "Her POST at 09:15:07 went to our own sts.osmarby.se, and AD FS issued a token for the Rota application to 10.42.16.33, her workstation WS-HC-033, with the same browser as her intranet sign-in of 4 December. The proxy then shows the hand-over to rota.osmarby.se and the rota page. The password went to our sign-in and nowhere else.",
    },
    {
      spots: ["e4", "e14", "e3"], reason: "approved_change", accept: ["expected_by_user"],
      explain: "Change CHG0041127, implemented on 7 December, put the rota behind the staff sign-in, applied the 'Staff Portal' theme and says the rota link fills in the address; the AD FS application group for Rota has exactly this client id and redirect address, and ICT announced the move to all staff on 3 December.",
    },
    {
      spots: ["e1", "e2"], reason: "known_thread",
      explain: "The rota mail came from schema@osmarby.se through our own Exchange server, like every rota mail before it (7 December, week 50 changes).",
    },
  ],
  skills: ["Reading the address bar and the certificate", "Where a form really posts", "Why a pre-filled address is not a verdict (login_hint)", "Matching a sign-in to the change record and the sign-in log"],
  reference:
    "Genuine single sign-on page used as the contrast case to staff-portal credential harvesting (CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One', Oct 2023); AD FS OpenID Connect sign-in with login_hint and response_mode=form_post (Microsoft Learn, AD FS OpenID Connect/OAuth flows).",
};

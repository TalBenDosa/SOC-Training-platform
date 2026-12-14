import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "meeting-app-download",
  verdict: "malicious",
  summary:
    "Malvertising: a paid search ad that impersonates a software brand and leads to a copied download page with a different installer. v.hallbjornsdottir's meetro 6.3.9 could no longer join calls (meetro retired 6.3 on 7 December, and on managed laptops the update comes through Intune, where her deadline had not yet arrived), so she searched for the download and clicked the sponsored result at the top. " +
    "The ad click went straight to meetro-desktop.com, a domain registered on 3 December with the owner hidden and a Let's Encrypt certificate from the same evening; meetro's own site is meetro.io, registered in 2015 by Meetro Inc. The page copies meetro's look, version number and even the real retirement notice, and its footer links reach the real meetro.io. " +
    "The download button does not serve meetro's installer. /get/win64 redirects to swiftpkg-cdn.com, a second domain created on 2 December on another hosting network, which served a 6.5 MB MSI signed by Penlowe Systems Ltd. meetro's real 6.4.2 package comes from dl.meetro.io, is 112.8 MB and is signed by Meetro Inc. (the Intune package and its Defender certificate record). " +
    "Defender shows the file written to her Downloads folder, then a SmartScreen app warning when she opened it and nothing after it, and the two hunts run at 09:31 prove it beyond the timeline window: no msiexec or process with the installer's name, and no SmartScreen override. The installer did not run, so nothing was given away and no account or host is in scope. k.brynjarsson reached the same page through the same ad yesterday, downloaded nothing and installed meetro from the Company Portal eleven minutes later. " +
    "Block both attacker hosts at the proxy (never meetro.io or the search provider), block the installer's hash on every endpoint and hunt for other copies, check who else reached the page, tell her to delete the file and install meetro from the Company Portal, and report the ad and both hosts to the search provider, to the hosting providers and to Meetro. Isolating her laptop and resetting her password answer something that did not happen.",
  indicators: [
    {
      spots: ["s1", "s6", "e13", "e14", "e15", "e16", "e17", "e7", "e8", "e9"], type: "lookalike_domain", accept: ["malvertising"], weight: "bonus",
      // Wave P (Tal 2026-12-14): a brand-plus-word host is a reason to look it up, not the proof.
      explain:
        "The address bar says meetro-desktop.com. meetro's own pages live on meetro.io, which is also where every footer link on this very page points. A brand name plus a plausible word on a .com is the commonest shape of a download look-alike, but software companies do register such names too, so on its own it is a reason to check the domain, not the verdict: the registration and the installer's signer decide.",
      proof: "Address bar: meetro-desktop.com; Domain lookup: meetro.io (Meetro Inc., 2015) is the brand's domain, meetro-desktop.com is a separate registration.",
    },
    {
      spots: ["w1", "w2", "s1", "s6", "e13", "e14", "e15", "e16", "e17", "e18", "e7", "e8", "e9"], type: "new_domain", weight: "required", decides: true,
      explain:
        "Both hosts behind the page are days old. meetro-desktop.com was registered on 3 December at a retail registrar with the owner redacted and default name servers, its certificate was issued that evening and logged the same day, and one engine already lists it as newly registered. The file host swiftpkg-cdn.com was registered on 2 December on a different hosting network. " +
        "A software company that has shipped a desktop app since 2015 does not move its installer to two domains created last week; meetro.io and its certificate belong to Meetro Inc.",
      proof:
        "Domain lookup / WHOIS: meetro-desktop.com registered 2026-12-03 (Porkbun, REDACTED FOR PRIVACY), certificate Let's Encrypt YR1 notBefore 2026-12-03 20:12, CT first seen 2026-12-03; swiftpkg-cdn.com registered 2026-12-02 (Dynadot), Let's Encrypt YR2 notBefore 2026-12-02 23:40. " +
        "meetro.io: 2015-09-03, Meetro Inc., Amazon-issued wildcard certificate.",
    },
    {
      spots: ["e27", "e26", "e18"], type: "untrusted_signer", accept: ["brand_inconsistency"], weight: "required", decides: true,
      explain:
        "The installer is not meetro's. Its code signature names Penlowe Systems Ltd, a publisher with a certificate created on 19 November; meetro's real 6.4.2 package is signed by Meetro Inc. The file came from swiftpkg-cdn.com through a redirect, not from dl.meetro.io where meetro publishes its Windows installers, and it is 6.5 MB against 112.8 MB for the real package. " +
        "A valid signature only says who signed the file and that it was not changed afterwards; it has to be the vendor's own name. Fake installers in malvertising campaigns are often signed with certificates bought or stolen in other companies' names, so 'signed and trusted' alone proves nothing.",
      proof:
        "Records: Defender advanced hunting DeviceFileCertificateInfo for SHA-1 428bc015...: Signer Penlowe Systems Ltd, Issuer Sectigo Public Code Signing CA EV R36, CertificateCreationTime 2026-11-19; for the Intune package SHA-1 4bf8f804...: Signer Meetro Inc. (DigiCert). " +
        "DeviceFileEvents: FileOriginUrl https://swiftpkg-cdn.com/f/7Kq2Lw9xRt/meetro-desktop-6.4.2-x64.msi, FileOriginReferrerUrl https://meetro-desktop.com/, FileSize 6482944. Intune: package meetro-6.4.2-x64.msi, 112,846,336 bytes, from dl.meetro.io. Proxy: /get/win64 302 to swiftpkg-cdn.com.",
    },
    {
      spots: ["e12", "e6"], type: "malvertising", accept: ["lookalike_domain"], weight: "bonus",
      explain:
        "The way in was a paid result. Her click at 08:58:14 and k.brynjarsson's yesterday went through the search provider's ad redirect on ads.lookwyse.com, and its Location sent both to meetro-desktop.com. The redirector itself is the ad network's and every paid result passes through it (a.sveinsdottir's click on meetro's genuine ad on 2 December did too and ended on meetro.io); what makes this one malvertising is where it lands.",
      proof: "Proxy: 08:58:14 GET ads.lookwyse.com/aclk ... 302, Location on meetro-desktop.com; 2026-12-07 15:41:09 the same for k.brynjarsson; 2026-12-02 10:14:12 a.sveinsdottir's ad click 302 to meetro.io/download.",
    },
    {
      spots: ["e25"], type: "bad_reputation", weight: "bonus",
      explain:
        "Windows SmartScreen warned when she opened the installer: the file has little or no reputation, which a widely installed vendor package does not. One engine also notes that the download host's address serves installers on host names first seen in December. An intel note supports the finding at most; the domain age and the signer decide it.",
    },
    {
      spots: ["e18", "e24", "e7"], type: "user_clicked", weight: "bonus",
      explain:
        "Her browser fetched the installer at 08:59:03 and Edge saved it to Downloads (the .crdownload file renamed at 08:59:09). k.brynjarsson opened the same page yesterday at 15:41. Opening and saving are not running: the timeline after the SmartScreen warning holds no override, no msiexec and no new process.",
    },
  ],
  decoys: [
    { spot: "s7", explain: "'Free with every meetro account' and the self-update line are what meetro's own download page says. Copied pages copy the wording too; the domain and the installer's signer decide." },
    { spot: "s4", explain: "6.4.2 is meetro's current release (release notes of 1 December, the Intune package). Copied pages copy the version number too; a right number proves nothing." },
    { spot: "s8", explain: "True: meetro retired 6.3 and earlier on 7 December, and that is why her app stopped joining calls. The page reuses a real announcement to make the download feel necessary." },
    { spot: "s12", explain: "The release notes link goes to the real meetro.io. Copied pages keep the brand's own links; where the download button leads decides." },
    { spot: "e10", explain: "Her meetro 6.3.9 app asking api.meetro.io for the current version: the real app talking to the real service, and the reason she went looking for an update." },
    { spot: "e2", explain: "A sponsored result can be the brand's own. a.sveinsdottir's ad click on 2 December redirected to meetro.io/download and she fetched the real package from dl.meetro.io, the same file that sits in Intune." },
  ],
  clears: [
    { spots: ["w3"], reason: "brand_owned_domain",
      explain: "meetro.io belongs to Meetro Inc. since 2015 and is the yardstick both attacker hosts fail. It is also why meetro.io must stay unblocked." },
    {
      // Wave O (R9 specialist): the zero-row hunts. A saved installer that never started puts nothing in scope.
      spots: ["e30", "e31"], reason: "saved_not_run", accept: ["opened_no_data"],
      explain: "The two hunts a responder runs before saying 'it did not run': no msiexec and no process with the installer's name on her laptop since the download, and the only SmartScreen event is the warning at 08:59:27, with no override after it. The file sits in Downloads unopened past the warning, which is why neither her laptop nor her account is in scope and the response is to delete and block it, not to isolate or reset.",
    },
    { spots: ["e29", "e28", "e4"], reason: "real_infrastructure", accept: ["brand_owned_domain", "approved_change"],
      explain: "The company's own meetro 6.4.2 package came from dl.meetro.io, is signed by Meetro Inc. and is deployed through Intune and the Company Portal. This is the genuine installer and the way staff are meant to get it." },
  ],
  actions: {
    required: ["block_url", "block_hash", "quarantine_file", "check_clicks", "notify_user", "report_brand",
      { action: "block_ip", optional: true }, { action: "warn_recipients", optional: true },
      { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "reset_credentials", "block_sender", "purge_mailboxes", "genuine_go_ahead"],
  },
  // R7 light intermediate scope (accounts only): nothing ran and nothing was typed, so none.
  scope: { recipients: [], accounts: [], hosts: [] },
  keyTerms: ["Code-signing Signer / IsTrusted", "SmartScreen"],
  skills: [
    "Search-ad malvertising of software downloads",
    "Following an ad click and a download button to where they really end",
    "Domain age with WHOIS, the certificate and CT",
    "Comparing an installer's signer, source and size with the vendor's package",
    "Reading Defender file, certificate and SmartScreen records",
  ],
  reference:
    "Search-ad malvertising that impersonates meeting and remote-work software: FBI IC3 PSA I-122122-PSA, 'Cyber Criminals Impersonating Brands Using Search Engine Advertisement Services to Defraud Users' (21 December 2022; ads at the top of results, pages identical to the brand's, download links that deliver malware); " +
    "Malwarebytes ThreatDown, 'PSA: Ongoing Webex malvertising campaign drops BatLoader' (13 September 2023; a top search ad showing the brand's site, a tracking template and a filtering redirect, an MSI installer from a look-alike download page); " +
    "Malwarebytes ThreatDown, 'Malvertisers zoom in on cryptocurrencies and initial access' (13 December 2023; meeting-app ads with the brand's display URL leading to look-alike hosts such as brand-plus-word domains); " +
    "Microsoft Threat Intelligence, 'Financially motivated threat actors misusing App Installer' (28 December 2023; Storm-1113 search ads mimicking a meeting app, signed malicious installer packages); " +
    "Microsoft Threat Intelligence, 'Malvertising campaign leads to info stealers hosted on GitHub' (6 March 2025; malvertising redirect chains to payloads on separate hosts). " +
    "Real products named there appear only in this teaching text; meetro, the search provider, the hosts and the signer are fictional.",
};

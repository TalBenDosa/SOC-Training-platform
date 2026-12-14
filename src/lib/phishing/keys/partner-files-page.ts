import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "partner-files-page",
  verdict: "legitimate",
  summary:
    "A real Boxlane guest share from the organisation's own auditors. On the surface it is exactly the pattern the training warned about, and real campaigns run this very flow: a real share notification from a file-sharing service, a real one-time code, then a document whose link leads to a sign-in page. So the page, the prefilled address and the code request decide nothing; the rows do. " +
    "The host: share.boxlane.net and api.boxlane.net sit under boxlane.net (WHOIS: Boxlane Inc., MarkMonitor, since 2012; the *.boxlane.net DigiCert certificate; the edge address 192.0.2.70 in Boxlane's own AS64544). A page that a Boxlane user publishes lives on pages.boxlane.net and is served with x-bxp-owner and x-bxp-published headers and a 'Made with Boxlane Pages' badge; this one is Boxlane's own guest-share service (x-bx-service: share-guest). " +
    "The form sends only the address, the share id and the invitation id to api.boxlane.net, on the same registrable domain, and the page has no password field. The address is written into the HTML by the server from the invitation, and the URL carries no address at all. The sandbox received the same 18,734-byte page as her browser at 09:31:02: nothing is served differently to a scanner. " +
    "Who shared it: the invitation came from no-reply@mail.boxlane.net with DKIM d=mail.boxlane.net verifying and aligned, SPF passing for 192.0.2.183 and DMARC p=reject passing, Reply-To Leonor Brásio at esterlim.pt. Esterlim is our statutory auditor; clause 7.2 of the engagement letter sends findings and request lists through the auditor's Boxlane workspace to the two named contacts, i.carvalhal and r.queimado, the two people the invitation went to. Leonor announced this folder by name on 3 December from esterlim.pt (aligned DKIM, p=quarantine). " +
    "What it held, the correlation that rules out a stranger's share or a taken-over partner account: her proxy rows show boxlane.net hosts only, the code request at 09:31:38, the code check 41 seconds later, the file list and two PDF downloads, and nothing after them. The EDR file pages show two plain PDFs (pdfid: no JavaScript, no actions, no embedded files, /URI 0) opened in the browser's viewer. A share abused for phishing leads on to a sign-in page through a link in the document; here there is no link and no further host. Our Google Workspace login log shows only her usual morning sign-in from the office: the code went back to Boxlane, which issued it, and no password of ours was asked for. " +
    "Tell her it was the auditors' real share and thank her for checking. Nothing to block, reset or report: blocking share.boxlane.net or boxlane.net would cut finance off from the auditors' workspace in the middle of the year-end audit.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "share.boxlane.net with an opaque token and an inv= value is what a guest share link looks like: the token names the share, inv the invitation tied to one address. The boxlane.net name has also carried user-published sign-in pages on pages.boxlane.net, so the name alone proves nothing either way; the service headers, the form target and the sharer do." },
    { spot: "s8", explain: "The address is filled in because the invitation was sent to it: the server writes it into the HTML as the value of a read-only field. A kit usually copies it from a u= parameter with a script; this URL carries no address. A prefilled address shows that the link was made for her, which is true of every real invitation too." },
    { spot: "s6", explain: "Confirming the address with a code mailed to it is the guest sign-in itself (email one-time passcode). The code proves she can read that mailbox; it goes back to the service that sent it and opens only this share. It is not her company password and not a code for our sign-in." },
    { spot: "s10", explain: "Invitations that expire are an ordinary feature of file-sharing services, not pressure: the date is a month away." },
    { spot: "e4", explain: "She did send the code, to api.boxlane.net, the service that issued it two seconds after her request. 71 bytes is the code and the share ids; the next row is the file list. On a foreign page this row would be a loss; on the issuer's own API it is the guest sign-in completing." },
    { spot: "e17", explain: "A code mail two seconds after the request is what the guest flow does, and it comes from the same Boxlane mail domain as the invitation. On its own it proves nothing either way; the invitation, the partner's thread and the contract say who started the share." },
  ],
  actions: {
    required: ["notify_user", { action: "verify_out_of_band", optional: true }],
    wrong: ["block_url", "block_ip", "block_sender", "purge_mailboxes", "reset_credentials", "revoke_downstream", "report_brand", "notify_partner", "isolate_host"],
  },
  clears: [
    {
      spots: ["w1", "s7", "e1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "WHOIS for boxlane.net: registrant Boxlane Inc., MarkMonitor, registered 2012-02-21, the *.boxlane.net DigiCert certificate. share.boxlane.net and api.boxlane.net resolve to Boxlane's edge 192.0.2.70 in AS64544 (Boxlane Inc.). The form posts to api.boxlane.net, the same registrable domain, with no password field, and the page is served by Boxlane's share service (x-bx-service: share-guest), not as a user-published page. Her proxy row shows the same 18,734 bytes the sandbox received.",
    },
    {
      spots: ["e15", "e16"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "The invitation (open it from the mail search): DKIM d=mail.boxlane.net s=bx2026 verifies against the published key and aligns with From no-reply@mail.boxlane.net; SPF passes for 192.0.2.183 (mta-out-03.mail.boxlane.net, in the mail.boxlane.net SPF record); DMARC p=reject passes. Reply-To is l.brasio@esterlim.pt, as the service writes it for the person who shared. It went to exactly the two client contacts.",
    },
    {
      spots: ["e13", "e14", "e18"], reason: "expected_by_user", accept: ["known_thread", "approved_change"],
      explain: "Leonor Brásio wrote on 3 December from esterlim.pt (aligned DKIM, p=quarantine) that the findings and the open requests would come through the Boxlane folder 'Marsaleira interim audit 2026' with an invitation from no-reply@mail.boxlane.net and a one-time code. Clause 7.2 of the engagement letter signed on 15 September names the auditor's Boxlane workspace and the same two contacts. The share was expected; she had forgotten the mail.",
    },
    {
      spots: ["e19", "e20", "e11", "e12", "e6", "e7"], reason: "content_clean", accept: ["real_infrastructure"],
      explain: "What the share held: two PDFs downloaded from dl.boxlane.net (486,212 and 211,309 bytes, the same sizes the EDR saved), audit documents by the audit manager with pdfid counts of zero for JavaScript, automatic actions, launch actions, embedded files, forms and links (/URI 0), opened in the browser's PDF viewer. No link in them leads anywhere, and her proxy shows no host after the downloads.",
    },
    {
      spots: ["e9", "e8", "e10"], reason: "usual_pattern",
      explain: "Our Google Workspace login log: her sign-in at 07:58 today and at 08:01 yesterday from the office address 203.0.113.212 with her passkey on MC-WS-021, and the CFO's at 08:14. Nothing else for her account: the guest code belongs to Boxlane, and no password of ours was typed anywhere.",
    },
  ],
  scope: { recipients: [], accounts: [], hosts: [], optional: { recipients: ["i.carvalhal@marsaleira.pt", "r.queimado@marsaleira.pt"] } },
  keyTerms: ["Vendor response headers (x-...)"],
  skills: [
    "Guest access by email one-time passcode in file-sharing services",
    "Telling a service's own pages from user-published pages on the same domain (service headers, form target)",
    "Who shared it: notification authentication, the contract and the partner's own thread",
    "What a share held: proxy hosts after the download and the PDF's static properties",
    "Why a real share page, a real code and a known partner each prove little on their own",
  ],
  reference:
    "Guest access by email one-time passcode is standard in collaboration and file-sharing products (Microsoft Entra External ID 'Email one-time passcode authentication' for B2B guests; Google Drive visitor sharing with an emailed verification code). " +
    "The same flow is used for phishing: Microsoft Threat Intelligence, 'File hosting services misused for identity phishing' (8 October 2024), describes real share notifications sent from a compromised vendor account, a one-time code to open the share, then a view-only document whose link leads to an adversary-in-the-middle sign-in page. " +
    "The checks that separate the two are who shared and what the share held, not the page. Organisation, auditor and people are fictional; Boxlane is a fictional brand.",
};

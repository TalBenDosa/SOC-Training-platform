/**
 * Phishing Investigation (/phishing): the data model.
 *
 * A case is one suspicious artifact (an email, an SMS thread or a web page) that the
 * analyst investigates visually (flagging spots on the artifact) and technically (the
 * Tools: headers, URL, WHOIS, DNS, reputation, sandbox, attachment, QR, certificate).
 *
 * ANSWER-KEY SPLIT (iron rule): a case is two files.
 *  - cases/<id>.ts  -> PhishCase: what the analyst can see. Shipped to the browser.
 *    It never says which spot is an indicator, never names the verdict, never explains.
 *    Every clickable spot has a neutral id; benign spots get ids too, so the ids give
 *    nothing away.
 *  - keys/<id>.ts   -> PhishKey: verdict, indicators, explanations, expected actions.
 *    Server-only (keys/index.ts imports "server-only"); read by the grade API only.
 */

export type Channel = "email" | "sms" | "web";
export type Level = "beginner" | "intermediate" | "advanced" | "expert";
export type Verdict = "malicious" | "spam" | "legitimate";

/**
 * Indicator taxonomy. The flag menu shows these grouped by family, filtered by the case's
 * channel and searchable. `help` is one neutral line shown under the label in the picker;
 * `example` (R4 playtest wave B) one generic example, never taken from a case.
 */
export const INDICATOR_TYPES = {
  // Sender
  display_name_spoof: { family: "Sender", label: "Display name does not match the sending address", channels: ["email", "sms"] as Channel[], help: "The name shown and the address or number behind it belong to different owners.", example: "\"Bank Security Team\" <alerts@mailbox-4471.example>." },
  lookalike_domain: { family: "Sender", label: "Look-alike domain (typo, homoglyph, punycode, extra word)", channels: ["email", "sms", "web"] as Channel[], help: "A domain built to be read as another one: a swapped letter, an added word, another alphabet.", example: "examp1e-bank.example or example-bank-secure.example, read as example-bank.example." },
  freemail_sender: { family: "Sender", label: "Free webmail account claiming to be an organization", channels: ["email", "web"] as Channel[], help: "A personal mailbox at a free provider, used for what should be company mail.", example: "An invoice from \"Accounts, Example Ltd\" sent from example.accounts@freemail.example." },
  reply_to_mismatch: { family: "Sender", label: "Reply-To differs from the sender", channels: ["email"] as Channel[], help: "Answers go to an address other than the one that sent the message. Check who owns the Reply-To domain: the sender's own team address, another domain of the same company or its ticketing service is normal; a free mailbox or a look-alike domain is the finding.", example: "From: finance@supplier.example, Reply-To: finance.supplier@freemail.example." },
  return_path_mismatch: { family: "Sender", label: "Return-Path / envelope sender differs from From", channels: ["email"] as Channel[], help: "The envelope sender (where bounces go, what SPF checks) is another domain than From.", example: "From is @supplier.example, Return-Path is bounce@mailer-hub.example, a domain the supplier does not own." },
  sender_number: { family: "Sender", label: "Unexpected sender number or ID for this brand", channels: ["sms"] as Channel[], help: "The number or sender name is not the one this organisation texts from.", example: "A courier text from an ordinary mobile number instead of the short code or sender name the courier always uses." },
  impersonates_contact: { family: "Sender", label: "Claims to be a known colleague or contact from a new number or address", channels: ["email", "sms"] as Channel[], help: "Someone you know, writing from an address or number they have never used with you.", example: "\"Hi, it's your director, new number, are you free?\" from a number not in the directory." },
  sending_software: { family: "Sender", label: "Sent with software or a server the claimed sender does not use", channels: ["email"] as Channel[], help: "The mailer, client or relay in the headers is not what this sender's real mail comes from.", example: "X-Mailer: PHPMailer on a VPS, for a company whose real mail leaves Exchange Online." },
  spoofed_sender_id: { family: "Sender", label: "Forged sender ID or caller ID (lands in the genuine thread)", channels: ["sms"] as Channel[], help: "The sender name or caller ID was set by someone else, so it can join a real thread.", example: "A text under a company's sender name that sits in the same thread as that company's real texts but says something the company never says." },
  // R3 playtest (2026-12-11): labels the menu could not express.
  // R7 playtest: web cases need it too, for a real partner or platform account that carried the lure.
  // Wave O (R9 playtest, tier2, tier3, newcomer): narrowed to a TAKEN-OVER account; an account the attacker opened
  // himself on a real platform has its own label below (attacker_account).
  compromised_sender: { family: "Sender", label: "Sent from a real account that someone else now controls (taken over from a partner, a contact, a platform user or an unknown third party)", channels: ["email", "sms", "web"] as Channel[], help: "The address or account belonged to a real owner first (a partner's mailbox, a contact, a hotel's or seller's account on a platform) and is now used by someone else. It passes every check. An account the attacker opened himself is the next label.", example: "A partner's real mailbox, passing SPF, DKIM and DMARC, suddenly sends a file-share link nobody expected." },
  attacker_account: { family: "Sender", label: "Sent through a real platform from an account the attacker opened (a fake guest, buyer, recruiter, signer or app)", channels: ["email", "sms", "web"] as Channel[], help: "The platform and its notification are real and pass every check, but the account that wrote the message was set up by the attacker, not taken over from a real owner. The platform's own records show it: a new account, no history, a name that does not match anyone you deal with. When no record shows whether the account is new or taken over, either this label or the one above counts.", example: "A 'guest' who booked two days ago, with no earlier stays, writes through the booking platform's messaging with a link to 'photos'." },
  // Wave R (R11 playtest, tier1): a real contact who passes on a lure they received, from their own number or account.
  forwarded_by_contact: { family: "Sender", label: "A real contact passed on a lure without knowing it (their own number or account, sent by them)", channels: ["email", "sms", "web"] as Channel[], help: "The sender is who they say and really sent it, from the number or mailbox they always use, but they are passing on something they received themselves. The directory or the contact's own words show it. If someone else controls the account, use the taken-over label instead.", example: "A colleague forwards the team a 'claim your parking refund' email he got himself, from his usual mailbox, before he knew what it was." },
  // Authentication
  spf_fail: { family: "Authentication", label: "SPF fail or softfail", channels: ["email"] as Channel[], help: "The envelope domain's SPF record does not authorise the sending IP.", example: "Received-SPF: Fail (domain of example.org does not designate 203.0.113.9 as permitted sender)." },
  dkim_fail: { family: "Authentication", label: "DKIM fail, missing, or signed by an unaligned domain", channels: ["email"] as Channel[], help: "No signature that verifies for the From domain's organisation.", example: "dkim=fail (body hash did not verify), or a signature with d=bulk-mailer.example for a From at example.org." },
  dmarc_fail: { family: "Authentication", label: "DMARC fail", channels: ["email"] as Channel[], help: "Neither SPF nor DKIM passes in alignment with the From domain, and a DMARC record exists.", example: "dmarc=fail action=quarantine header.from=example.org." },
  forged_auth_stamp: { family: "Authentication", label: "Authentication result stamped outside our gateway", channels: ["email"] as Channel[], help: "An Authentication-Results line that our own gateway did not add (another authserv-id, or below our MX hop).", example: "An 'Authentication-Results: mx.example-sender.net; spf=pass' line below our own MX hop." },
  external_origin: { family: "Authentication", label: "Claims to be internal but came from outside", channels: ["email"] as Channel[], help: "The message says it is from inside the company, the transport says it came from the internet.", example: "'From the IT team' but the first hop is a hosting IP and our gateway marked it as from the internet." },
  // Content
  urgency: { family: "Content", label: "Urgency or deadline pressure", channels: ["email", "sms", "web"] as Channel[], help: "A short deadline that leaves no time to check.", example: "\"Confirm within 2 hours or the account is closed.\"" },
  threat_consequence: { family: "Content", label: "Threat of loss, suspension or penalty", channels: ["email", "sms", "web"] as Channel[], help: "Something bad happens unless you act.", example: "\"Your mailbox will be deleted\" or \"a late fee of EUR 40 applies\"." },
  call_to_action: { family: "Content", label: "Pushes a single action (click, scan, open, reply)", channels: ["email", "sms", "web"] as Channel[], help: "The whole message leads to one action.", example: "One big button, \"Review document\", and nothing else in the message." },
  credential_request: { family: "Content", label: "Asks for credentials, MFA code or personal data", channels: ["email", "sms", "web"] as Channel[], help: "Asks for a password, a one-time code, card data or personal details.", example: "\"Reply with the code from the text we just sent\" or a form asking for a password." },
  payment_request: { family: "Content", label: "Payment, bank detail change or gift cards", channels: ["email", "sms", "web"] as Channel[], help: "Asks for money, a fee, new bank details or gift cards.", example: "\"Please use our new bank account for this and future invoices.\"" },
  generic_greeting: { family: "Content", label: "Generic greeting where a real sender knows your name", channels: ["email", "sms", "web"] as Channel[], help: "\"Dear user\" from a sender that has your name on file.", example: "\"Dear customer\" from a service that always uses your name." },
  language_errors: { family: "Content", label: "Spelling, grammar or tone unlike the real sender", channels: ["email", "sms", "web"] as Channel[], help: "Wording the real sender would not publish.", example: "\"Kindly do the needful and verify you account\" from a bank that writes carefully." },
  brand_inconsistency: { family: "Content", label: "Branding, footer or signature does not match the real sender", channels: ["email", "sms", "web"] as Channel[], help: "Logo, layout, footer or signature differ from this sender's real mail.", example: "A brand mail whose footer, logo colour and button shape differ from the brand's earlier, genuine mail." },
  compromised_site: { family: "Web page", label: "Page on a real site that someone broke into (a plugin, upload or hidden folder)", channels: ["email", "sms", "web"] as Channel[], help: "The domain belongs to a real business; the page sits where its owner would never put one.", example: "https://bakery-example.de/wp-content/plugins/gallery/secure/ on a real bakery's site." },
  trusted_host_abuse: { family: "Web page", label: "Page hosted on a legitimate service the brand does not use (site builder, file share, forms)", channels: ["email", "sms", "web"] as Channel[], help: "A well-known hosting, form or file service carries a page the brand would not host there.", example: "A 'bank sign-in' built on a free form or site-builder service the bank never uses." },
  unusual_request: { family: "Content", label: "Request outside the normal process for this sender", channels: ["email", "sms", "web"] as Channel[], help: "The request skips how this sender or process normally works.", example: "A supplier asks to change bank details by email instead of through the vendor portal." },
  too_good: { family: "Content", label: "Reward, refund or prize that is too good to be true", channels: ["email", "sms", "web"] as Channel[], help: "A prize, refund or gain that needs no reason.", example: "\"You won a EUR 500 voucher, pay EUR 1.95 shipping to claim it.\"" },
  // Wave O (R9 tier3): split. Device code and app consent are different attacks with different fixes (restrict the
  // device code grant versus restrict user consent to apps).
  device_code_consent: { family: "Content", label: "Asks you to enter a code on a real sign-in page (device code)", channels: ["email", "sms", "web"] as Channel[], help: "The sign-in page is real; the code was requested by someone else's device, so entering it signs that device in as you. The fix is to restrict the device code sign-in, not only to reset.", example: "\"Enter code K7QX-2PLM on the real sign-in page to join the meeting room.\"" },
  app_consent: { family: "Content", label: "Asks you to approve an app's access on a real consent screen (app consent)", channels: ["email", "sms", "web"] as Channel[], help: "The consent screen is real; approving it gives an app the attacker controls a lasting key to your data (often with offline access), with no password involved. The fix is to revoke the grant and restrict who can consent to apps.", example: "A real consent screen for an unknown app asking to read mail and keep access." },
  // R5 playtest (2026-12-13): labels the menu could not express.
  unverified_app: { family: "Content", label: "New app from an unverified publisher asks for broad access", channels: ["email", "web"] as Channel[], help: "A consent request for an app nobody in the organisation uses yet, whose publisher is not verified, asking to read mail or files or to keep access offline.", example: "An app registered last week, publisher 'not verified', asks for Mail.Read and offline_access." },
  // R9 (Tal 2026-12-14): the ClickFix step, its own finding. In the Content family next to the other
  // "asks you to do something" labels (credential_request, device_code_consent), where learners look for it.
  paste_and_run: { family: "Content", label: "Asks you to paste and run a command yourself (Run box, Terminal, PowerShell)", channels: ["email", "web"] as Channel[], help: "A check, error or 'fix' screen puts a command on the clipboard and tells you to paste it into the Windows Run box (Win+R), a terminal or PowerShell, so you start the command yourself.", example: "\"To finish the check, press Windows+R, then Ctrl+V, then Enter\" after a button quietly copied a command." },
  info_elicitation: { family: "Content", label: "Asks for internal information, opinions or details, not money or a password", channels: ["email", "sms"] as Channel[], help: "Questions that collect what the organisation knows or plans (names, schedules, systems, positions) for a later attack or for intelligence.", example: "\"Could you send a short note on your team's view of the new policy before Friday?\" from a contact who never wrote before." },
  // Links
  link_text_mismatch: { family: "Links", label: "Link text shows one address, the link goes to another", channels: ["email", "web"] as Channel[], help: "The visible text and the real target of a link differ.", example: "Text says https://www.example-bank.example, the link goes to https://verify-account.example/." },
  url_shortener: { family: "Links", label: "Shortened or hidden URL", channels: ["email", "sms", "web"] as Channel[], help: "A short or wrapped link hides where it goes.", example: "A short link (sho.rt/x7Kq) that hides the final address." },
  no_https: { family: "Links", label: "Plain HTTP (no TLS) where a login or payment is asked", channels: ["email", "sms", "web"] as Channel[], help: "Data is asked for over an unencrypted connection.", example: "A sign-in form served from http://portal.example/ with no padlock." },
  ip_literal_url: { family: "Links", label: "URL uses a raw IP address", channels: ["email", "sms", "web"] as Channel[], help: "The link points to an IP address instead of a name.", example: "http://198.51.100.20/login.php instead of a host name." },
  new_domain: { family: "Links", label: "Newly registered domain", channels: ["email", "sms", "web"] as Channel[], help: "The domain was registered days or weeks ago.", example: "WHOIS shows the domain was created four days before the message." },
  // Wave S: the engines carry no verdict labels any more; this label is for what their notes record.
  bad_reputation: { family: "Links", label: "Intel notes tie the domain, URL or IP to other abuse", channels: ["email", "sms", "web"] as Channel[], help: "The intel notes record activity beyond this message: files that call the host, mail with dozens of unrelated From domains, mail to spam traps, one address carrying many freshly registered domains.", example: "An IP note: 'Mail from this address used 25 unrelated sender domains in the past week'." },
  open_redirect: { family: "Links", label: "Trusted site used as a redirect to another site", channels: ["email", "sms", "web"] as Channel[], help: "A known site's redirect endpoint sends the visitor on to an outside address carried in the link (url=, next=, redirect=). Click tracking that ends on the sender's own site does not count.", example: "https://trusted.example/out?url=https://other.example/ : a site's redirect endpoint forwards to an outside address carried in the link itself. A marketing click-tracking link that ends on the sender's own site is not this." },
  cloaking: { family: "Links", label: "Link shows scanners a different page than the victim", channels: ["email", "sms", "web"] as Channel[], help: "A sandbox or scanner gets a harmless page; the user's own browser gets another one.", example: "The sandbox gets a blank 'not found' page; a normal browser from the victim's country gets the sign-in page." },
  subdomain_trick: { family: "Links", label: "Brand name placed in a subdomain or path of another domain", channels: ["email", "sms", "web"] as Channel[], help: "A known name sits left of the real domain or in the path.", example: "example-bank.example.account-check.example: the real domain is account-check.example." },
  // R8 playtest: a sponsored result as the entry point, its own finding (it was stretched onto brand_inconsistency).
  malvertising: { family: "Links", label: "Sponsored search result or ad that leads to a look-alike", channels: ["email", "sms", "web"] as Channel[], help: "A paid result or ad sits above the real one and sends the click to a host the brand does not own. The ad redirect itself belongs to the ad network; what matters is where it lands.", example: "The top 'Sponsored' result for a meeting app download goes to meetingapp-desktop.example, not to the vendor's own domain." },
  // QR
  qr_code: { family: "QR", label: "QR code that moves the victim off the protected device", channels: ["email", "web"] as Channel[], help: "A code to scan with a phone, outside the company's link checks.", example: "\"Scan this code with your phone to re-activate MFA\" in a mail opened on a work laptop." },
  // Attachments
  double_extension: { family: "Attachments", label: "Double or misleading file extension", channels: ["email"] as Channel[], help: "The file name shows one type, the real extension is another.", example: "Invoice_4471.pdf.exe, or a name with spaces that hides .js at the end." },
  risky_attachment: { family: "Attachments", label: "Risky file type (HTML, ISO, LNK, macro, script, archive)", channels: ["email"] as Channel[], help: "A file type that can run code or open a page locally.", example: "An .html, .iso, .lnk, .js or macro-enabled .docm file for something that should be a PDF." },
  password_archive: { family: "Attachments", label: "Password-protected archive (evades scanning)", channels: ["email"] as Channel[], help: "An encrypted archive that scanners cannot open.", example: "\"The file is protected, password: 2026\" with an encrypted ZIP attached." },
  malicious_hash: { family: "Attachments", label: "Attachment hash known as malicious", channels: ["email"] as Channel[], help: "The file's hash is already known to intel sources.", example: "The attachment's SHA-256 is already known to intel engines as a downloader." },
  // Web page
  cert_issue: { family: "Web page", label: "Certificate problem (mismatch, very new, free cert on a brand page)", channels: ["email", "sms", "web"] as Channel[], help: "The certificate does not fit the site it claims to be.", example: "A certificate issued yesterday for a brand name on a page that should be the brand's own." },
  // R8 playtest: the publisher in the code signature, as a finding of its own.
  untrusted_signer: { family: "Attachments", label: "File signed by a publisher that is not the vendor (or not signed)", channels: ["email", "sms", "web"] as Channel[], help: "The code signature names who signed the file. A valid signature in another company's name, or none, on what claims to be a vendor's installer means it is not the vendor's file.", example: "An installer for ExampleApp signed by 'Northgate Trading Ltd' with a certificate created last month, where the vendor signs as ExampleApp Inc." },
  form_offsite: { family: "Web page", label: "Form sends data to a different domain", channels: ["email", "web"] as Channel[], help: "What you type is posted to another domain than the page's.", example: "A page on one domain whose form posts the password to collect.other-domain.example." },
  // R6 playtest: the page itself builds the file in the browser, so no download request crosses the proxy.
  html_smuggling: { family: "Web page", label: "Page or attachment builds a file in the browser and saves it (HTML smuggling)", channels: ["email", "sms", "web"] as Channel[], help: "Script in the page assembles the file locally and saves it, so the gateway and the proxy never see a file download.", example: "A 'voicemail player' page that saves VM_0812.zip to Downloads although the proxy shows no request for any zip." },
  fake_browser_ui: { family: "Web page", label: "Fake browser window or pop-up drawn inside the page", channels: ["email", "web"] as Channel[], help: "Browser parts drawn by the page itself, not by the browser.", example: "A 'sign-in window' with an address bar and padlock that is part of the web page, not a real window." },
  prefilled_victim: { family: "Web page", label: "Victim's email already filled in (tracked link)", channels: ["email", "sms", "web"] as Channel[], help: "The page already knows who you are from the link.", example: "The page already shows j.doe@example.org in the username box from a value in the link." },
  aitm_proxy: { family: "Web page", label: "Page relays the real sign-in through the attacker (adversary-in-the-middle)", channels: ["email", "sms", "web"] as Channel[], help: "The real sign-in runs through a server in the middle that keeps the session.", example: "The real sign-in page and MFA prompt appear, but under another domain that passes everything through and keeps the session cookie." },
  // Context
  unexpected_thread: { family: "Context", label: "Hijacked or unexpected reply in an old thread", channels: ["email", "sms"] as Channel[], help: "A reply that does not fit the conversation it joins.", example: "A reply in a month-old invoice thread that suddenly asks to open a link." },
  odd_timing: { family: "Context", label: "Sent at an odd time or from an odd location", channels: ["email", "sms", "web"] as Channel[], help: "Time or place does not fit the claimed sender.", example: "A 'colleague in Berlin' writing at 03:12 local time from a server abroad." },
  // Wave O (R9 newcomer): a claim that the organisation's own records contradict.
  claim_contradicted: { family: "Context", label: "Claims something our records show never happened (a charge, a parcel, a request)", channels: ["email", "sms", "web"] as Channel[], help: "The message reports an event, and the record that would hold it shows none: the card's authorisations, the order log, the carrier's record of the line. Check the right record: an empty record is proof only when that record would have caught the event.", example: "A text about a payment on the company card, and the card portal shows no authorisation that day." },
  mass_recipients: { family: "Context", label: "Sent to many recipients at once", channels: ["email", "sms", "web"] as Channel[], help: "The same message went to many people at once (hidden copies, a long To line, the message trace).", example: "The message trace shows the same message delivered to 140 mailboxes in two minutes." },
  bulk_marketing: { family: "Context", label: "Bulk marketing signals (bulk score, Precedence: bulk, List-Unsubscribe)", channels: ["email"] as Channel[], help: "The headers mark a mass mailing: a bulk complaint level, Precedence: bulk, an unsubscribe header.", example: "X-MS-Exchange-Organization-BCL: 7, Precedence: bulk and a List-Unsubscribe header." },
  unsolicited_marketing: { family: "Context", label: "Marketing the user never signed up for (no consent found)", channels: ["email", "sms"] as Channel[], help: "An advert from a real sender, and no record shows the user or the company ever agreed to get it.", example: "A sales offer from a real shop the company never bought from or signed up to." },
  // Aftermath (Wave 3 close-out, 2026-12-11): what the tool rows show happened after delivery.
  payload_ran: { family: "Aftermath", label: "The payload ran on the host", channels: ["email", "sms", "web"] as Channel[], help: "Endpoint rows show the file or link started a process, wrote a file or connected out.", example: "An endpoint row: wscript.exe started from the Downloads folder and connected out." },
  account_misused: { family: "Aftermath", label: "Sign-in or account change the user did not make", channels: ["email", "sms", "web"] as Channel[], help: "A sign-in, a new sign-in method, a payee or a rule that the account owner did not make.", example: "A sign-in for the user from an unknown country minutes after the click, or a new inbox rule she did not create." },
  // R3 (2026-12-11): one label for "the data left the user's browser", so the same POST row has one name in every case.
  credentials_submitted: { family: "Aftermath", label: "The user sent a password, code or card data", channels: ["email", "sms", "web"] as Channel[], help: "A POST from the user's browser to the page's form, or a record that the data arrived.", example: "A proxy row: POST to the page's form with 1.2 KB sent, right after the page was opened." },
  user_replied: { family: "Aftermath", label: "A user replied to the sender or did what it asked", channels: ["email", "sms", "web"] as Channel[], help: "A sent reply, a payment, a purchase or a code given back: someone already acted on the message.", example: "Mail search shows the user's reply to the sender, or a record shows the payment was made." },
  // R5 playtest: what the attacker read or took, as a finding of its own.
  data_accessed: { family: "Aftermath", label: "The attacker read, downloaded or copied data", channels: ["email", "sms", "web"] as Channel[], help: "Rows show mail opened, files or repositories downloaded, secrets read or reports exported with the stolen account, session or token.", example: "An audit row shows a message opened or a file downloaded from an address the user has never used." },
  // R4 playtest wave B: "the user clicked" and "the user granted access" as findings of their own.
  user_clicked: { family: "Aftermath", label: "The user opened the link or the file", channels: ["email", "sms", "web"] as Channel[], help: "A proxy, Safe Links or endpoint row shows the user's own browser or device reached the link or opened the file. Opening is not yet giving anything away.", example: "A proxy or Safe Links row: the user's browser opened the link at 09:41, before the report." },
  token_granted: { family: "Aftermath", label: "The user granted consent or a token (app consent, device code)", channels: ["email", "sms", "web"] as Channel[], help: "A consent record, an app permission or a completed device-code sign-in: access was handed over without a password being typed.", example: "A consent record 'Consent to application' for an unknown app, or a device-code sign-in the user completed." },
} as const;
export type IndicatorType = keyof typeof INDICATOR_TYPES;

/**
 * What an action is aimed at (W2-4). At advanced and expert the learner names the target from
 * the case's own data (every candidate of that kind is offered, never only the right one).
 *  address: a sender address; domain: a whole domain or URL host; url: one exact URL;
 *  ip: an IP address; account: a user account; host: an endpoint; number: a phone number or sender ID.
 */
export type TargetKind = "address" | "domain" | "url" | "ip" | "account" | "host" | "number";
export const TARGET_KIND_LABEL: Record<TargetKind, string> = {
  address: "Sender address", domain: "Whole domain or host", url: "Exact URL", ip: "IP address",
  account: "Account", host: "Host", number: "Number or sender ID",
};

const ALL: Channel[] = ["email", "sms", "web"];
/**
 * Response actions the analyst may choose after the verdict (W2-4, Tal 2026-12-11). `channels`
 * filters the list per case; `targets` are the kinds of target the action takes at advanced and expert.
 */
export const RESPONSE_ACTIONS = {
  purge_mailboxes:        { label: "Purge the message from all mailboxes", channels: ["email", "web"] as Channel[], does: "Deletes this message from every mailbox it reached." },
  block_sender:           { label: "Block the sender at the mail gateway", channels: ["email", "web"] as Channel[], targets: ["address", "domain"] as TargetKind[], does: "Stops mail from the sending address (or its whole domain, when you name one) at our gateway. Never block a real brand's own domain." },
  block_url:              { label: "Block at the web proxy", channels: ALL, targets: ["url", "domain"] as TargetKind[], does: "Blocks the link's host or the exact URL at our web proxy for every user." },
  block_ip:               { label: "Block the IP address (firewall, proxy and sign-in policy)", channels: ALL, targets: ["ip"] as TargetKind[], does: "Blocks the address at the firewall, the proxy and in the sign-in policy." },
  // R6 playtest: a file can arrive from a text or a page too; the hunt is part of the same step.
  block_hash:             { label: "Block the file hash on endpoints and hunt for it", channels: ALL, does: "Stops the file (by its SHA-256) from running on our endpoints and searches every device for it, so other copies are found." },
  reset_credentials:      { label: "Reset the work account password and revoke its sessions", channels: ALL, targets: ["account"] as TargetKind[], does: "Sets a new password and signs the account out everywhere. Aimed at the account that gave its password away or was used by someone else. For a secret outside the work directory (a personal platform password, a phone account PIN) use the outside-account action instead." },
  revoke_downstream:      { label: "Revoke sessions and tokens in connected apps", channels: ALL, targets: ["account"] as TargetKind[], does: "Ends sessions and tokens in the apps the account reaches through single sign-on (cloud consoles, code hosting, HR)." },
  revoke_app_consent:     { label: "End one app's offline sessions and refresh tokens, or revoke its consent", channels: ALL, targets: ["account"] as TargetKind[], does: "Removes one app's permission or long-lived token from the account, without a password reset." },
  review_mfa_methods:     { label: "Review and remove sign-in methods the user did not add", channels: ALL, targets: ["account"] as TargetKind[], does: "Lists the account's sign-in methods and removes any the owner did not add." },
  // R4: the containment step for a mailbox rule or forwarding the attacker set.
  remove_mailbox_rules:   { label: "Remove mailbox rules and forwarding the user did not set", channels: ALL, targets: ["account"] as TargetKind[], does: "Deletes inbox rules and forwarding the owner did not create." },
  // R5 playtest: the label names replies as well; a message with no link still needs this search.
  check_clicks:           { label: "Search mail and proxy logs for who else clicked, replied or acted", channels: ALL, does: "Searches mail, proxy and sign-in logs for every other person who clicked the link, replied to the sender, or did what the message asked. Needed even when the message has no link." },
  // R5 playtest: the expert steps after a session, a token or a device was stolen.
  rotate_secrets:         { label: "Rotate the secrets, keys and tokens the attacker could read", channels: ALL, does: "Replaces every secret, signing key, API key and access token the stolen account read or could have copied (secret stores, downloaded code, pipelines), so the copies stop working." },
  revoke_cloud_credentials: { label: "Revoke cloud role sessions and keys already issued", channels: ALL, does: "Invalidates temporary cloud credentials already handed out (a role session, an access key), which keep working after a password reset until they expire, for example by denying every session issued before now." },
  disable_oauth_app:      { label: "Disable the app for the whole organisation and restrict user consent", channels: ["email", "web"] as Channel[], does: "Blocks the app for every user, removes its permissions everywhere, and stops users granting new apps without an admin review. Revoking one user's consent leaves the app free to ask the next user." },
  // R7 playtest: the rebuild and the token revocation are two steps (a token can be killed at once, the rebuild comes later).
  reimage_device:         { label: "Rebuild the device (wipe and reinstall)", channels: ALL, targets: ["host"] as TargetKind[], does: "Wipes and reinstalls a device that ran a payload before it goes back to the user. Isolation stops the spread and disabling the device ends its tokens; only the rebuild removes what was installed." },
  revoke_device_token:    { label: "Disable the device in the directory and revoke its sign-in tokens", channels: ALL, targets: ["host"] as TargetKind[], does: "Disables the device object and revokes its Primary Refresh Token and the user's refresh tokens, so a token or cookie copied from the device stops working now, without waiting for a rebuild." },
  // R7 playtest: split in two (a stolen bank session is not an exposed card).
  bank_revoke_access:     { label: "Have the bank remove trusted browsers and devices and stop new payees", channels: ALL, does: "Asks the bank, on its known number, to remove every trusted browser and registered device from the online banking profile and to stop any payee or transfer added today. Use it when a bank session, cookie or device was stolen." },
  bank_cancel_card:       { label: "Have the bank cancel the exposed card", channels: ALL, does: "Asks the bank, on its known number, to block and replace a card whose number, expiry date or security code was typed into a page or read out. Use it when the card data itself left the user." },
  rotate_browser_secrets: { label: "Change the passwords and end the sessions saved in the browser", channels: ALL, does: "After an infostealer: changes every password the browser had saved and signs out the web sessions whose cookies it held (bank, mail, business apps), because copies of both left the device. Cloud secrets and signing keys are a separate step." },
  fix_alert_gap:          { label: "Fix the gap that left an alert unhandled (cover, assignment, paging)", channels: ALL, does: "Opens a SOC process fix for an alert that sat unassigned: out-of-hours cover, automatic assignment or paging for that severity, so the next one is handled the same day." },
  escalate_legal:         { label: "Escalate to legal and privacy (client or personal data may be exposed)", channels: ALL, does: "Tells the legal and privacy team that client or personal data may have been read or taken, so they can judge notification and contract duties." },
  // R6 playtest: the expert steps the testers missed (Tal 2026-12-13: required where they fit).
  restrict_device_code:   { label: "Turn off the device code grant for the client, or restrict who can use it", channels: ALL, does: "Stops the identity provider from issuing tokens to this public client through the device code flow (or limits it to the devices and networks that need it), so the same lure cannot work again." },
  revoke_code_host_tokens: { label: "Revoke the account's code hosting tokens, SSH keys and sessions", channels: ALL, targets: ["account"] as TargetKind[], does: "Revokes the personal access tokens, SSH and deploy keys and web sessions of the account on the code hosting platform, which a password reset at the identity provider does not end." },
  hunt_cloud_persistence: { label: "Hunt for persistence in the cloud account and code hosting", channels: ALL, does: "Searches the cloud trail and the code hosting audit log for what the attacker may have left behind: new users, access keys, roles and trust policies, tokens, deploy keys, webhooks and pipeline changes." },
  preserve_evidence:      { label: "Preserve evidence before the reset or rebuild (memory, triage package, logs)", channels: ALL, targets: ["host"] as TargetKind[], does: "Collects the device's memory and a triage package and exports the relevant logs before the device is wiped or the account is reset, so the investigation can still answer what was taken." },
  escalate_management:    { label: "Escalate to the CISO and management as a major incident", channels: ALL, does: "Raises the case to the CISO and management because secrets, code or production access were exposed, so they can decide on wider response, customers and regulators." },
  confirm_with_user:      { label: "Confirm with the user or IT what happened", channels: ALL, does: "Asks the reporter (or IT) what they did and saw, to fill gaps the logs do not answer." },
  escalate_tier2:         { label: "Escalate to Tier 2 with a handoff note", channels: ALL, does: "Hands the case to Tier 2 with what was found and done so far." },
  isolate_host:           { label: "Isolate the affected host", channels: ALL, targets: ["host"] as TargetKind[], does: "Cuts the device off the network, except from the EDR console, so the attack cannot spread." },
  contact_actor_user:     { label: "Contact the user who replied or acted", channels: ALL, targets: ["account"] as TargetKind[], does: "Calls the person who already acted (replied, paid, typed a password) to stop them and learn what they did." },
  // R4: offered on every channel (a payroll or payee change made through a phished account is a web case).
  hold_payment:           { label: "Hold the payment and freeze the payee, bank-detail or salary-account change", channels: ALL, does: "Stops the payment run for this payee and freezes the bank-detail change until it is verified. A salary-account change made through a stolen login goes to HR and payroll to freeze before the next payroll run." },
  // R7 playtest: what a BEC case and a genuine bank check need.
  report_mule_account:    { label: "Report the receiving bank account to our bank (recall and fraud report)", channels: ALL, does: "Asks our bank to recall any payment already sent and to report the account the attacker gave to the receiving bank as a fraud account, so it can be frozen." },
  approve_bank_check:     { label: "Tell the user to answer the bank's check as genuine (reply as asked or confirm in the bank app)", channels: ["sms", "email"] as Channel[], does: "Tells the user the bank's check is real and the payment is ours, so she answers it as the bank asked (the reply it names, or the confirmation in the bank's own app)." },
  confirm_payment_bank:   { label: "Confirm the genuine payment with the bank on its known number", channels: ["sms", "email"] as Channel[], does: "Calls the bank on the number on the card or in the card agreement to confirm a payment we have proven genuine, so the hold is lifted. Use it when the user cannot answer the bank's check herself." },
  escalate_finance:       { label: "Escalate to finance leadership (payment fraud attempt)", channels: ["email", "sms"] as Channel[], does: "Tells finance leadership about the payment fraud attempt so they can check other payments." },
  notify_partner:         { label: "Notify the partner organisation or account", channels: ["email", "web"] as Channel[], does: "Tells the partner, supplier or platform, by a known phone number or its abuse channel, that their real mailbox, site or account is sending attacks, so they can lock it. Use it when one of their real accounts carried the lure; for a copied brand or a page host, report the abuse instead." },
  call_bank_known_number: { label: "Call the bank on the number printed on the card", channels: ["sms", "email"] as Channel[], does: "Calls the bank on the number printed on the card, never on one from the message." },
  // R8: a carrier PIN or port-out lure; the containment is at the carrier, not a password reset.
  carrier_lock_line:      { label: "Have the carrier lock the line (new account PIN, port-out and SIM change lock)", channels: ["sms"] as Channel[], does: "Has the fleet administrator (or the carrier, on its known number) set a new account PIN for the line and turn on the port-out and SIM change lock, so nobody can move the number or receive its SMS codes." },
  block_number_mdm:       { label: "Block the number on managed phones (MDM)", channels: ["sms"] as Channel[], targets: ["number"] as TargetKind[], does: "Blocks the sending number or sender ID on company-managed phones." },
  report_carrier:         { label: "Report the number to the mobile carrier's spam service", channels: ["sms"] as Channel[], targets: ["number"] as TargetKind[], does: "Reports the number to the mobile operator's spam reporting service." },
  user_guidance:          { label: "Tell the user never to share codes and to enable the app PIN", channels: ["sms"] as Channel[], does: "Tells the user never to read out or forward a code and to set the messaging app's PIN." },
  warn_impersonated:      { label: "Tell the impersonated colleague so they can warn their contacts", channels: ALL, does: "Tells the colleague or contact whose name was used, so they can warn the people they deal with. Use it once you know their name was abused; to check a request before anyone acts on it, verify by a known number instead." },
  // R7 playtest: a warning for copies that cannot be purged (a platform message, a text, a page), and every release request.
  warn_recipients:        { label: "Warn the other people who got the same message", channels: ALL, does: "Tells every other person who got the same message (or the same kind of message) that it is an attack and what to do if they acted. Use it when their copies cannot be purged: a platform message, a text, a page." },
  notify_user:            { label: "Tell the user the result", channels: ALL, does: "Tells the person who reported it what it was and what to do now." },
  report_brand:           { label: "Report the abuse to the impersonated brand or hosting provider (copied page, spoofed sender ID, abused redirect)", channels: ALL, does: "Reports the page or account to the brand that was copied or to the hosting provider, so it is taken down. Use it for a copied brand or a page host; when a real partner's or platform account sent the lure, notify the partner. A spoofed sender ID or an abused open redirect goes to the brand that owns them, without blocking its genuine sender ID or domain." },
  verify_out_of_band:     { label: "Verify the request with the sender by a known phone number", channels: ALL, does: "Calls the claimed sender on a number you already have, not one from the message. Use it to check a request before anyone acts on it; once the name is known to be abused, tell the impersonated person instead." },
  release_message:        { label: "Release the message to the user (no action needed)", channels: ["email"] as Channel[], does: "Lets the held or reported message through to the user: use it only for a genuine message." },
  mark_spam:              { label: "Move to junk and tune the spam filter", channels: ["email"] as Channel[], does: "Moves the message to junk and teaches the spam filter. For unwanted mail that is not an attack." },
  deny_release_all:       { label: "Deny the release request for every user who asked", channels: ["email"] as Channel[], does: "Answers every release request for the held message with a denial and keeps all copies in quarantine, not only the reporter's." },
  // R4 playtest wave B: what a phone report needs instead of the mail gateway's junk folder.
  report_junk_phone:      { label: "Tell the user to report the text as junk on the phone and delete it", channels: ["sms"] as Channel[], does: "Tells the user to report the text as junk in the phone's messages app and delete it." },
  text_stop:              { label: "Tell the user to reply STOP to the sender", channels: ["sms"] as Channel[], does: "Tells the user to reply STOP to the sender. Safe only for a real company's marketing short code; replying to a scam confirms the number is live." },
  // R8 playtest: the steps the testers looked for and did not find (wave N).
  quarantine_file:        { label: "Delete or quarantine the downloaded file (the host stays online)", channels: ALL, targets: ["host"] as TargetKind[], does: "Has the EDR quarantine a file that was saved but never run, keeping a copy for analysis. Nothing ran, so the device is not cut off the network." },
  bank_secure_line:       { label: "Warn the bank and move its codes and approvals off the line at risk", channels: ALL, does: "Tells the bank, on its known number, that the phone line that receives its one-time codes or payment approvals may be taken over, and moves those codes to another method until the line is safe." },
  fix_auth_gap:           { label: "Close the sign-in gap the attacker used (MFA or SSO on an app that still takes the password)", channels: ALL, does: "Opens the fix for an application or protocol that still accepts the password alone (a legacy login, an LDAP bind, a Wi-Fi profile), so a stolen password stops working there too." },
  // Wave Q (R10 tier1): a filter bypass or a monitoring-only DMARC policy is a finding of its own; nothing in the list fixed it.
  fix_mail_filter_gap:    { label: "Close the mail-filtering gap that let it through (bypass rule, DMARC policy)", channels: ["email"] as Channel[], does: "Opens a change with the mail administrators for a setting that let the message skip filtering or pass unchecked: a mail flow rule that lowers the spam score for our own domain, a DMARC policy left at p=none, an allow-list entry. It does not remove the message; the purge does that." },
  // Wave S (R12 tier3): it fits any case that shows an alert in our queue, not only a case that started with one.
  close_tune_detection:   { label: "Close a benign alert in our queue and tune the rule that raised it", channels: ALL, does: "For an alert our tools raised on lawful activity, whether the case started with it or you met it in the records: closes it as a benign true positive and adjusts the rule that raised it (an allow-list entry for a known supplier or a scheduled script, a category correction), so the same activity does not raise it again. With no alert in the case there is nothing to close." },
  // R9 (Tal 2026-12-14): the ClickFix hunt. A proxy search finds who opened the page; only the endpoint shows who ran the command.
  hunt_pasted_command:    { label: "Hunt every device for the pasted command and what it started (Run box history, child processes, follow-on host)", channels: ["email", "web"] as Channel[], does: "Searches the EDR on every device for the command in the Run box history (RunMRU), for programs that explorer.exe started right after a visit to the page, and for connections to the host the command fetched from, so everyone who ran it is found, not only the person who reported it, and any second stage is seen." },
  reset_outside_account:  { label: "Have the user change an outside account's password or PIN", channels: ALL, does: "For a secret that is not the work directory password (a personal platform account, a phone account PIN): the user changes it on the provider's own site or app and signs out its other sessions, and the SOC checks whether it was reused at work." },
  // Wave S (R12 tier3): the root-cause fix after MFA phishing or token theft; fix_auth_gap is the legacy-login gap.
  harden_sign_in:         { label: "Require phishing-resistant sign-in, a compliant device or token protection for the affected users", channels: ALL, does: "Opens the change with the identity team so the affected users and apps need a sign-in a relay cannot pass on (a security key, a passkey or Windows Hello), a compliant managed device, or token protection that binds the session to the device, so a relayed password and MFA prompt, or a copied session cookie or token, no longer signs anyone in. It does not end today's sessions; the reset and revocation do that." },
  // Wave S (R12 tier1): the positive answer for a genuine payment, purchase or approval.
  genuine_go_ahead:       { label: "Tell the user it is genuine and to go ahead through the normal process (pay, buy or approve as usual)", channels: ALL, does: "Tells the person who reported it that the request is real and that they can do what it asks the usual way: pay on the sender's own page or app with the company card, buy and claim it on expenses, or approve it in the portal, keeping the receipt as the process asks. Use it only once the records prove the request genuine." },
} as const satisfies Record<string, { label: string; channels: Channel[]; targets?: TargetKind[]; does: string }>;
export type ResponseAction = keyof typeof RESPONSE_ACTIONS;

/**
 * Wave O (R9 playtest, newcomer's blocker): a "Pick this when" line for actions that sound alike. Shown under the
 * action's "does" line (as a tooltip at expert). Each line names the evidence that decides between the pair, so a
 * learner can choose from what the tools show; none names a case. Gate: both members of each pair have a line.
 */
export const ACTION_WHEN: Partial<Record<ResponseAction, string>> = {
  reset_credentials: "Pick this when the secret that left signs in to our own directory (the account in the sign-in log), or the user also uses it there. A password for an outside service that is also the work password needs both resets.",
  reset_outside_account: "Pick this when the secret belongs to a service our directory does not run: a personal platform account, a portal without single sign-on. For a phone line's PIN, the carrier lock below sets the new PIN and locks the line, so it replaces this one.",
  carrier_lock_line: "Pick this when the target is a phone number: its account PIN left, or someone asked to move it (a port-out, an eSIM or SIM change). It sets the new PIN as well as the lock, so the outside-account reset is not needed for that PIN.",
  contact_actor_user: "Pick this when someone already acted (typed a password or PIN, replied, paid, approved) and you must stop them or learn exactly what they did, even when that person is the one who reported it.",
  notify_user: "Pick this to give the person who reported it the result and what to do next. It does not replace the call to someone who acted; when the reporter acted, the two can go together. When the result is that a payment, purchase or approval is genuine and may go ahead, the next action says so.",
  genuine_go_ahead: "Pick this when the records prove the request genuine and the person asked whether to pay, buy or approve: it tells them to go ahead the usual way. It is the answer to the user, so it counts in place of the plain result.",
  fix_auth_gap: "Pick this when an app or protocol still takes the password alone (a legacy login, an LDAP bind, a Wi-Fi profile). When the sign-in already asked for MFA and a relay or a copied token got through, the next action is the fix.",
  harden_sign_in: "Pick this when MFA was asked for and still passed to the attacker: a relayed push or code (a page in the middle), a copied session cookie or token, a device the attacker added. It closes the root cause for the affected users; resetting and revoking end today's access.",
};
export const actionTargets = (a: ResponseAction): readonly TargetKind[] => (RESPONSE_ACTIONS[a] as { targets?: readonly TargetKind[] }).targets ?? [];
export const actionOffered = (a: ResponseAction, ch: Channel): boolean => (RESPONSE_ACTIONS[a].channels as readonly Channel[]).includes(ch);

/**
 * A required action in the key. A plain id when any target (or none) will do. With `targets`
 * (advanced and expert only): the targets it must name, credit is the share named; `wrongTargets`
 * cost like a wrong action (the whole trusted host, the partner's whole domain).
 * R3 playtest: `alt` = other actions that do the same job here (any one of them earns the share,
 * its targets graded the same); `optional` = a defensible action that earns nothing and costs
 * nothing, except its `wrongTargets` (a temporary block of a partner's real address is optional,
 * the partner's whole domain is wrong).
 */
export type ActionSpec = ResponseAction | { action: ResponseAction; targets?: string[]; wrongTargets?: string[]; alt?: ResponseAction[]; optional?: boolean };
export const specAction = (s: ActionSpec): ResponseAction => (typeof s === "string" ? s : s.action);

// ─── Text with clickable spots ─────────────────────────────────────────────────

/** Inline text: plain strings, or spans the analyst can click. `spot` = neutral id. */
export type Inline =
  | string
  | { t: "b"; text: string }
  | { t: "i"; text: string }
  | { t: "spot"; spot: string; text: string; bold?: boolean }
  /** A hyperlink: `text` is what is shown, `href` is the real target (hover reveals it). */
  | { t: "link"; spot: string; text: string; href: string };

/** Body blocks of an email or a web page. */
export type Block =
  | { t: "p"; inl: Inline[] }
  | { t: "h"; inl: Inline[] }
  | { t: "button"; spot: string; text: string; href: string; color?: string; textColor?: string; shape?: "rect" | "pill" | "outline"; full?: boolean }
  /**
   * A brand wordmark drawn by us in the brand's style (no downloaded logo files). `text`
   * overrides the word, for look-alikes of a FICTIONAL registry brand ("Flikwave", "cirlo"). `size` in px of the word.
   */
  | { t: "brandmark"; spot: string; brand: BrandId; text?: string; size?: number; align?: "left" | "center" }
  /** A full-width coloured band (hero) with a headline and optional sub line. */
  | { t: "hero"; spot?: string; bg: string; color: string; inl: Inline[]; sub?: Inline[]; align?: "left" | "center" }
  /** A row of muted footer links (Help Centre, Privacy, Unsubscribe...). */
  | { t: "footerlinks"; links: { spot: string; text: string; href: string }[] }
  | { t: "qr"; spot: string; payload: string; caption?: string }
  /** A logo drawn by us (fictional brand), never a real company's logo. */
  | { t: "logo"; spot: string; brand: string; color: string; sub?: string }
  | { t: "banner"; spot: string; tone: "info" | "warn" | "external"; text: string }
  | { t: "hr" }
  | { t: "small"; inl: Inline[] }
  | { t: "list"; items: Inline[][] }
  | { t: "table"; rows: Inline[][][] }
  /** Web page form. `action` = where the form posts (visible in Tools / page source). */
  | { t: "form"; spot: string; action: string; fields: { label: string; type: "text" | "email" | "password"; value?: string; spot?: string }[]; submit: string; submitColor?: string }
  /**
   * A window drawn INSIDE the page (browser-in-the-browser). `url` is the address the fake
   * title bar shows, `secure` the padlock it draws. The page renders it as a floating window;
   * the real address bar of the artifact stays the page URL. Added 2026-12-08 for BITB cases.
   */
  | { t: "popup"; spot: string; title: string; url: string; urlSpot: string; secure: boolean; body: Block[] };

/** Brands whose wordmark we can draw (see components/phishing/Brandmark.tsx). */
import type { BrandId } from "./brands";
export type { BrandId };

/** How the message body is painted (a brand's own e-mail template). */
export interface MailTheme {
  page: string;        // background around the message card
  card: string;        // message card background
  text: string;        // body text colour
  muted: string;       // footer / small text colour
  link: string;        // link colour
  font?: "sans" | "google" | "apple" | "serif" | "system"; // generic stacks: sans, Roboto-style, system UI, serif, Segoe-style
  width?: number;      // card width in px (default 600)
  border?: boolean;    // a thin border around the card
  headerBar?: string;  // a coloured bar across the top of the card
}

export interface Attachment {
  spot: string;
  name: string;
  size: string;            // "212 KB"
  mime: string;            // declared Content-Type
  sha256: string;
  /** Static analysis result shown by the Attachment tool. */
  analysis: {
    magic: string;         // real file type from the first bytes, e.g. "Zip archive (ISO 9660 inside)"
    details: string[];     // lines: macros, embedded URLs, scripts found, page count...
    sandbox?: string[];    // behaviour lines if detonated; omit if the file is inert
  };
}

export interface EmailArtifact {
  kind: "email";
  folder: "Inbox" | "Reported" | "Quarantine";
  fromName: string;
  fromAddress: string;
  fromSpot: string;
  replyTo?: string;
  replyToSpot?: string;
  to: string;
  cc?: string;
  date: string;            // as the mail client shows it: "Tue 08/12/2026 03:14"
  dateSpot: string;
  /**
   * R5 playtest: where the claimed sender works, as their signature or the ticket states it, with
   * its time zone ("CET/CEST (Europe/Amsterdam)"). The Headers tool then shows the Date header in that
   * place's local time next to our own, so nobody converts in their head. Never a verdict: it is the
   * claimed place, taken from what the learner can already read.
   */
  senderLocation?: { place: string; tz: string };
  subject: string;
  subjectSpot: string;
  /** Mail-client banners (external sender, first-time sender...). */
  clientBanners?: { spot: string; text: string }[];
  body: Block[];
  /** The brand's template look. Omit for a plain message (internal mail, BEC, personal mail). */
  theme?: MailTheme;
  /** Sender avatar in the mail client: a brand mark (like the brand-indicator / BIMI icon) or initials. */
  avatar?: BrandId;
  attachments?: Attachment[];
  /** Full raw RFC 5322 header block, exactly as "View source" would show it. */
  rawHeaders: string;
  /**
   * Optional: header lines the analyst can flag in the header viewer. `header` is the header
   * name (e.g. "Authentication-Results"), `match` a substring of that header's value that the
   * viewer highlights as the clickable spot. Lets authentication indicators have their own spot.
   */
  headerSpots?: { spot: string; header: string; match: string }[];
  /** Who reported it and how (the ticket the analyst picked up). */
  reportedBy?: string;
  /**
   * Our own receiving gateway (W2-1, Tal 2026-12-11, option B). Server data: clientCase() never
   * ships this object.
   *  - `mxHop`: a substring that identifies the Received header our MX added (the first hop into
   *    our organisation). The stamp is inserted right above that header.
   *  - `authservId`: the authserv-id our gateway writes (RFC 8601). Omit for Exchange Online, which writes none.
   *  - `stamp`: what our gateway added, folded exactly as stamped: Authentication-Results,
   *    Received-SPF and, when the gateway ARC-seals, its whole ARC set of one instance (ARC-Seal,
   *    ARC-Message-Signature, ARC-Authentication-Results). R3 (Tal 2026-12-11, reverses option B):
   *    shown in the Headers tool at EVERY level, as in a real mailbox. Advanced and expert are hard
   *    in other ways: authentication that passes on a malicious message, the signature check
   *    (`verify`), ARC.
   * An Authentication-Results line in `rawHeaders` is never ours: at expert it is the planted trap
   * (added by an outside hop below our MX, with another authserv-id; RFC 8601 section 5).
   */
  gateway?: { mxHop: string; authservId?: string; stamp?: string };
  /** Set by clientCase() only, never authored: whether the Headers tool shows our gateway's stamp. */
  stampView?: "shown" | "hidden";
  /**
   * R3 (Tal 2026-12-11): what a signature verifier prints when the analyst runs "Verify signatures"
   * in the Headers tool, one entry per DKIM-Signature and per ARC-Seal / ARC-Message-Signature in
   * the raw source (our own stamp's ARC set excluded). Raw verifier output only, never a verdict.
   *  - `header`: which signature; `d`, `s` (and `i` for ARC) copied from it.
   *  - `result`: pass, fail (the check ran and failed), permerror (no usable key, bad tags),
   *    temperror (DNS did not answer).
   *  - `lines`: what the verifier prints, e.g. "key: 2048-bit RSA at s1._domainkey.x.com",
   *    "body hash: computed bh= matches the header", "body hash: computed bh= does not match",
   *    "signature b=: verified", "ARC chain: cv=pass for i=1".
   * Omitted: the page derives a DKIM line per signature from the DNS data and our stamp (verify.ts).
   */
  verify?: SigVerify[];
}

export interface SigVerify {
  header: "DKIM-Signature" | "ARC-Seal" | "ARC-Message-Signature";
  d: string;
  s: string;
  i?: number;
  result: "pass" | "fail" | "permerror" | "temperror";
  lines: string[];
  /** An ARC set our own mail system added (part of our stamp), not one that came with the message. */
  ours?: boolean;
}

export interface SmsMessage { from: "them" | "me"; time: string; inl: Inline[] }
export interface SmsArtifact {
  kind: "sms";
  sender: string;          // "+44 7700 900123", "ParcelPt", "35210"
  senderSpot: string;
  device: "ios" | "android";
  /** Earlier real messages from the genuine brand (if the phone threads them together). */
  messages: SmsMessage[];
  /** Short-link expansion and landing data for the Tools panel come from tools.urls. */
}

export interface WebArtifact {
  kind: "web";
  url: string;             // full URL in the address bar
  urlSpot: string;
  secure: boolean;         // padlock state the browser shows
  tabTitle: string;
  favicon: string;         // one emoji-free letter or short text drawn in a box
  faviconBrand?: BrandId;  // draw this brand's mark as the favicon instead
  /** Page background and text colours (a brand's sign-in page). */
  theme?: { page: string; text: string; font?: MailTheme["font"] };
  body: Block[];
  /** How the analyst reached it: "Link in an email reported by...", "Proxy alert..." */
  arrivedFrom: string;
  /** The HTML source excerpt the analyst can read in "View source". */
  source: string;
}

export type Artifact = EmailArtifact | SmsArtifact | WebArtifact;

// ─── Technical tools (all data is part of the visible case) ────────────────────

export interface UrlIntel {
  url: string;                       // full URL as found in the artifact
  /**
   * Raw sandbox report. NEVER a verdict line. In advanced cases the kit may cloak (serve a
   * benign page to the sandbox by IP, user agent or CAPTCHA); the truth is then in
   * tools.proxyLogs (what the victim's browser really reached).
   */
  httpRequests?: { method: string; url: string; status: number; note?: string }[];
  formAction?: string;               // where a form on the final page posts, if any
  /** Redirect chain after detonation in the sandbox, first to last. */
  redirects?: { url: string; status: number }[];
  finalUrl?: string;
  finalTitle?: string;
  screenshotNote?: string;           // what the sandbox browser rendered, in words
}
export interface DomainIntel {
  /** Neutral spot over the WHOIS / RDAP block (w<n>, filled by withRowSpots for registered domains only; subdomains have no WHOIS). */
  spot?: string;
  domain: string;
  registered?: string;               // ISO date, "unknown" if privacy-masked registry
  registrar?: string;
  registrant?: string;               // "REDACTED FOR PRIVACY" etc.
  nameServers?: string[];
  mx?: string[];
  spf?: string;                      // TXT record
  dmarc?: string;                    // _dmarc TXT
  a?: string[];
  /** R8 playtest: CNAME answers for names in this zone ("login.example.com. CNAME target.example.net."), shown where an analyst runs dig. */
  cname?: string[];
  asn?: string;                      // "AS14061 (hosting provider)"
  /**
   * What several intel engines record, as facts. Our own neutral engine names. Wave S (Tal 2026-12-14): no engine
   * carries a verdict label (no malicious, suspicious, clean or unrated); an engine row is its name and, where it has
   * one, a factual note (a category, a date, a count). Gate G80.
   */
  reputation: IntelNote[];
  categories?: string[];
  firstSeen?: string;
  /** Wave S: the last day the intel sources saw the name in use (DNS answers, crawls, mail). */
  lastSeen?: string;
  cert?: { issuer: string; subject: string; san: string[]; notBefore: string; notAfter: string; ctFirstSeen?: string };
  /**
   * DKIM public keys published at <selector>._domainkey.<domain>. Missing selector = no key.
   * `cname`: the name is a CNAME to a provider's key (Microsoft 365 selector1/selector2 point to
   * selector1-<domain>._domainkey.<tenant>.onmicrosoft.com); `record` is then the TXT at that target.
   */
  dkim?: { selector: string; record: string; cname?: string }[];
}
export interface IpIntel {
  ip: string;
  asn: string;
  country: string;
  rdns?: string;
  /** Wave S: what the address is used for, as intel files it (Hosting, Residential broadband, Email service provider...). */
  category: string;
  /** Wave S: how many registered domains resolve to the address (passive DNS). 0 for a mail relay or an access line. */
  sharedDomains: number;
  firstSeen?: string;
  lastSeen?: string;
  reputation: IntelNote[];
}
/** Wave S: one intel engine's entry, a fact without a verdict label. */
export interface IntelNote { engine: string; note?: string }

export interface PhishTools {
  urls: UrlIntel[];
  domains: DomainIntel[];
  ips?: IpIntel[];
  /** Web proxy log rows for the reporting user around the click (cloaking cases need them). */
  /**
   * D9 (playtest R2): request size, redirect target, referrer and the proxy's decision each have
   * their own field. `bytes` is the response size, `requestBytes` the request body (POST rows),
   * `location` the Location header of a 3xx, `action` what the proxy did ("allowed", "blocked",
   * "warned", "warned, user continued"). `category` holds the URL category only.
   */
  proxyLogs?: { spot?: string; time: string; user: string; host?: string; clientIp?: string; method: string; url: string; status: number; bytes?: number; requestBytes?: number; location?: string; referer?: string; action?: string; userAgent?: string; category?: string }[];
  /** Time zone of the proxy `time` column, e.g. "UTC" or "CET (UTC+1)". Shown in the table header. */
  proxyTz?: string;
  /** R6 playtest: which proxy and which devices it covers. Default: the cloud secure web gateway on every managed device. */
  proxySource?: string;
  /**
   * Mailbox search, counts only: how many users got the same message. `note` is legacy (it
   * carried conclusions and non-mail evidence); Wave 3 moves that into the tools below and drops it.
   */
  /** R6 playtest: `spot` makes the counts flaggable (mass_recipients sits on the count); withRowSpots fills it. */
  /** R7 playtest: message trace counts delivery only (no clicks, no replies); clicks are Safe Links rows (auditLogs), replies mail search rows. */
  messageTrace?: { spot?: string; recipients: number; delivered: number; note?: string };
  // ── W2-2: structured evidence. Raw rows only, never a conclusion; every row may carry a
  // neutral spot id (e1..eN) so it can be flagged like any part of the artifact. ──
  /** Identity provider sign-in log around the report. */
  signInLog?: { source: string; tz: string; rows: SignInRow[] };
  /** EDR file, process and network events per host. */
  endpointEvents?: { source: string; tz: string; rows: EndpointRow[] };
  /** Mail search: who got the message (delivery rows) and earlier thread mail that can be opened. */
  mailboxSearch?: {
    tz: string; rows: MailboxRow[]; messages?: ThreadMessage[];
    /** R2 D8: how many delivery rows the search found for the reported message when `rows` shows a sample. */
    total?: number;
  };
  /** Business systems: ERP vendor master, CRM, MDM, directory, calendar. Key-value records. */
  businessRecords?: BusinessRecord[];
  /**
   * R8 playtest: a directory line (job role) for every person the records name who is not introduced in the
   * brief, so a row can be cleared or kept by who the person is, not by guessing. Job titles only, neutral:
   * never what the person did in this case (gate G61).
   */
  people?: { user: string; role: string }[];
  /** R8 playtest: for a text or phone case, what the phone and IT keep (often nothing), said plainly (gate G62). */
  phoneLogs?: string;
  /**
   * R4 playtest wave C: audit and server logs in the product's own format, one block per source
   * (Microsoft Purview audit records, AWS CloudTrail events, GitHub audit log events, Dovecot and
   * Postfix syslog lines). What happened after the click, as raw records, never a conclusion.
   */
  auditLogs?: AuditLog[];
}

export interface AuditLog {
  /** Product and record set, as the search names it ("AWS CloudTrail, event history", "Dovecot and Postfix (mail.log)"). */
  source: string;
  /** Zone of the `time` column (the raw record keeps the product's own timestamp, often UTC). */
  tz: string;
  /** How the raw lines are written: one JSON record per row, or one syslog line per row. */
  format: "json" | "syslog";
  rows: AuditRow[];
  /** R8 playtest: what the search returned when that is the finding (an empty result is evidence too). Neutral wording. */
  note?: string;
}
export interface AuditRow {
  spot?: string;
  /** Event time in `tz` ("YYYY-MM-DD HH:MM:SS"). */
  time: string;
  /** The account the record is about, as the product writes it (UPN, IAM principal, GitHub login, mail user). */
  user?: string;
  /** The host or service that wrote the record (mail server, AWS region service, github.com). */
  host?: string;
  /** Client address in the record, when it has one. */
  ip?: string;
  /** The product's own event name (Operation, eventName, action, program and verb). */
  event: string;
  /** The record exactly as the product writes it. */
  raw: string;
}

export interface SignInRow {
  spot?: string;
  time: string;
  user: string;
  app: string;
  /** The resource the token is for, where the IdP logs one (Entra: "Office 365 Exchange Online"). */
  resource?: string;
  /** As the IdP writes it; for Entra the sign-in type ("Interactive user sign-in", "Non-interactive user sign-in"). */
  eventType: string;
  outcome: string;
  clientIp: string;
  userAgent?: string;
  sessionId?: string;
  asn?: string;
  location?: string;
  /** Extra event details as the IdP writes them (Keycloak details map: user_code, client_id, grant_type...). */
  details?: string;
}
export interface EndpointRow {
  spot?: string;
  time: string;
  host: string;
  user?: string;
  kind: "file" | "process" | "network" | "registry";
  /** Event name as the EDR writes it (FileCreated, ProcessCreated, ConnectionSuccess, RegistryValueSet...). */
  action: string;
  /** R9: registry rows (Defender DeviceRegistryEvents): RegistryKey, RegistryValueName and RegistryValueData as the EDR writes them. */
  registryKey?: string;
  registryValueName?: string;
  registryValueData?: string;
  process?: string;
  parent?: string;
  commandLine?: string;
  path?: string;
  sha256?: string;
  remote?: string;
  /** R8 playtest: Defender's AdditionalFields JSON in its own column (TaskContent of ScheduledTaskCreated, for example). */
  additionalFields?: string;
}
export interface MailboxRow {
  spot?: string;
  time: string;
  recipient: string;
  sender: string;
  subject: string;
  /** Delivered, Quarantined, Junk, Failed... as the trace writes it. */
  status: string;
  messageId: string;
  /** Opens ThreadMessage with this id. */
  open?: string;
}
export interface ThreadMessage {
  id: string;
  from: string;
  to: string;
  date: string;
  subject: string;
  rawHeaders: string;
  /** Plain text body. */
  body: string;
  /** R3: "Verify signatures" output for this message (same shape as the artifact's). */
  verify?: SigVerify[];
}
export interface BusinessRecord {
  spot?: string;
  system: string;
  title: string;
  fields: { k: string; v: string }[];
}

/**
 * The organisation the analyst works for (Tal 2026-12-11: varied fictional organisations, one per
 * case, replace the five platform companies). Nothing from the platform company worlds appears in a case.
 */
export interface PhishOrg {
  name: string;
  sector: string;
  country: string;
  size: string;
  /** Mail platform the headers must match (Exchange Online, Google Workspace, Postfix with a gateway...). */
  mailPlatform: string;
  domain: string;
}

// ─── The case ──────────────────────────────────────────────────────────────────

export interface PhishCase {
  id: string;                         // url slug, kebab-case
  title: string;                      // neutral title, never "Fake invoice" (no answer words)
  channel: Channel;
  level: Level;
  /** The analyst's organisation. */
  org: PhishOrg;
  /** The ticket text the analyst opens with. Neutral; never hints at the verdict. */
  brief: string;
  artifact: Artifact;
  tools: PhishTools;
  // No `skills` here: the topics name the technique, so they live in the key (PhishKey.skills).
}

export interface KeyIndicator {
  /** Spot ids that count for this indicator (any one of them is a hit). */
  spots: string[];
  type: IndicatorType;
  /** Other labels that also count as the right label for this indicator (same evidence, other wording). */
  accept?: IndicatorType[];
  /** Required = must be found for full marks. Bonus = extra credit, never a penalty. */
  weight: "required" | "bonus";
  /** What it is and why it matters, shown in the debrief. Practitioner voice. */
  explain: string;
  /** Which tool proves it (shown in the debrief). */
  proof?: string;
  /**
   * R3 level rule (Tal 2026-12-11): this indicator decides the verdict. At intermediate and above
   * every malicious key marks at least one, and the gate checks that each one is proven by a tool
   * (its type needs a tool, or every spot is a header line or a tool row) and is not handed over by
   * the ticket. Never shipped.
   */
  decides?: boolean;
  /**
   * R4 (Tal 2026-12-12, path A): a follow-up finding, what the attacker did after the click (the
   * stolen session reused, a mailbox rule, a card or payee used, a token refreshed, a payload run,
   * a second victim). Advanced and expert only. Its type is from the Aftermath family, its spots are
   * tool rows, and it is always required. It is scored in the scope part, not the indicator part,
   * and the learner finds it by flagging the row with the right Aftermath label. Never shipped.
   */
  followUp?: boolean;
}

/**
 * Authentication worksheet answers (email cases). The analyst derives each value from the raw
 * headers and the DNS tool, and checks our gateway's stamp (shown at every level, R3) against them.
 */
export interface AuthKey {
  /** Connecting IP: the `from` IP of the Received header added by our own MX (equals CIP in X-Forefront-Antispam-Report). */
  sendingIp: string;
  envelopeDomain: string;            // Return-Path domain (SPF is checked against it)
  fromDomain: string;                // header From domain (what DMARC protects)
  /** d= of the DKIM-Signature (never ARC-Message-Signature); if several, the one that passes and aligns; "none" without a signature. */
  dkimDomain: string;
  spfAuthorizes: boolean;            // does the envelope domain's SPF record authorise sendingIp?
  /** RFC 6376: the signature verifies against the key published at <s=>._domainkey.<d=>. No key (or an empty p=) means it cannot pass. */
  dkimValid: boolean;
  /**
   * R2 W1: SPF PASSES and the envelope domain aligns with From (relaxed, the default; exact if
   * aspf=s), i.e. SPF counts for DMARC. A domain match with a failing SPF is false.
   */
  spfAligned: boolean;
  /** R2 W1: the DKIM signature VERIFIES and d= aligns with From (relaxed; exact if adkim=s), i.e. DKIM counts for DMARC. */
  dkimAligned: boolean;
  dmarcPolicy: "none" | "quarantine" | "reject" | "no record";
  /**
   * RFC 9989 (DMARC, May 2026, Proposed Standard; obsoletes RFC 7489 and RFC 9091; checked against
   * rfc-editor.org/info/rfc9989 on 2026-12-13): pass when SPF passes aligned or DKIM passes aligned;
   * fail when a record exists and neither does; none when the From domain publishes no record
   * (section 4.10.1: DMARC is not applied; Exchange Online writes dmarc=none or bestguesspass).
   */
  dmarcResult: "pass" | "fail" | "none";
  /** One line per field for the debrief: where the value comes from. */
  explain: string;
}

/** Why a spot proves a message is NOT an attack (the "Checked: benign" mark). */
export const CLEAR_REASONS = {
  brand_owned_domain:  { label: "The domain or number belongs to the claimed sender", help: "WHOIS, DNS or the brand's own records tie the domain or number to the sender." },
  aligned_auth:        { label: "Authentication passes and aligns with From", help: "SPF or DKIM passes for the From domain's organisation." },
  known_thread:        { label: "Continues a known, genuine conversation", help: "The message fits an earlier exchange that is itself genuine." },
  expected_by_user:    { label: "The user expected this message", help: "The user or a record shows they asked for or were told to expect it." },
  consented_sender:    { label: "The user signed up for this sender", help: "A registration, subscription or account explains why it arrived." },
  real_infrastructure: { label: "Sent or hosted on the sender's real infrastructure", help: "Servers, links and pages are the ones this sender really uses." },
  // R2 G7: reasons that fit a log row or a record.
  usual_pattern:       { label: "Matches the user's usual device, network and time", help: "The same device, network and working hours as the user's earlier rows.", row: true },
  approved_change:     { label: "An approved change or request explains it", help: "A ticket, change record or the user's own request accounts for this row.", row: true },
  // R3 playtest: a clean attachment or sandbox run in any case can be marked benign for the right reason.
  content_clean:       { label: "Content checked: no active content, clean result", help: "The file or page holds no script, macro or form, and its hash or run is clean." },
  // R4 playtest wave B: a failure that has an innocent, provable cause.
  // R6 playtest: a person who opened the link or page but typed and sent nothing (scope, not a verdict).
  opened_no_data:      { label: "Opened the link or page but sent nothing (no form post, no sign-in)", help: "The rows show the page was loaded, and no POST, sign-in, download or reply follows from that user.", row: true },
  // Wave O (R9 specialist): a runnable file that was saved and never started (the scope rule of item 3).
  saved_not_run:       { label: "The file was saved but never started (no process, no installer, no override)", help: "The endpoint shows the file written and nothing started from it: a hunt for its process or installer and for a SmartScreen override returns no rows.", row: true },
  // Wave Q (Tal 2026-12-14): the request is visible in the sender's own app, portal or account history, reached without the message.
  sender_portal_confirms: { label: "The sender's own app or portal shows the same request", help: "Opened directly (the app, or the site typed by hand), the sender's own account page, message history or settings show the same request or the same message.", row: true },
  explained_auth_failure: { label: "Authentication fails for an explained reason (mailing list, forwarder, trusted ARC)", help: "A list or forwarder changed the message, so SPF or DKIM breaks on the way; a trusted ARC seal or the list's own records show it passed when it was sent." },
} as const satisfies Record<string, { label: string; help: string; row?: boolean }>;
/** Reasons that fit log rows and records first (the picker lists them first on a row). */
export const isRowReason = (r: ClearReason): boolean => !!(CLEAR_REASONS[r] as { row?: boolean }).row;
export type ClearReason = keyof typeof CLEAR_REASONS;

export interface KeyClear {
  /** Spots whose check proves the message is not an attack (any one of them is a hit). */
  spots: string[];
  reason: ClearReason;
  /** Other reasons that also count for these spots. */
  accept?: ClearReason[];
  /** Shown in the debrief. */
  explain: string;
}

export interface PhishKey {
  id: string;
  verdict: Verdict;
  /** One paragraph: what this really is, how the attack works, what gives it away. */
  summary: string;
  indicators: KeyIndicator[];
  /**
   * Spots that look suspicious but are fine (the trap list). Flagging one costs a little. R3: in a
   * malicious case, marking one "Checked: benign" (any reason) earns a small bonus.
   */
  decoys?: { spot: string; explain: string }[];
  actions: { required: ActionSpec[]; wrong: ResponseAction[] };
  /**
   * R7 playtest (tier3, expert aftermath): the action that must come first, the containment step that
   * stops what is still happening (a live session, a beacon, a pending payee, stolen signing material).
   * Expert malicious keys only. `actions` are the accepted first steps, each a required action. Scored
   * as a fifth of the actions part when the learner picks one of their chosen actions as first.
   */
  firstStep?: { actions: ResponseAction[]; explain: string };
  /**
   * Scope step (W2-5, advanced and expert): what the learner must select from the tool rows.
   * recipients: who received the message (delivered, not quarantined); accounts: accounts that
   * gave something away or signed in for the attacker; hosts: endpoints where attack code ran (wave O:
   * a file saved and never started does not count, gate G67).
   * An empty list means "none", and selecting anything there costs.
   */
  scope?: {
    recipients: string[]; accounts: string[]; hosts: string[];
    /**
     * R2 G4: values that are true but not needed (in a legitimate case, the mailboxes the genuine
     * message reached). Picking one earns nothing and costs nothing.
     */
    optional?: { recipients?: string[]; accounts?: string[]; hosts?: string[] };
  };
  /** Email cases: the authentication worksheet answers. */
  auth?: AuthKey;
  /**
   * True when authentication decides the case (the verdict stands or falls on SPF/DKIM/DMARC).
   * Only then does a worksheet at least 60% right count as cited evidence for the verdict.
   */
  authDecisive?: boolean;
  /**
   * Legitimate and spam keys: the checks that prove it is not an attack. Required for those verdicts.
   * R3 (Tal 2026-12-11): malicious keys may list clears too (the genuine earlier texts of a thread,
   * the user's own normal sign-ins); a right one earns a bonus point, at most 2 with decoys.
   */
  clears?: KeyClear[];
  /**
   * R8 playtest (Tal 2026-12-13, gate G60): the glossary terms (PHISH_GLOSSARY.term) this case turns on.
   * Required at advanced and expert, optional below. Each must be defined in a tool or thread where it
   * appears in this case, so the learner can read the field the decision rests on. Server data, never shipped
   * (the glossary itself is shown for every term that appears, so the list reveals nothing extra).
   */
  keyTerms?: string[];
  /** Learning topics this case practises (returned with the grade, never shipped before it). */
  skills: string[];
  /** The real-world pattern this case is modelled on (campaign family, public report). */
  reference: string;
}

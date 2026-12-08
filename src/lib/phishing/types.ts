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

/** Indicator taxonomy. The flag menu shows these grouped by family. */
export const INDICATOR_TYPES = {
  // Sender and identity
  display_name_spoof:   { family: "Sender", label: "Display name does not match the sending address" },
  lookalike_domain:     { family: "Sender", label: "Look-alike domain (typo, homoglyph, punycode, extra word)" },
  freemail_sender:      { family: "Sender", label: "Free webmail account claiming to be an organization" },
  reply_to_mismatch:    { family: "Sender", label: "Reply-To differs from the sender" },
  return_path_mismatch: { family: "Sender", label: "Return-Path / envelope sender differs from From" },
  sender_number:        { family: "Sender", label: "Unexpected sender number or ID for this brand" },
  spoofed_sender_id:    { family: "Sender", label: "Forged sender ID or caller ID (lands in the genuine thread)" },
  // Authentication
  spf_fail:             { family: "Authentication", label: "SPF fail or softfail" },
  dkim_fail:            { family: "Authentication", label: "DKIM fail, missing, or signed by an unaligned domain" },
  dmarc_fail:           { family: "Authentication", label: "DMARC fail" },
  external_origin:      { family: "Authentication", label: "Claims to be internal but came from outside" },
  // Content and pressure
  urgency:              { family: "Content", label: "Urgency or deadline pressure" },
  threat_consequence:   { family: "Content", label: "Threat of loss, suspension or penalty" },
  call_to_action:       { family: "Content", label: "Pushes a single action (click, scan, open, reply)" },
  credential_request:   { family: "Content", label: "Asks for credentials, MFA code or personal data" },
  payment_request:      { family: "Content", label: "Payment, bank detail change or gift cards" },
  generic_greeting:     { family: "Content", label: "Generic greeting where a real sender knows your name" },
  language_errors:      { family: "Content", label: "Spelling, grammar or tone unlike the real sender" },
  brand_inconsistency:  { family: "Content", label: "Branding, footer or signature does not match the real sender" },
  unusual_request:      { family: "Content", label: "Request outside the normal process for this sender" },
  too_good:             { family: "Content", label: "Reward, refund or prize that is too good to be true" },
  // Links
  link_text_mismatch:   { family: "Links", label: "Link text shows one address, the link goes to another" },
  url_shortener:        { family: "Links", label: "Shortened or hidden URL" },
  no_https:             { family: "Links", label: "Plain HTTP (no TLS) where a login or payment is asked" },
  ip_literal_url:       { family: "Links", label: "URL uses a raw IP address" },
  new_domain:           { family: "Links", label: "Newly registered domain" },
  bad_reputation:       { family: "Links", label: "Domain, URL or IP with bad reputation" },
  open_redirect:        { family: "Links", label: "Trusted site used as a redirect to another site" },
  subdomain_trick:      { family: "Links", label: "Brand name placed in a subdomain or path of another domain" },
  // QR
  qr_code:              { family: "QR", label: "QR code that moves the victim off the protected device" },
  // Attachments
  double_extension:     { family: "Attachments", label: "Double or misleading file extension" },
  risky_attachment:     { family: "Attachments", label: "Risky file type (HTML, ISO, LNK, macro, script, archive)" },
  password_archive:     { family: "Attachments", label: "Password-protected archive (evades scanning)" },
  malicious_hash:       { family: "Attachments", label: "Attachment hash known as malicious" },
  // Web page
  cert_issue:           { family: "Web page", label: "Certificate problem (mismatch, very new, free cert on a brand page)" },
  form_offsite:         { family: "Web page", label: "Form sends data to a different domain" },
  fake_browser_ui:      { family: "Web page", label: "Fake browser window or pop-up drawn inside the page" },
  prefilled_victim:     { family: "Web page", label: "Victim's email already filled in (tracked link)" },
  aitm_proxy:           { family: "Web page", label: "Page relays the real sign-in through the attacker (adversary-in-the-middle)" },
  // Context
  unexpected_thread:    { family: "Context", label: "Hijacked or unexpected reply in an old thread" },
  odd_timing:           { family: "Context", label: "Sent at an odd time or from an odd location" },
  mass_recipients:      { family: "Context", label: "Many hidden recipients" },
} as const;
export type IndicatorType = keyof typeof INDICATOR_TYPES;

/** Response actions the analyst may choose after the verdict. */
export const RESPONSE_ACTIONS = {
  purge_mailboxes:   "Purge the message from all mailboxes",
  block_sender:      "Block the sender address or domain at the mail gateway",
  block_url:         "Block the URL / domain at the web proxy",
  block_hash:        "Block the attachment hash on endpoints",
  reset_credentials: "Reset the user's password and revoke sessions",
  check_clicks:      "Search proxy and mail logs for who else clicked or replied",
  isolate_host:      "Isolate the host that opened the attachment",
  notify_user:       "Tell the reporting user the result",
  report_brand:      "Report the abuse to the impersonated brand / hosting provider",
  verify_out_of_band:"Verify the request with the sender by a known phone number",
  release_message:   "Release the message to the user (no action needed)",
  mark_spam:         "Move to junk and tune the spam filter",
} as const;
export type ResponseAction = keyof typeof RESPONSE_ACTIONS;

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
   * overrides the word, for look-alikes ("Netfflix", "Fackebook"). `size` in px of the word.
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
  | { t: "form"; spot: string; action: string; fields: { label: string; type: "text" | "email" | "password"; value?: string; spot?: string }[]; submit: string }
  /**
   * A window drawn INSIDE the page (browser-in-the-browser). `url` is the address the fake
   * title bar shows, `secure` the padlock it draws. The page renders it as a floating window;
   * the real address bar of the artifact stays the page URL. Added 2026-12-08 for BITB cases.
   */
  | { t: "popup"; spot: string; title: string; url: string; urlSpot: string; secure: boolean; body: Block[] };

/** Brands whose wordmark we can draw (see components/phishing/Brandmark.tsx). */
export type BrandId =
  | "netflix" | "google" | "gmail" | "facebook" | "instagram" | "whatsapp" | "microsoft" | "outlook"
  | "amazon" | "paypal" | "apple" | "dhl" | "fedex" | "ups" | "linkedin" | "docusign" | "dropbox"
  | "zoom" | "spotify" | "coinbase" | "chase" | "irs" | "usps" | "royalmail" | "booking" | "airbnb" | "x" | "generic";

/** How the message body is painted (a brand's own e-mail template). */
export interface MailTheme {
  page: string;        // background around the message card
  card: string;        // message card background
  text: string;        // body text colour
  muted: string;       // footer / small text colour
  link: string;        // link colour
  font?: "sans" | "google" | "apple" | "serif" | "system";
  width?: number;      // card width in px (default 600)
  border?: boolean;    // a thin border around the card (Google style)
  headerBar?: string;  // a coloured bar across the top of the card (Facebook, DHL)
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
  domain: string;
  registered?: string;               // ISO date, "unknown" if privacy-masked registry
  registrar?: string;
  registrant?: string;               // "REDACTED FOR PRIVACY" etc.
  nameServers?: string[];
  mx?: string[];
  spf?: string;                      // TXT record
  dmarc?: string;                    // _dmarc TXT
  a?: string[];
  asn?: string;                      // "AS14061 (hosting provider)"
  /** Reputation from several intel engines. Our own neutral engine names. */
  reputation: { engine: string; verdict: "malicious" | "suspicious" | "clean" | "unrated"; note?: string }[];
  categories?: string[];
  firstSeen?: string;
  cert?: { issuer: string; subject: string; san: string[]; notBefore: string; notAfter: string; ctFirstSeen?: string };
  /** DKIM public keys published at <selector>._domainkey.<domain>. Missing selector = no key. */
  dkim?: { selector: string; record: string }[];
}
export interface IpIntel {
  ip: string;
  asn: string;
  country: string;
  rdns?: string;
  reputation: { engine: string; verdict: "malicious" | "suspicious" | "clean" | "unrated"; note?: string }[];
}

export interface PhishTools {
  urls: UrlIntel[];
  domains: DomainIntel[];
  ips?: IpIntel[];
  /** Web proxy log rows for the reporting user around the click (cloaking cases need them). */
  proxyLogs?: { time: string; user: string; method: string; url: string; status: number; bytes?: number; userAgent?: string; category?: string }[];
  /** Mailbox search: how many users got the same message (for scoping). */
  messageTrace?: { recipients: number; delivered: number; clicked?: number; replied?: number; note?: string };
}

// ─── The case ──────────────────────────────────────────────────────────────────

export interface PhishCase {
  id: string;                         // url slug, kebab-case
  title: string;                      // neutral title, never "Fake invoice" (no answer words)
  channel: Channel;
  level: Level;
  /** Company the analyst works for (from the platform worlds). */
  company: string;
  /** The ticket text the analyst opens with. Neutral; never hints at the verdict. */
  brief: string;
  artifact: Artifact;
  tools: PhishTools;
  /** Learning topics this case practises (shown after grading, not before). */
  skills: string[];
}

export interface KeyIndicator {
  /** Spot ids that count for this indicator (any one of them is a hit). */
  spots: string[];
  type: IndicatorType;
  /** Required = must be found for full marks. Bonus = extra credit, never a penalty. */
  weight: "required" | "bonus";
  /** What it is and why it matters, shown in the debrief. Practitioner voice. */
  explain: string;
  /** Which tool proves it (shown in the debrief). */
  proof?: string;
}

/**
 * Authentication worksheet answers (email cases). The analyst derives each value from the raw
 * headers and the DNS tool; there is no Authentication-Results line to copy from.
 */
export interface AuthKey {
  sendingIp: string;                 // the IP in the Received hop where the mail entered our gateway
  envelopeDomain: string;            // Return-Path domain (SPF is checked against it)
  fromDomain: string;                // header From domain (what DMARC protects)
  dkimDomain: string;                // DKIM-Signature d=, or "none" when there is no signature
  spfAuthorizes: boolean;            // does the envelope domain's SPF record authorise sendingIp?
  dkimValid: boolean;                // does a published key exist for s=/d= and does the signature verify (stated by the case)?
  spfAligned: boolean;               // envelope domain aligned (relaxed) with From domain
  dkimAligned: boolean;              // d= aligned (relaxed) with From domain
  dmarcPolicy: "none" | "quarantine" | "reject" | "no record";
  /** DMARC passes when (SPF passes AND aligned) OR (DKIM passes AND aligned). */
  dmarcPass: boolean;
  /** One line per field for the debrief: where the value comes from. */
  explain: string;
}

export interface PhishKey {
  id: string;
  verdict: Verdict;
  /** One paragraph: what this really is, how the attack works, what gives it away. */
  summary: string;
  indicators: KeyIndicator[];
  /** Spots that look suspicious but are fine (the trap list). Flagging one costs a little. */
  decoys?: { spot: string; explain: string }[];
  actions: { required: ResponseAction[]; wrong: ResponseAction[] };
  /** Email cases: the authentication worksheet answers. */
  auth?: AuthKey;
  /** The real-world pattern this case is modelled on (campaign family, public report). */
  reference: string;
}

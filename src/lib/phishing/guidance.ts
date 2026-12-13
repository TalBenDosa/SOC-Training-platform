/**
 * Guidance that fades by level (R3, Tal 2026-12-11; one more step after playtest round 3):
 *  - beginner: the glossary, plain-language help (no RFC numbers, no reason codes) and a short
 *    action list in groups;
 *  - intermediate: the glossary, lighter help (one plain sentence per field) and a longer grouped
 *    action list;
 *  - advanced: short technical help, every action;
 *  - expert: no help (field names only).
 * The verdict definitions are shown at every level: they define the answer, they do not help find it.
 */
import type { Channel, Level, ResponseAction, Verdict } from "./types";
import { actionOffered } from "./types";

export type Guidance = "full" | "medium" | "short" | "none";
export const guidanceAt = (level: Level): Guidance =>
  level === "beginner" ? "full" : level === "intermediate" ? "medium" : level === "advanced" ? "short" : "none";
/** Beginner and intermediate: plain-language help and the glossary. */
export const plainHelp = (g: Guidance): boolean => g === "full" || g === "medium";

export const VERDICT_DEFS: Record<Verdict, { label: string; def: string }> = {
  malicious: { label: "Malicious", def: "Someone tries to steal, defraud or harm: credentials, money, data or a foothold on a device." },
  spam: { label: "Spam", def: "A real sender, sending in bulk, that the user never agreed to. No attempt to steal or harm." },
  legitimate: { label: "Legitimate", def: "A real sender the user deals with, sending what it says it is. No attempt to steal or harm." },
};

export type ActionGroup = "Contain" | "Check" | "Clean up" | "Close and tell";
/** The beginner action list, grouped. Every required action of a beginner key is in it (the gate checks). */
export const BEGINNER_ACTIONS: { group: ActionGroup; actions: ResponseAction[] }[] = [
  { group: "Contain", actions: ["block_sender", "block_url", "block_number_mdm", "reset_credentials", "hold_payment"] },
  { group: "Check", actions: ["check_clicks", "verify_out_of_band", "confirm_with_user"] },
  { group: "Clean up", actions: ["purge_mailboxes", "mark_spam", "report_junk_phone", "text_stop"] },
  { group: "Close and tell", actions: ["release_message", "notify_user", "contact_actor_user", "warn_impersonated", "notify_partner", "report_brand", "report_carrier", "user_guidance", "escalate_tier2"] },
];
/**
 * The intermediate list (R3 playtest): the beginner list plus the actions a Tier-1 meets next, still
 * grouped, still shorter than the full list advanced and expert get. The gate checks every action
 * an intermediate key requires is in it (G24).
 */
export const INTERMEDIATE_ACTIONS: { group: ActionGroup; actions: ResponseAction[] }[] = [
  { group: "Contain", actions: ["block_sender", "block_url", "block_ip", "block_number_mdm", "carrier_lock_line", "block_hash", "isolate_host", "reset_credentials", "review_mfa_methods", "hold_payment"] },
  { group: "Check", actions: ["check_clicks", "verify_out_of_band", "call_bank_known_number", "confirm_with_user"] },
  { group: "Clean up", actions: ["purge_mailboxes", "mark_spam", "report_junk_phone", "text_stop"] },
  { group: "Close and tell", actions: ["release_message", "deny_release_all", "notify_user", "contact_actor_user", "warn_impersonated", "warn_recipients", "notify_partner", "report_brand", "report_carrier", "user_guidance", "escalate_tier2"] },
];
const pick = (list: typeof BEGINNER_ACTIONS, ch: Channel) =>
  list.map(g => ({ group: g.group, actions: g.actions.filter(a => actionOffered(a, ch)) })).filter(g => g.actions.length);
export const beginnerActions = (ch: Channel) => pick(BEGINNER_ACTIONS, ch);
/** Grouped action list for a level, or null when the level gets the full flat list. */
export const groupedActions = (level: Level, ch: Channel) =>
  level === "beginner" ? pick(BEGINNER_ACTIONS, ch) : level === "intermediate" ? pick(INTERMEDIATE_ACTIONS, ch) : null;

/**
 * R5 playtest: beginners and intermediates read "no link, no attachment" as safe. Shown under the
 * verdict definitions at those levels for email cases. General advice, never about the case.
 */
export const NO_LINK_HINT = "No link or attachment does not mean safe. Check where a reply would go (Reply-To) and which server really sent it (the lowest Received lines and our gateway's stamp).";

/** R7 playtest (newcomer): which results block to read when ARC and Authentication-Results both appear (every level but expert). */
export const ARC_LINE = "ARC-Authentication-Results lines are copies: each mail system the message passed through, our own included, writes down the results it saw and seals them. To judge the message, read and mark our gateway's Authentication-Results line, not an ARC copy.";

/** Proxy reading in one line (R3 playtest), shown in every proxy tool at beginner and intermediate. */
export const PROXY_HELP = "GET = a page was opened. POST with sent bytes = data was typed and sent.";

/** What the authentication results mean for the verdict, in plain words (beginner and intermediate). */
export const AUTH_MEANING: string[] = [
  "Pass: the message really came from the domain in From. It does not prove that domain is honest: check who owns it next.",
  "Fail: the domain in From did not send it, or the message was changed on the way. Find out which before you decide.",
  "None: the domain publishes no DMARC rule, so nobody checked. It proves nothing either way.",
  // R6 playtest: one sentence on what passing checks can and cannot prove.
  "Passing checks prove only which domain sent it. An attacker's own new domain passes too, and so does a real company's or partner's mailbox that someone took over: after a pass, check who owns the domain and whether the message fits that sender.",
];

type Tab = "headers" | "proxy" | "signin" | "mailbox" | "trace" | "records" | "endpoint" | "message" | "domains" | "audit";
/**
 * Glossary of tokens learners meet in headers and logs. Shown at beginner and intermediate, in the
 * tool where the term appears and only when it appears there. Definitions are general and plain,
 * never about the case, with no RFC numbers or reason-code tables.
 */
/**
 * R6 playtest: advanced and expert see the glossary too. `deep` replaces `def` there when the plain
 * definition ends with advice that leans toward a verdict; it says only what the term is (gate G42).
 */
export const PHISH_GLOSSARY: { term: string; match: RegExp; tabs: Tab[]; def: string; deep?: string }[] = [
  { term: "Received", tabs: ["headers"], match: /^Received:/m, def: "One line per mail server hop. Each server adds its line on top, so read them bottom-up: the lowest is the first server, the top one is the last." },
  { term: "Return-Path", tabs: ["headers"], match: /^Return-Path:/m, def: "The envelope sender. Bounces go here, and SPF is checked against its domain." },
  { term: "DKIM-Signature", tabs: ["headers"], match: /^DKIM-Signature:/m, def: "A signature over the body and some headers. d= is the domain that signed. If the signature checks out, that domain really sent this exact message." },
  { term: "Authentication-Results", tabs: ["headers"], match: /^Authentication-Results:/m, def: "What a receiving server concluded about SPF, DKIM and DMARC. Only the one our own gateway adds next to our server's Received line counts; any other was written by someone else.", deep: "What a receiving server concluded about SPF, DKIM and DMARC. Every server on the way can add one; each names the server that wrote it." },
  { term: "Authentication-Results-Original", tabs: ["headers"], match: /^Authentication-Results-Original:/m, def: "Results the sender's own mail system wrote before the message left it, renamed by the receiving system so they cannot pass as its own. Written before the message was signed, so dkim=none is normal here. Only our gateway's Authentication-Results counts." },
  { term: "Received-SPF", tabs: ["headers"], match: /^Received-SPF:/m, def: "Our server's check: is the sending server allowed to send mail for the envelope domain?" },
  { term: "compauth", tabs: ["headers"], match: /compauth=/, def: "Microsoft's overall check of the From domain: pass or fail, with a reason number. Pass means it trusts that the From domain sent it." },
  { term: "dmarc=bestguesspass", tabs: ["headers"], match: /bestguesspass/, def: "The From domain has no DMARC record. Microsoft guesses it would have passed if it had one. Treat it as no DMARC." },
  { term: "ARC", tabs: ["headers"], match: /^ARC-(Seal|Message-Signature|Authentication-Results):/m, def: "A set of three headers in which a mail system writes down the authentication results it saw (ARC-Authentication-Results) and seals them. Mailing lists and forwarders add one so later servers can trust results their change broke; large receivers such as Google and Microsoft also add one when mail arrives. i= numbers the sets: 1 is the first system that sealed." },
  { term: "BCL", tabs: ["headers"], match: /BCL:\d/, def: "Bulk complaint level, 0 to 9 (Microsoft). 0 means not bulk mail; 1 to 3 a bulk sender with few complaints; 4 to 7 a mixed bulk sender; 8 and 9 a sender that draws many complaints." },
  { term: "SCL", tabs: ["headers"], match: /SCL:-?\d/, def: "Spam confidence level (Microsoft): -1 skipped filtering, 0 and 1 not spam, 5 and 6 spam, 9 high-confidence spam." },
  { term: "SFV", tabs: ["headers"], match: /SFV:[A-Z]+/, def: "Spam filter verdict (Microsoft): NSPM not spam, SPM spam, BLK a blocked sender, SFE a safe sender, SKN or SKA filtering skipped by a rule or policy, SKQ released from quarantine." },
  { term: "CAT", tabs: ["headers"], match: /CAT:[A-Z]+/, def: "Which protection acted (Microsoft): NONE none, BULK bulk, SPM spam, PHSH phishing, SPOOF spoofing, MALW malware, and impersonation checks.", deep: "Which protection acted (Microsoft): NONE, BULK (bulk), SPM (spam), PHSH, SPOOF, MALW (malware), or one of the impersonation checks." },
  { term: "CIP", tabs: ["headers"], match: /CIP:\d/, def: "Connecting IP: the address of the server that handed the message to our mail system." },
  { term: "SA|SL", tabs: ["headers"], match: /SA\|SL/, def: "Safe Attachments scanned the message (SA) and Safe Links covers its links (SL)." },
  { term: "BIMI / brand icon", tabs: ["headers"], match: /^BIMI-/m, def: "A brand logo a mail client may show next to a message that passed DMARC." },
  { term: "List-Unsubscribe", tabs: ["headers"], match: /^List-Unsubscribe:/m, def: "A header bulk senders add so a mail client can offer one-click unsubscribe. Common in marketing mail, never proof of consent." },
  { term: "Precedence: bulk", tabs: ["headers"], match: /^Precedence:\s*bulk/im, def: "A header bulk mailers set so auto-replies stay quiet." },
  { term: "Message-ID", tabs: ["headers"], match: /^Message-ID:/im, def: "A unique id the sending software writes. Its right side usually names the host or service that created the message." },
  { term: "X-Mailer / User-Agent", tabs: ["headers"], match: /^(X-Mailer|User-Agent):/im, def: "The software that composed the message, as it names itself. Easy to forge, but a mismatch with the sender's usual software is worth noting." },
  { term: "Device code sign-in", tabs: ["signin", "records"], match: /device ?code|DEVICE_AUTH|device_auth/i, def: "A sign-in for devices without a keyboard: the device shows a code, the user types it on another device, and the device gets the session." },
  { term: "GET and POST", tabs: ["proxy"], match: /"(GET|POST)"/, def: "GET rows are pages and files the browser fetched. POST rows are form submissions; the sent bytes show whether data left the browser." },
  { term: "CONNECT", tabs: ["proxy"], match: /"CONNECT"/, def: "An app opened an encrypted tunnel through the proxy. The proxy sees only the host and the byte counts, not the pages or the data." },
  { term: "AD FS 1200 / 1203", tabs: ["signin"], match: /\b120[03]\b/, def: "AD FS audit events: 1200 a token was issued after a successful sign-in, 1203 a sign-in failed on the password." },
  // R4 playtest wave B: the beginner SMS terms ("message" = the text thread itself) and two tool words.
  { term: "Short code", tabs: ["message"], match: /"sender":"\d{4,6}"/, def: "A 4 to 6 digit number a company rents to send bulk texts in one country. Each one is registered to a single company, so a real brand's own short code is a good sign; scams usually come from an ordinary mobile number or a new sender name.", deep: "A 4 to 6 digit number a company rents to send bulk texts in one country. Each one is registered to a single company." },
  { term: "Sender ID (a name instead of a number)", tabs: ["message"], match: /"sender":"[A-Za-z][A-Za-z0-9 ]{2,10}"/, def: "A name shown in place of a number. The sending service lets the sender type any name, so the name alone proves nothing: a forged one can even land in the real company's thread.", deep: "A name shown in place of a number. The sending service lets the sender type the name." },
  { term: "Shortened link", tabs: ["message"], match: /https?:\/\/[a-z0-9-]{2,12}\.(?:cc|ly|gl|to|link|post|me)\/(?:[a-z]\/)?[A-Za-z0-9]{4,8}\b/, def: "A short address that forwards to a longer one, so you cannot see where it ends. Brands use their own short domains too; open it in the URLs tool to see the whole chain before you judge it.", deep: "A short address that forwards to a longer one; the URLs tool shows the whole chain." },
  { term: "Reply Y / reply STOP", tabs: ["message"], match: /\breply\s+["'\u2018\u201c]?(?:Y|YES|STOP)\b/i, def: "A request to text a word back. STOP to a real company's short code ends its marketing. A reply to an unknown sender tells it the number is live, and on many phones a reply also switches on links the phone had kept inactive." },
  { term: "User agent", tabs: ["proxy", "signin"], match: /userAgent/, def: "The browser and system that made the request, as the browser names itself (for example Chrome on Windows). A different one suddenly appearing in the same session can mean someone else is using it.", deep: "The browser and system that made the request, as the browser names itself (for example Chrome on Windows)." },
  { term: "Registrant (owner)", tabs: ["domains"], match: /"registrant"/, def: "Who registered the domain. Many owners hide it behind a privacy service; that is common and proves nothing. A named company that matches the claimed sender is a good sign; a stranger's name is not.", deep: "Who registered the domain. Many owners hide it behind a privacy service." },
  // R4 playtest wave C: audit and server log terms.
  { term: "MailItemsAccessed (Bind / Sync)", tabs: ["audit"], match: /MailItemsAccessed/, def: "A mailbox audit record for mail that was opened or downloaded. MailAccessType Bind: single messages were opened, each listed by its InternetMessageId and grouped per two minutes. Sync: a desktop Outlook downloaded a whole folder, so the record names the folder, not the messages." },
  { term: "AADSessionId / SessionId", tabs: ["audit"], match: /AADSessionId/, def: "AppAccessContext.AADSessionId is the sign-in session the mailbox access ran in; it matches the Session ID of the identity provider's sign-in log. SessionId is the mailbox's own session. Different sessions on one mailbox are different clients, and a session can be followed from the sign-in to what it did." },
  { term: "GetRoleCredentials", tabs: ["audit"], match: /GetRoleCredentials/, def: "The AWS access portal handing out temporary keys for one role in one account. The keys then act as an AssumedRole session named after the user; its creationDate is the moment they were issued." },
  { term: "GetSecretValue", tabs: ["audit"], match: /GetSecretValue/, def: "An AWS Secrets Manager call that returns a stored secret (a key, a password, a token). The audit record names the secret, never its value. Listing secrets only names them; reading one is the call that matters.", deep: "An AWS Secrets Manager call that returns a stored secret (a key, a password, a token). The audit record names the secret, never its value." },
  { term: "GitHub audit actions", tabs: ["audit"], match: /\b(?:business\.sso_response|repo\.download_zip|git\.clone)\b/, def: "business.sso_response: a single sign-on response for a member signing in to the enterprise. repo.download_zip: a source archive of a repository was downloaded. git.clone: a repository was cloned. actor is the GitHub account, actor_ip its address." },
  { term: "imap-login and Logged out (Dovecot)", tabs: ["audit"], match: /imap-login: Login/, def: "Dovecot writes one line per IMAP sign-in: user= the account, method= how it proved itself (XOAUTH2 means a token), rip= the client's address. The Logged out line of the same session counts what it did: body_count messages fetched, body_bytes their size, deleted and expunged the messages removed." },
  { term: "sasl_username (Postfix)", tabs: ["audit"], match: /sasl_username=/, def: "Postfix writes it when a client signs in to send mail. It is the account the mail is sent as; client= is the machine that sent it. An account that sends nothing has no such line." },
  { term: "BrowserCore.exe", tabs: ["endpoint"], match: /BrowserCore\.exe/i, def: "A Windows helper that gives the browser a sign-in cookie made from the device's Primary Refresh Token, so the user reaches Microsoft sites without a prompt. A browser normally starts it; anything else starting it is asking for that cookie.", deep: "A Windows helper that gives the browser a sign-in cookie made from the device's Primary Refresh Token, so the user reaches Microsoft sites without a prompt." },
  { term: "primaryRefreshToken", tabs: ["signin"], match: /primaryRefreshToken/, def: "The sign-in came from a Primary Refresh Token, the long-lived token a Windows or Entra-joined device gets at logon. It carries the device's identity and the MFA the user did, so such sign-ins usually pass device and MFA rules." },
  { term: "wsignin1.0", tabs: ["proxy", "signin"], match: /wsignin1\.0/, def: "The address a company sign-in page (AD FS) uses when it signs you in to another app." },
];

/**
 * Onboarding by level (ONBOARDING-SPEC C1 and B6, Tal 2026-12-12). Interface cues (the flow bar, the
 * hover tag, the empty state, "Show clickable parts") stay at every level because they describe the
 * page, not the case. Only the automatic help fades:
 *  - "auto": the tour starts on the first visit on this device (beginner, intermediate);
 *  - "offer": a one-time chip offers it (advanced);
 *  - "button": only the How it works menu starts it (expert).
 */
export type TourPolicy = "auto" | "offer" | "button";
export const tourPolicy = (level: Level): TourPolicy =>
  level === "beginner" || level === "intermediate" ? "auto" : level === "advanced" ? "offer" : "button";
/** The first-visit sweep over the clickable parts runs at beginner and intermediate only. */
export const autoSweep = (level: Level): boolean => level === "beginner" || level === "intermediate";

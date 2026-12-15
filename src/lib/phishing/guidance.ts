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
import type { Channel, Level, PhishCase, ResponseAction, Verdict } from "./types";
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
  { group: "Contain", actions: ["block_sender", "block_url", "block_number_mdm", "reset_credentials", "reset_outside_account", "hold_payment", "fix_mail_filter_gap"] },
  { group: "Check", actions: ["check_clicks", "verify_out_of_band", "confirm_with_user"] },
  { group: "Clean up", actions: ["purge_mailboxes", "mark_spam", "report_junk_phone", "text_stop"] },
  { group: "Close and tell", actions: ["release_message", "notify_user", "genuine_go_ahead", "contact_actor_user", "warn_impersonated", "notify_partner", "report_brand", "report_carrier", "user_guidance", "escalate_tier2"] },
];
/**
 * The intermediate list (R3 playtest): the beginner list plus the actions a Tier-1 meets next, still
 * grouped, still shorter than the full list advanced and expert get. The gate checks every action
 * an intermediate key requires is in it (G24).
 */
export const INTERMEDIATE_ACTIONS: { group: ActionGroup; actions: ResponseAction[] }[] = [
  { group: "Contain", actions: ["block_sender", "block_url", "block_ip", "block_number_mdm", "carrier_lock_line", "block_hash", "isolate_host", "quarantine_file", "reset_credentials", "reset_outside_account", "review_mfa_methods", "harden_sign_in", "hold_payment", "bank_secure_line", "fix_mail_filter_gap"] },
  { group: "Check", actions: ["check_clicks", "verify_out_of_band", "call_bank_known_number", "confirm_with_user"] },
  { group: "Clean up", actions: ["purge_mailboxes", "mark_spam", "report_junk_phone", "text_stop"] },
  { group: "Close and tell", actions: ["release_message", "deny_release_all", "notify_user", "genuine_go_ahead", "contact_actor_user", "warn_impersonated", "warn_recipients", "notify_partner", "report_brand", "report_carrier", "user_guidance", "close_tune_detection", "escalate_tier2"] },
];
/**
 * Learner report (2026-12-15: "too many options, too many questions, focus it"): the Decide panel lists only
 * the actions that fit the verdict the learner chose. It follows the learner's own choice, never the key, so it
 * gives nothing away. BENIGN_ONLY are answers to a message that is not an attack (hidden after Malicious);
 * NOT_ATTACK is the whole list after Spam or Legitimate, with a few look-alikes kept so it is still a choice.
 * Gate (verdictActions.test.ts): every action any key requires fits that key's verdict.
 */
export const BENIGN_ONLY_ACTIONS: readonly ResponseAction[] = ["release_message", "mark_spam", "text_stop", "genuine_go_ahead", "approve_bank_check", "confirm_payment_bank", "close_tune_detection"];
export const NOT_ATTACK_ACTIONS: readonly ResponseAction[] = [...BENIGN_ONLY_ACTIONS, "notify_user", "confirm_with_user", "verify_out_of_band", "call_bank_known_number", "user_guidance", "report_junk_phone", "block_sender", "escalate_tier2"];
export const actionFitsVerdict = (a: ResponseAction, v: Verdict): boolean =>
  v === "malicious" ? !BENIGN_ONLY_ACTIONS.includes(a) : NOT_ATTACK_ACTIONS.includes(a);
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

/**
 * Wave R (R11 newcomer: "I did not know which mx.google.com line was ours"): at beginner the Headers tool hides the
 * ARC set (ARC-Seal, ARC-Message-Signature, ARC-Authentication-Results, with their folded lines) and says so.
 */
// Wave S (R12 newcomer): the first lines of the Headers tool at beginner. Where to start, and the one pairing that confuses.
export const BEGINNER_HEADERS_LINES: string[] = [
  "Read our gateway's dmarc= line first. It sits in our own Authentication-Results stamp: dmarc=pass means the domain in From really sent the message; dmarc=fail means neither SPF nor DKIM proved that.",
  "dmarc=fail can sit next to p=none (or policy=none): the domain's owner asked receivers only to report failures, not to block them, so the message was delivered anyway. The failure is still a failure.",
];
export const BEGINNER_ARC_NOTE = "ARC lines are hidden at this level. They are copies of the results that mail systems on the way wrote down; to judge the message, read our gateway's Authentication-Results line.";
export function stripArcHeaders(raw: string): { text: string; hidden: number } {
  const out: string[] = [];
  let skip = false, hidden = 0, body = false;
  for (const line of raw.split("\n")) {
    if (body) { out.push(line); continue; }
    if (line === "") { body = true; skip = false; out.push(line); continue; }
    if (/^[ \t]/.test(line)) { if (skip) hidden++; else out.push(line); continue; }
    skip = /^ARC-(Seal|Message-Signature|Authentication-Results):/i.test(line);
    if (skip) hidden++; else out.push(line);
  }
  return { text: out.join("\n"), hidden };
}

/** Proxy reading in one line (R3 playtest), shown in every proxy tool at beginner and intermediate. */
// Wave O (R9 newcomer): a POST is not a finding by itself; whose and to where decides.
export const PROXY_HELP = "GET = a page was opened. POST with sent bytes = data was typed and sent. Then check who sent it and to which host: IT signing in to a real portal is a POST too.";

/** What the authentication results mean for the verdict, in plain words (beginner and intermediate). */
export const AUTH_MEANING: string[] = [
  "Pass: the message really came from the domain in From. It does not prove that domain is honest: check who owns it next.",
  "Fail: the domain in From did not send it, or the message was changed on the way. Find out which before you decide.",
  "None: the domain publishes no DMARC rule, so nobody checked. It says nothing either way.",
  // R6 playtest: one sentence on what passing checks can and cannot prove.
  "Passing checks prove only which domain sent it. A domain registered last week passes too, and so does a real company's or partner's mailbox used by someone other than its owner: after a pass, check who owns the domain and whether the message fits that sender.",
  // Wave O (R9 newcomer): the filter's own words are not a verdict either.
  "compauth=pass, SCL 0 or 1 and SFV:NSPM (not spam) mean the filter found nothing to stop. They do not mean the message is safe: any message from a domain that set up its own records gets them too.",
];

export type GlossaryTab = "headers" | "proxy" | "signin" | "mailbox" | "trace" | "records" | "endpoint" | "message" | "domains" | "audit" | "urls";
type Tab = GlossaryTab;
/**
 * Glossary of tokens learners meet in headers and logs. Shown at beginner and intermediate, in the
 * tool where the term appears and only when it appears there. Definitions are general and plain,
 * never about the case, with no RFC numbers or reason-code tables.
 */
/**
 * R6 playtest: advanced and expert see the glossary too. `deep` replaces `def` there when the plain
 * definition ends with advice that leans toward a verdict; it says only what the term is (gate G42).
 */
// Wave O (R9 newcomer): `notAt` hides a term at a level where it only gets in the way (the ARC set at beginner).
export const PHISH_GLOSSARY: { term: string; match: RegExp; tabs: Tab[]; def: string; deep?: string; notAt?: Level[] }[] = [
  { term: "Received", tabs: ["headers"], match: /^Received:/m, def: "One line per mail server hop. Each server adds its line on top, so read them bottom-up: the lowest is the first server, the top one is the last." },
  { term: "Return-Path", tabs: ["headers"], match: /^Return-Path:/m, def: "The envelope sender. Think of a letter: Return-Path is the return address on the envelope (bounces go back there, and SPF checks its domain); From is the letterhead the reader sees. The two often differ when a company sends through a mailing service. What matters is whether both belong to the same organisation.", deep: "The envelope sender. Bounces go here, and SPF is checked against its domain." },
  { term: "DKIM-Signature", tabs: ["headers"], match: /^DKIM-Signature:/m, def: "A signature over the body and some headers. d= is the domain that signed. If the signature checks out, that domain really sent this exact message." },
  { term: "Authentication-Results", tabs: ["headers"], match: /^Authentication-Results:/m, def: "What a receiving server concluded about SPF, DKIM and DMARC. Only the one our own gateway adds next to our server's Received line counts; any other was written by someone else.", deep: "What a receiving server concluded about SPF, DKIM and DMARC. Every server on the way can add one; each names the server that wrote it." },
  { term: "Authentication-Results-Original", tabs: ["headers"], match: /^Authentication-Results-Original:/m, def: "Results the sender's own mail system wrote before the message left it, renamed by the receiving system so they cannot pass as its own. Written before the message was signed, so dkim=none is normal here. Only our gateway's Authentication-Results counts." },
  { term: "Received-SPF", tabs: ["headers"], match: /^Received-SPF:/m, def: "Our server's check: is the sending server allowed to send mail for the envelope domain?" },
  { term: "compauth", tabs: ["headers"], match: /compauth=/, def: "Microsoft's overall check of the From domain: pass or fail, with a reason number. The number is Microsoft's own code (1xx is a pass, 0xx a fail); you do not need to read it. Pass means it trusts that the From domain sent it; it does not mean the message is safe, because any domain that set up its own records passes, a newly registered one included.", deep: "Microsoft's overall check of the From domain: pass, fail, softpass or none, with a reason number. Pass means it accepts that the From domain sent it." },
  { term: "dmarc=bestguesspass", tabs: ["headers"], match: /bestguesspass/, def: "The From domain has no DMARC record. Microsoft guesses it would have passed if it had one. Treat it as no DMARC." },
  { term: "ARC", tabs: ["headers"], notAt: ["beginner"], match: /^ARC-(Seal|Message-Signature|Authentication-Results):/m, def: "A set of three headers in which a mail system writes down the authentication results it saw (ARC-Authentication-Results) and seals them. Mailing lists and forwarders add one so later servers can trust results their change broke; large receivers such as Google and Microsoft also add one when mail arrives. i= numbers the sets: 1 is the first system that sealed. cv= in ARC-Seal is the chain check that sealer made: none on the first set, pass or fail on each later one." },
  // Wave R (R11 newcomer): a company on Google Workspace or Exchange Online sends its own staff mail through the provider.
  { term: "Google mail servers (gmail.com, google.com)", tabs: ["headers"], match: /mail\.gmail\.com|\.google\.com\b/i, def: "Servers of Google's mail service. A company on Google Workspace sends and receives its own staff mail through them, so mail.gmail.com in a Message-ID, a mail-...google.com hop or a Google IP address is normal for that company's mail. A personal gmail.com address uses the same servers, so these lines alone do not tell you who sent it: read the From domain and our gateway's stamp.", deep: "Servers of Google's mail service, used both by companies on Google Workspace and by personal gmail.com accounts." },
  { term: "Microsoft mail servers (outlook.com)", tabs: ["headers"], match: /\.outlook\.com\b/i, def: "Servers of Microsoft's mail service (Exchange Online). A company on Exchange Online sends and receives its own staff mail through them, so protection.outlook.com or prod.outlook.com hops are normal for that company's mail. Personal outlook.com addresses and every other Exchange Online customer use the same servers, so these lines alone do not tell you who sent it: read the From domain and our gateway's stamp.", deep: "Servers of Microsoft's mail service, used by every Exchange Online customer and by personal outlook.com accounts." },
  { term: "BCL", tabs: ["headers"], match: /BCL:\d/, def: "Bulk complaint level, 0 to 9 (Microsoft). 0 means not bulk mail; 1 to 3 a bulk sender with few complaints; 4 to 7 a mixed bulk sender; 8 and 9 a sender that draws many complaints." },
  { term: "SCL", tabs: ["headers"], match: /SCL:-?\d/, def: "Spam confidence level (Microsoft): -1 skipped filtering, 0 and 1 not spam, 5 and 6 spam, 9 high-confidence spam. Not spam means the filter did not see bulk junk; it does not mean the message is safe.", deep: "Spam confidence level (Microsoft): -1 skipped filtering, 0 and 1 not spam, 5 and 6 spam, 9 high-confidence spam." },
  { term: "SFV", tabs: ["headers"], match: /SFV:[A-Z]+/, def: "Spam filter verdict (Microsoft): NSPM not spam, SPM spam, BLK a blocked sender, SFE a safe sender, SKN or SKA filtering skipped by a rule or policy, SKQ released from quarantine." },
  { term: "CAT", tabs: ["headers"], match: /CAT:[A-Z]+/, def: "Which protection acted (Microsoft). NONE: no protection acted. BULK and SPM: the bulk and spam filters. PHSH, SPOOF, MALW, UIMP, DIMP and GIMP: the protection policy of that name." },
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
  { term: "Short code", tabs: ["message"], match: /"sender":"\d{4,6}"/, def: "A 4 to 6 digit number a company rents to send bulk texts in one country. Each one is registered to a single company; the company's own help pages or records say which short codes and sender names it texts from." },
  { term: "Sender ID (a name instead of a number)", tabs: ["message"], match: /"sender":"[A-Za-z][A-Za-z0-9 ]{2,10}"/, def: "A name shown in place of a number. The sending service lets the sender type the name, and the phone files every text with that name in one thread, whoever sent it. What the text says and where its link goes have to be checked on their own.", deep: "A name shown in place of a number. The sending service lets the sender type the name; the phone threads texts by that name." },
  { term: "Shortened link", tabs: ["message"], match: /https?:\/\/[a-z0-9-]{2,12}\.(?:cc|ly|gl|to|link|post|me)\/(?:[a-z]\/)?[A-Za-z0-9]{4,8}\b/, def: "A short address that forwards to a longer one, so you cannot see where it ends. Brands use their own short domains too; open it in the URLs tool to see the whole chain before you judge it.", deep: "A short address that forwards to a longer one; the URLs tool shows the whole chain." },
  // R8 playtest: neutral wording; the old line ("a reply to an unknown sender tells it the number is live") leaned against a genuine bank check.
  { term: "Reply Y / reply STOP", tabs: ["message"], match: /\breply\s+["'\u2018\u201c]?(?:Y|YES|STOP)\b/i, def: "A request to answer with one word. Banks use it to confirm (Y) or refuse (N) a payment they are checking, and companies use STOP to end marketing texts. The reply goes to whoever sent that text, under the sender name or number shown." },
  // Wave O (R9 newcomer): the two words the wallet case turns on.
  { term: "okhttp", tabs: ["proxy"], match: /okhttp\//i, def: "A library many Android apps use to talk to their own servers. okhttp/4.12.0 as the user agent means an app on an Android phone made the connection, not a web browser." },
  { term: "Device management record (MDM)", tabs: ["records"], match: /Intune|device management|managed store/i, def: "The record IT keeps for each company phone or laptop it manages: who it belongs to, when it was set up, its model and system, the apps IT installed from the managed store, and whether it meets the company rules (Compliant). It shows what is on the device, not what the person did in each app." },
  { term: "User agent", tabs: ["proxy", "signin", "urls"], match: /userAgent|user agent/i, def: "The browser and system that made the request, as the browser names itself (for example Chrome on Windows). A different one suddenly appearing in the same session can mean someone else is using it.", deep: "The browser and system that made the request, as the browser names itself (for example Chrome on Windows)." },
  { term: "Registrant (owner)", tabs: ["domains"], match: /"registrant"/, def: "Who registered the domain. Many owners hide it behind a privacy service, which is common. Compare it with the owner of the brand's known domains: the same company name, registrar and name servers, or not.", deep: "Who registered the domain. Many owners hide it behind a privacy service." },
  // R4 playtest wave C: audit and server log terms.
  { term: "MailItemsAccessed (Bind / Sync)", tabs: ["audit"], match: /MailItemsAccessed/, def: "A mailbox audit record for mail that was opened or downloaded. MailAccessType Bind: single messages were opened, each listed by its InternetMessageId and grouped per two minutes. Sync: a desktop Outlook downloaded a whole folder, so the record names the folder, not the messages." },
  { term: "AADSessionId / SessionId", tabs: ["audit"], match: /AADSessionId/, def: "AppAccessContext.AADSessionId is the sign-in session the mailbox access ran in; it matches the Session ID of the identity provider's sign-in log. SessionId is the mailbox's own session. Different sessions on one mailbox are different clients, and a session can be followed from the sign-in to what it did." },
  { term: "GetRoleCredentials", tabs: ["audit"], match: /GetRoleCredentials/, def: "The AWS access portal handing out temporary keys for one role in one account. The keys then act as an AssumedRole session named after the user; its creationDate is the moment they were issued." },
  { term: "GetSecretValue", tabs: ["audit"], match: /GetSecretValue/, def: "An AWS Secrets Manager call that returns a stored secret (a key, a password, a token). The audit record names the secret, never its value. Listing secrets only names them; reading one is the call that matters.", deep: "An AWS Secrets Manager call that returns a stored secret (a key, a password, a token). The audit record names the secret, never its value." },
  { term: "GitHub audit actions", tabs: ["audit"], match: /\b(?:business\.sso_response|repo\.download_zip|git\.clone)\b/, def: "business.sso_response: a single sign-on response for a member signing in to the enterprise. repo.download_zip: a source archive of a repository was downloaded. git.clone: a repository was cloned. actor is the GitHub account, actor_ip its address." },
  { term: "imap-login and Logged out (Dovecot)", tabs: ["audit"], match: /imap-login: Login/, def: "Dovecot writes one line per IMAP sign-in: user= the account, method= how it proved itself (XOAUTH2 means a token), rip= the client's address. The Logged out line of the same session counts what it did: body_count messages fetched, body_bytes their size, deleted and expunged the messages removed." },
  { term: "sasl_username (Postfix)", tabs: ["audit"], match: /sasl_username=/, def: "Postfix writes it when a client signs in to send mail. It is the account the mail is sent as; client= is the machine that sent it. An account that sends nothing has no such line." },
  { term: "BrowserCore.exe", tabs: ["endpoint"], match: /BrowserCore\.exe/i, def: "A Windows helper that gives the browser a sign-in cookie made from the device's Primary Refresh Token, so the user reaches Microsoft sites without a prompt. A browser normally starts it; any other program that starts it receives that cookie.", deep: "A Windows helper that gives the browser a sign-in cookie made from the device's Primary Refresh Token, so the user reaches Microsoft sites without a prompt." },
  { term: "primaryRefreshToken", tabs: ["signin"], match: /primaryRefreshToken/, def: "The sign-in came from a Primary Refresh Token, the long-lived token a Windows or Entra-joined device gets at logon. It carries the device's identity and the MFA the user did, so such sign-ins usually pass device and MFA rules." },
  { term: "wsignin1.0", tabs: ["proxy", "signin"], match: /wsignin1\.0/, def: "The address a company sign-in page (AD FS) uses when it signs you in to another app." },
  // R8 playtest (wave M): the terms the advanced and expert cases turn on, and plain lines for record fields at intermediate.
  // Each says what the field or term is; none says what it means for a case (gate G42 on deep ?? def, G60 on the key's terms).
  // Wave Q (Tal 2026-12-14): header and URL terms the beginner and intermediate cases show without a word on them.
  { term: "AuthAs", tabs: ["headers"], match: /X-MS-Exchange-(?:Organization|CrossTenant)-AuthAs:/, def: "Exchange's note on how the sender reached our mail system. Anonymous: the message came in from the internet, like all outside mail. Internal: a user signed in to our own organisation sent it. Partner: a partner connector we set up delivered it." },
  { term: "X-Spamd-Bar / X-Spam-Level", tabs: ["headers"], match: /^X-Spam(?:d-Bar|-Level):/m, def: "The spam score our own filter (rspamd) gave the message, drawn as a bar: each + or * is about one point, each - a point the other way. A short bar means a low score; the filter delivers the message and the score says nothing about who sent it." },
  { term: "login_hint", tabs: ["urls", "proxy", "records"], match: /login_hint/, def: "A part of a sign-in address that fills in your email address for you. Any link can carry it, whoever made the link. On a sign-in page, the owner of the host decides; login_hint only fills in your address." },
  { term: "client_id", tabs: ["urls", "proxy", "signin"], match: /client_id=/, def: "In a sign-in address, the id of the app that asks to sign you in, as it is registered with the sign-in service. The sign-in service shows its own name for that app." },
  { term: "Relying party", tabs: ["signin", "records"], match: /relying party/i, def: "The app that trusts a sign-in service (here AD FS) to check who you are. The service signs you in and hands that app a token; the sign-in log names the relying party each token was for." },
  { term: "Reply-To", tabs: ["headers"], match: /^Reply-To:/im, def: "The address a reply goes to. Mail programs answer to it instead of the From address when it is set." },
  { term: "CNAME", tabs: ["domains", "records", "urls"], match: /\bCNAME\b|"cname"/, def: "A DNS record that makes a name an alias of another name. The lookup continues at the target, so whoever runs the target name runs the service behind the alias." },
  { term: "RunMRU", tabs: ["endpoint", "records", "audit"], match: /RunMRU/, def: "A registry key in the user's profile (Explorer\\RunMRU) that keeps what the user typed into the Windows Run box (Win+R), one value per command, newest first; each value ends in \\1." },
  // R9 (Tal 2026-12-14): the terms of a paste-and-run page and what follows it.
  { term: "Clipboard calls (navigator.clipboard, execCommand)", tabs: ["urls"], match: /navigator\.clipboard|execCommand/, def: "The calls a page's script uses to put text on the clipboard: navigator.clipboard.writeText, or the older document.execCommand(\"copy\"). Browsers allow them right after a click on the page, without asking the user." },
  { term: "mshta.exe", tabs: ["endpoint", "proxy", "records"], match: /mshta/i, def: "Microsoft HTML Application host. It runs .hta files (a web page with script) outside the browser, with the user's rights, and accepts a web address on its command line, which it fetches and runs." },
  { term: "Redirect parameter (u=, url=, next=)", tabs: ["proxy", "urls", "message"], match: /[?&](?:u|url|next|redirect|target|dest)=/, def: "A link to a site's redirect endpoint carries the next address as a parameter, often encoded (percent-encoding or base64). The site answers with a 302 whose Location is that address." },
  { term: "LDAP bind", tabs: ["signin", "records", "audit"], match: /LDAP bind|ldap_bind|LDAP simple bind/i, def: "An application checks a user's directory password by signing in to the directory over LDAP with it. The application receives the password itself, and the identity provider's sign-in policy (MFA, device rules) is not part of that check." },
  { term: "FIDO2 / WebAuthn", tabs: ["records", "urls", "signin"], match: /FIDO2|WebAuthn/i, def: "Sign-in with a security key or a device's built-in authenticator instead of a password. The browser signs a challenge that is bound to the site's own address.", deep: "Sign-in with a security key or a device's built-in authenticator. The browser signs a challenge bound to the site's address; no password is typed." },
  { term: "Code-signing Signer / IsTrusted", tabs: ["records", "endpoint"], match: /"Signer"|Signer:|IsTrusted/, def: "Signer: the company named in the file's code-signing certificate. IsTrusted: the certificate chain is valid and not revoked. A valid signature tells you who signed the file; whether that is the software's maker is a separate check.", deep: "Signer: the subject named in the file's code-signing certificate. IsTrusted: whether its certificate chain validates and is not revoked." },
  { term: "SmartScreen", tabs: ["endpoint", "records"], match: /SmartScreen/, def: "Microsoft Defender SmartScreen checks downloaded programs and sites against reputation. SmartScreenAppWarning: it warned when a downloaded program was started; the program runs only if the user then chooses to run it anyway, which leaves a process row." },
  // Wave S (R12 newcomer): the beginner line the vote case turns on, in general words.
  { term: "Code sent by text", tabs: ["records", "message", "urls"], match: /(?:registration|sign-in|verification|login) code (?:sent )?by SMS|we text a \d-digit|code (?:\w+ ){0,2}sent you|text(?:s|ed)? (?:you|me) a code/i, def: "A code a service texts you is a key to your account. Typing it in signs you in, approves a payment or registers the account on a new phone, on whatever device or page it is typed. The service sends one whenever someone asks for it from its app or site.", deep: "A one-time code a service sends by text to the number on an account. Entering it signs in, approves an action or registers the account on a new device, wherever it is entered." },
  { term: "eSIM, port-out and SIM change lock", tabs: ["records", "message", "urls"], match: /\bport-out\b|\beSIM\b|SIM (?:change|swap) (?:lock|request)|SIM swap/i, def: "eSIM: a SIM profile downloaded to the phone instead of a plastic card; moving a number to a new eSIM is done from the carrier account. Port-out: moving the number to another carrier. Port-out and SIM change locks are account settings that refuse both until the account holder turns them off. Whoever holds the number receives its calls and texts, sign-in codes included.", deep: "eSIM: a downloadable SIM profile. Port-out: moving a number to another carrier. Port-out and SIM change locks: carrier account settings that refuse those moves until they are turned off." },
  { term: "OAuth consent and scopes", tabs: ["audit", "records", "signin", "urls"], match: /Consent to application|offline_access|consentType|\bscopes?\b.*(?:Mail\.|Files\.|offline)/i, def: "An app asks a user (or an admin) for permissions called scopes, such as Mail.Read or offline_access. Once they are granted the app receives tokens and works with the user's data without the password; offline_access lets it keep renewing them." },
  { term: "Client IP (sign-in log)", tabs: ["signin"], match: /"clientIp"/, def: "The address the identity provider saw making the sign-in request. When another server makes the request on the user's behalf, the row shows that server's address, not the user's." },
  { term: "Number matching", tabs: ["signin", "records"], match: /number matching/i, def: "An authenticator push in which the user types into the app the number shown on the sign-in screen. Approving it needs that screen in front of you." },
  { term: "MFA satisfied by a token claim", tabs: ["signin"], match: /satisfied by claim in the token/i, def: "Entra did not ask for MFA again because the token presented already carried a completed MFA claim from earlier in the same session." },
  { term: "SAML ACS", tabs: ["proxy", "urls", "records"], match: /\/acs\b|AssertionConsumerService|Reply URL/i, def: "Assertion Consumer Service: the address at the application where the browser posts the identity provider's signed SAML response. The identity provider sends responses only to the ACS addresses registered for that application (its Reply URLs)." },
  { term: "Acquirer merchant ID", tabs: ["records"], match: /merchant ID/i, def: "The number a merchant's acquiring bank gives the merchant account that receives card payments. The trading name on the statement can be changed; the merchant ID belongs to the account." },
  { term: "Card authorisation", tabs: ["records"], match: /authorisation/i, def: "The card issuer's approval of a payment, which reserves the amount on the card. The record carries the merchant, amount, time and often the merchant's own reference; the payment posts as a transaction later." },
  { term: "Chrome profile files", tabs: ["endpoint", "records"], match: /Login Data|Local State|Network\\\\Cookies/, def: "Files in a Chrome profile folder: Login Data holds saved passwords, Cookies the site cookies (sign-in sessions among them) and Local State the key that decrypts both. Chrome itself reads them all the time." },
  { term: "Windows Script Host", tabs: ["endpoint", "records"], match: /wscript\.exe|cscript\.exe|Windows Script Host/i, def: "wscript.exe and cscript.exe run .js and .vbs script files on Windows, outside the browser, with the user's rights." },
  { term: "AdditionalFields", tabs: ["endpoint"], match: /"additionalFields"/, def: "A Defender for Endpoint column with event details as JSON. For ScheduledTaskCreated it holds the task's definition (TaskContent): its trigger and the command it runs." },
  { term: "user.session.start (Okta)", tabs: ["signin", "audit"], match: /user\.session\.start/, def: "Okta writes it when it issues a session, right after the first authentication method (usually the password) is verified. The MFA events of the same sign-in follow it." },
  { term: "Okta behaviors, risk and threatSuspected", tabs: ["signin", "audit"], match: /behaviors=|threatSuspected/, def: "Fields Okta adds to an event (debugContext.debugData). behaviors marks what is new for this user (New Geo-Location, New Device, New IP, Velocity: POSITIVE or NEGATIVE); risk is Okta's risk level with its reasons; threatSuspected says whether ThreatInsight matched the request to activity it tracks." },
  { term: "Offline token (Keycloak)", tabs: ["signin", "audit"], match: /refresh_token_type=Offline|offline_access/, def: "A refresh token issued for the offline_access scope. It keeps working after the user signs out of the browser and until the offline session is revoked or expires." },
  { term: "Vendor response headers (x-...)", tabs: ["proxy", "urls", "records"], match: /x-(?:bx|bxp|vq)-[a-z-]+/i, def: "Headers a service adds to its own responses, named x-<vendor>-...: a request id for support, or which of its services answered. Whoever runs the server sets them." },
  { term: "Import VAT and DAP", tabs: ["records", "urls"], match: /\bDAP\b|import VAT/, def: "DAP (Delivered At Place): the buyer pays import duty and VAT. For a parcel entering the EU the courier usually pays them at customs as the buyer's representative and collects them before delivery." },
];

/**
 * R8 playtest: the text each glossary tab is matched against, in one place (the page, the play pack and
 * the gate use it). "urls" is what the URLs tool shows: sandbox requests, redirects, form actions, notes.
 */
export function glossaryHay(c: PhishCase): Record<GlossaryTab, string> {
  const t = c.tools;
  const a = c.artifact;
  return {
    headers: a.kind === "email" ? a.rawHeaders : "",
    proxy: JSON.stringify(t.proxyLogs ?? []),
    signin: JSON.stringify(t.signInLog ?? {}),
    mailbox: JSON.stringify(t.mailboxSearch ?? {}),
    records: JSON.stringify(t.businessRecords ?? []),
    endpoint: JSON.stringify(t.endpointEvents ?? {}),
    trace: JSON.stringify(t.messageTrace ?? {}),
    domains: JSON.stringify(t.domains),
    audit: JSON.stringify(t.auditLogs ?? []),
    message: a.kind === "sms" ? JSON.stringify({ sender: a.sender, messages: a.messages }) : "",
    urls: JSON.stringify(t.urls),
  };
}
/** The glossary terms of a case (or of one tab), with the definition for its level (deep at advanced and expert). */
export function caseGlossary(c: PhishCase, tab?: GlossaryTab): { term: string; def: string; tabs: GlossaryTab[] }[] {
  const hay = glossaryHay(c);
  const deep = !plainHelp(guidanceAt(c.level));
  return PHISH_GLOSSARY
    .filter(g => !g.notAt?.includes(c.level))
    .filter(g => (tab ? (g.tabs as GlossaryTab[]).includes(tab) && !!hay[tab] && g.match.test(hay[tab]) : g.tabs.some(x => hay[x] && g.match.test(hay[x]))))
    .map(g => ({ term: g.term, def: deep ? (g.deep ?? g.def) : g.def, tabs: g.tabs }));
}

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

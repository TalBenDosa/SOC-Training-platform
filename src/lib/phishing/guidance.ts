/**
 * Guidance that fades by level (R3, Tal 2026-12-11):
 *  - beginner and intermediate: the glossary and full help;
 *  - advanced: short help;
 *  - expert: no help (field names only);
 *  - beginner also gets a shorter action list, grouped into Contain, Clean up and Tell people.
 * The verdict definitions are shown at every level: they define the answer, they do not help find it.
 */
import type { Channel, Level, ResponseAction, Verdict } from "./types";
import { actionOffered } from "./types";

export type Guidance = "full" | "short" | "none";
export const guidanceAt = (level: Level): Guidance => (level === "advanced" ? "short" : level === "expert" ? "none" : "full");

export const VERDICT_DEFS: Record<Verdict, { label: string; def: string }> = {
  malicious: { label: "Malicious", def: "Someone tries to steal, defraud or harm: credentials, money, data or a foothold on a device." },
  spam: { label: "Spam", def: "A real sender, sending in bulk, that the user never agreed to. No attempt to steal or harm." },
  legitimate: { label: "Legitimate", def: "A real sender the user deals with, sending what it says it is. No attempt to steal or harm." },
};

/** The beginner action list, grouped. Every required and wrong action of a beginner key is in it (the gate checks). */
export const BEGINNER_ACTIONS: { group: "Contain" | "Clean up" | "Tell people"; actions: ResponseAction[] }[] = [
  { group: "Contain", actions: ["block_sender", "block_url", "block_number_mdm", "reset_credentials", "hold_payment"] },
  { group: "Clean up", actions: ["purge_mailboxes", "check_clicks", "mark_spam", "release_message", "verify_out_of_band"] },
  { group: "Tell people", actions: ["notify_user", "contact_actor_user", "warn_impersonated", "report_brand", "report_carrier", "user_guidance"] },
];
export const beginnerActions = (ch: Channel) =>
  BEGINNER_ACTIONS.map(g => ({ group: g.group, actions: g.actions.filter(a => actionOffered(a, ch)) })).filter(g => g.actions.length);

/**
 * Glossary of tokens learners meet in headers and logs. Shown at beginner and intermediate, only for
 * the terms that appear in the case in front of them. Definitions are general, never about the case.
 */
export const PHISH_GLOSSARY: { term: string; match: RegExp; def: string }[] = [
  { term: "Received", match: /^Received:/m, def: "One line per mail server hop. Each server adds its line on top, so read them bottom-up: the lowest is the first server, the top one is the last." },
  { term: "Return-Path", match: /^Return-Path:/m, def: "The envelope sender (SMTP MAIL FROM). Bounces go here, and SPF is checked against its domain." },
  { term: "DKIM-Signature", match: /^DKIM-Signature:/m, def: "A signature over the body and some headers. d= is the signing domain, s= the selector; the public key is a TXT record at <s>._domainkey.<d>. bh= is the body hash, b= the signature." },
  { term: "Authentication-Results", match: /^Authentication-Results:/m, def: "What a receiving server concluded about SPF, DKIM and DMARC (RFC 8601). Only the one our own gateway adds next to our MX hop counts; any other was written by someone else." },
  { term: "Received-SPF", match: /^Received-SPF:/m, def: "The receiving server's SPF check of the connecting IP against the envelope domain's SPF record." },
  { term: "compauth", match: /compauth=/, def: "Composite authentication (Microsoft 365), judged on the From domain, with a three-digit reason. 000: DMARC failed with p=quarantine or reject. 001: failed implicitly (no records, or weak ones). 1xx and 7xx: passed (100 aligned SPF or DKIM, 109 no DMARC record but it would pass, 130 a trusted ARC sealer's result overrode a DMARC failure). 2xx: soft pass. 6xx: failed implicitly, for example our own domain sent from outside." },
  { term: "ARC", match: /^ARC-(Seal|Message-Signature|Authentication-Results):/m, def: "Authenticated Received Chain (RFC 8617). A forwarder or list that changes a message seals what it saw (ARC-Authentication-Results) so later receivers can trust results the change broke. i= counts the hops, cv= says whether the chain before it verified." },
  { term: "BCL", match: /BCL:\d/, def: "Bulk complaint level, 0 to 9 (Microsoft). 0 means not from a bulk sender; 4 to 7 a mixed bulk sender; 8 and 9 a sender that draws many complaints." },
  { term: "SCL", match: /SCL:-?\d/, def: "Spam confidence level (Microsoft): -1 skipped filtering, 0 and 1 not spam, 5 and 6 spam, 9 high-confidence spam." },
  { term: "SFV", match: /SFV:[A-Z]+/, def: "Spam filter verdict (Microsoft 365): NSPM not spam, SPM spam, BLK a user's Blocked Senders, SFE a user's Safe Senders, SKN a mail flow rule skipped filtering, SKA an allowed sender in policy, SKQ released from quarantine." },
  { term: "CAT", match: /CAT:[A-Z]+/, def: "The protection category that acted (Microsoft 365): NONE (none), BULK bulk, SPM spam, HSPM high confidence spam, PHSH phishing, HPHSH high confidence phishing, SPOOF spoofing, MALW malware, and impersonation categories (UIMP, DIMP, GIMP)." },
  { term: "CIP", match: /CIP:\d/, def: "Connecting IP: the address of the server that handed the message to our mail system." },
  { term: "SA|SL", match: /SA\|SL/, def: "In X-MS-Exchange-AtpMessageProperties: SA means Safe Attachments scanned the message, SL means Safe Links applies to its links." },
  { term: "BIMI / brand icon", match: /^BIMI-/m, def: "A brand logo a mail client may show next to a message that passed DMARC enforcement." },
  { term: "List-Unsubscribe", match: /^List-Unsubscribe:/m, def: "A header that bulk senders add so a mail client can offer one-click unsubscribe (RFC 8058). Common in marketing mail, never proof of consent." },
  { term: "Precedence: bulk", match: /^Precedence:\s*bulk/im, def: "A header bulk mailers set so auto-replies stay quiet." },
  { term: "Message-ID", match: /^Message-ID:/im, def: "A unique id the sending software writes. Its right side usually names the host or service that created the message." },
  { term: "X-Mailer / User-Agent", match: /^(X-Mailer|User-Agent):/im, def: "The software that composed the message, as it names itself. Easy to forge, but a mismatch with the sender's usual software is worth noting." },
  { term: "Device code sign-in", match: /device ?code/i, def: "A sign-in flow for devices without a keyboard: the device shows a code, the user enters it on another device, and the device gets the tokens." },
  { term: "POST rows", match: /"POST"/, def: "A proxy logs form submissions as POST rows. The request size (sent bytes) shows whether data left the browser." },
  { term: "AD FS 1200 / 1203", match: /\b120[03]\b/, def: "AD FS audit events: 1200 a token was issued after a successful sign-in, 1203 a sign-in failed on credentials." },
  { term: "wsignin1.0", match: /wsignin1\.0/, def: "The WS-Federation sign-in action (wa=wsignin1.0) a federated sign-in page uses." },
];

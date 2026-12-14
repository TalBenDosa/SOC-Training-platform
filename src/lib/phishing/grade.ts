/**
 * Grading for a phishing investigation. Pure and isomorphic (the grade API calls it with the
 * server-only key; tests call it directly). The client never holds the key before it submits.
 *
 * Score out of 100, weighted by LEVEL (R4, Tal 2026-12-12, path A: the verdict weight falls with
 * level; scope, follow-up findings and targeted actions rise). See LEVEL_WEIGHTS:
 *   beginner      verdict 30, indicators 30, worksheet 20, scope  0, actions 20;
 *   intermediate  verdict 25, indicators 30, worksheet 20, scope 10, actions 25 (sum 110: a case without
 *                 the light scope step drops it and keeps 25/30/20/25);
 *   advanced      verdict 15, indicators 30, worksheet 15, scope 20, actions 20;
 *   expert        verdict 10, indicators 30, worksheet 15, scope 20, actions 25.
 * A part the case does not have (no worksheet on SMS and web, no scope below advanced) is spread over
 * the others in proportion, rounded to whole points that add up to 100 (partMax).
 * The scope step exists when the key has `scope`: advanced and expert, and (R7 playtest) a light one at
 * intermediate, accounts only, whenever the case's rows name accounts (the gate checks both ways).
 *  - Follow-up findings (R4): key indicators with `followUp` (what the attacker did after the click)
 *    are scored in the scope part at advanced and expert, one item each next to the scope picks:
 *    the right label earns the item, another label half; the indicator part's precision scale applies.
 *
 *  - Verdict: right disposition. "spam" for a legitimate message (or the reverse) earns a quarter,
 *    a miss on malicious earns 0 (the costly error in a SOC). EVIDENCE RULE (Tal, 2026-12-08 and
 *    2026-12-11): a right verdict with nothing cited is a guess and earns half. Cited means:
 *      malicious: at least one required indicator found with the right label, and the flags
 *        together earn more than they cost (a spray of flags cites nothing);
 *      legitimate or spam: at least one key "clear" marked as "Checked: benign" with the right reason;
 *      spam also: a bulk_marketing indicator found with the right label (W2-3);
 *      any verdict: the worksheet at least 60% right, but only when key.authDecisive is true.
 *  - Worksheet: one share per field (sending IP, envelope domain, From domain, DKIM d=, SPF
 *    authorises the IP, DKIM verifies, SPF aligned, DKIM aligned, DMARC policy, DMARC result).
 *  - Indicators (30 or 45): ONE FLAG CLAIMS ONE INDICATOR (W1-2, 2026-12-11). A spot can carry up
 *    to three labels; each label is one flag.
 *      A flag whose label matches an indicator on that spot (its type or one of its `accept`
 *        types) claims that indicator at full credit.
 *      A flag whose label matches nothing on the spot claims ONE still-unfound indicator on that
 *        spot (required first) at half credit.
 *      Required indicators share the points; bonus indicators add 2 (1 at half), at most 4.
 *      Wrong flags cost: 3 per benign spot, 5 per decoy, 5 per indicator marked "Checked: benign".
 *      When fewer than 75% of the flags sit on indicator spots, the credit is scaled by
 *      precision / 0.75 before the costs are taken off.
 *      The indicator part can drop below zero (to minus a third of its max), so flagging everything
 *      scores below flagging nothing.
 *    A case with no required indicators starts at the max and only loses for wrong flags.
 *  - Scope (W2-5): the recipients, accounts and hosts selected against the key; each right
 *    pick earns its share, each wrong pick costs half a share. Nothing expected and nothing picked is full marks.
 *  - Actions: share of required actions chosen, minus 5 per wrong action. A required action
 *    with targets (W2-4, advanced and expert) earns its share times the part of its targets named;
 *    each wrong target named costs 5. A case with no required actions starts at the max.
 *    R3 playtest: a spec with `alt` is met by any of its alternative actions (same job, another
 *    tool); an `optional` spec earns and costs nothing, except its wrong targets.
 *  - Results page (R3 playtest): every flag reports the indicator it counted for (`indicator`),
 *    and a second right mark on a finding already counted says so (`extra`); the indicator part
 *    reports its arithmetic (`indicatorMath`), so no mark and no penalty is hidden.
 */
import { actionTargets, CLEAR_REASONS, INDICATOR_TYPES, type ActionSpec, type AuthKey, type ClearReason, type IndicatorType, type Level, type PhishKey, type ResponseAction, type Verdict } from "./types";

type Part = "verdict" | "indicators" | "auth" | "scope" | "actions";
/** R4 (Tal 2026-12-12, path A): base weights per level, out of 100. */
export const LEVEL_WEIGHTS: Record<Level, Record<Part, number>> = {
  beginner:     { verdict: 30, indicators: 30, auth: 20, scope: 0,  actions: 20 },
  // R7 playtest: a light scope step (accounts only). A case without it rescales to the old 25/30/20/25.
  intermediate: { verdict: 25, indicators: 30, auth: 20, scope: 10, actions: 25 },
  advanced:     { verdict: 15, indicators: 30, auth: 15, scope: 20, actions: 20 },
  expert:       { verdict: 10, indicators: 30, auth: 15, scope: 20, actions: 25 },
};
/** Ties in the rounding go to the evidence first, the verdict last. */
const TIE_ORDER: Part[] = ["indicators", "scope", "actions", "auth", "verdict"];
/**
 * The maximum of each part for a case: the level's weights, without the parts the case lacks
 * (no worksheet, no scope), scaled back to 100 in proportion and rounded by largest remainder.
 */
export function partMax(level: Level, hasAuth: boolean, hasScope: boolean): PhishGradeResult["max"] {
  const w = LEVEL_WEIGHTS[level];
  const parts = (["verdict", "indicators", "auth", "scope", "actions"] as Part[])
    .filter(p => w[p] > 0 && (p !== "auth" || hasAuth) && (p !== "scope" || hasScope));
  const sum = parts.reduce((s, p) => s + w[p], 0);
  const exact = new Map(parts.map(p => [p, (w[p] * 100) / sum]));
  const out = new Map(parts.map(p => [p, Math.floor(exact.get(p)! + 1e-9)]));
  let left = 100 - [...out.values()].reduce((s, v) => s + v, 0);
  const byRem = [...parts].sort((a, b) => (exact.get(b)! - out.get(b)!) - (exact.get(a)! - out.get(a)!) || TIE_ORDER.indexOf(a) - TIE_ORDER.indexOf(b));
  for (const p of byRem) { if (left <= 0) break; out.set(p, out.get(p)! + 1); left--; }
  return {
    verdict: out.get("verdict") ?? 0, indicators: out.get("indicators") ?? 0, actions: out.get("actions") ?? 0,
    ...(out.has("auth") ? { auth: out.get("auth") } : {}), ...(out.has("scope") ? { scope: out.get("scope") } : {}),
  };
}

export type AuthAnswer = Partial<Omit<AuthKey, "explain">>;
export type AuthFieldKind = "text" | "bool" | "policy" | "dmarc";
/**
 * The worksheet. `label` is the question, `help` the definition shown under it (W1-4). One
 * definition per field holds whether or not the receiver's Authentication-Results stamp is shown.
 * R2 W1: the two alignment fields mean "passes AND aligns" (what DMARC counts), never a bare domain match.
 */
export const AUTH_FIELDS: { key: keyof Omit<AuthKey, "explain">; label: string; help: string; plain: string; short: string; means: string; kind: AuthFieldKind; fill?: "ip" | "envelope" | "from" | "dkim" }[] = [
  { key: "sendingIp", label: "Sending IP", kind: "text", fill: "ip",
    plain: "The address of the server that handed the message to our mail system. Find our own server's Received line (the lowest one our company added) and copy the IP in its from part.",
    help: "Connecting IP: the from IP of the Received header added by our own MX. Read the Received lines bottom-up.",
    means: "For the verdict: the server that really delivered it. A server the claimed sender does not use is a reason to doubt the From.",
    short: "The from IP of our MX's Received line." },
  { key: "envelopeDomain", label: "Envelope sender domain", kind: "text", fill: "envelope",
    plain: "The domain in Return-Path. Think of a letter: Return-Path is the return address on the envelope (where bounces go, and what SPF checks); From is the letterhead the reader sees. They can differ. Example: From news@example.com with Return-Path bounce@mail.example.com.",
    help: "The domain of the Return-Path address. SPF is checked against this domain.",
    means: "For the verdict: a different domain here than in From is common for mailing services; it matters only if it does not belong to the sender's organisation.",
    short: "Return-Path domain." },
  { key: "fromDomain", label: "Header From domain", kind: "text", fill: "from",
    plain: "The domain in the From address the reader sees. This is the one an attacker wants you to trust.",
    help: "The domain of the From address the reader sees. DMARC protects this domain.",
    means: "For the verdict: the name you are asked to trust. Check below whether the checks prove this domain, and then who owns it.",
    short: "From domain." },
  { key: "dkimDomain", label: "DKIM signing domain (d=)", kind: "text", fill: "dkim",
    plain: "The d= value of the DKIM-Signature: the domain that signed the message. With several signatures, take the one that passes and matches From; if none matches, the top one. No signature: write none.",
    help: "d= of the DKIM-Signature, not of ARC-Message-Signature. If there are several, the one that passes and aligns with From; if none aligns, the topmost DKIM-Signature. Write none if there is no signature.",
    means: "For the verdict: the domain that signed. A signature by a domain unrelated to From proves nothing about the From domain.",
    short: "d= of the DKIM-Signature that aligns, else the topmost; none if unsigned." },
  { key: "spfAuthorizes", label: "SPF of the envelope domain authorises the sending IP", kind: "bool",
    plain: "Look up the SPF record (a TXT record) of the Return-Path domain in DNS query. Yes if the sending IP is in it, directly or through an include.",
    help: "Query TXT of the envelope domain and follow its include: terms (RFC 7208).",
    means: "For the verdict: Yes means the envelope domain allows this server. It says nothing about From unless it also aligns.",
    short: "TXT of the envelope domain, includes followed." },
  { key: "dkimValid", label: "DKIM signature verifies", kind: "bool",
    plain: "Run Verify signatures in Headers. Yes if the signature you named above checks out. A missing or empty key is No.",
    help: "Yes when the body hash (bh=) matches the body and b= verifies with the public key at <s=>._domainkey.<d=> (RFC 6376, section 6.1.3), for the signature you named above. No key, or an empty p= (a revoked key), means No. A published key alone does not prove it: run Verify signatures in Headers, or read our gateway's dkim= result in its stamp.",
    means: "For the verdict: Yes means the message was not changed after that domain signed it. It still proves only that domain.",
    short: "Verify signatures in Headers, or our stamp's dkim= for that d=." },
  { key: "spfAligned", label: "SPF passes and aligns with From (counts for DMARC)", kind: "bool",
    plain: "Aligned means the domain that passed is the From domain or part of it. SPF checks the Return-Path domain, not From, so SPF can pass for a different domain and then says nothing about From. Example: From news@example.com, Return-Path bounces.mail.example.com, SPF pass: Yes (same organisation). From news@example.com, Return-Path mailer.example.net, SPF pass: No (SPF passed for example.net, not for example.com). SPF fail: always No.",
    help: "Yes only when SPF passes (the envelope domain authorises the sending IP) and the envelope domain has the same organisational domain as From (relaxed, the default; exact match if aspf=s). Matching domains with a failing SPF is No: DMARC counts only identifiers that passed (RFC 9989).",
    means: "For the verdict: Yes is one of the two ways the From domain is proven (DMARC needs one).",
    short: "SPF pass and same organisational domain as From." },
  { key: "dkimAligned", label: "DKIM passes and aligns with From (counts for DMARC)", kind: "bool",
    plain: "Aligned means the domain that signed is the From domain or part of it. A signature can verify for any domain that signed, so it says nothing about From unless d= matches it. Example: From news@example.com signed with d=mail.example.com and verified: Yes. Signed with d=example.net and verified: No (example.net signed, not example.com). No signature, or one that does not verify: No.",
    help: "Yes only when the DKIM signature verifies and its d= has the same organisational domain as From (relaxed, the default; exact match if adkim=s). No signature, or one that does not verify, is No.",
    means: "For the verdict: Yes is the other way the From domain is proven, and it survives forwarding.",
    short: "DKIM verifies and d= has the same organisational domain as From." },
  { key: "dmarcPolicy", label: "DMARC policy published for the From domain", kind: "policy",
    plain: "Look up the TXT record at _dmarc.<From domain> in DNS query and read its p= value: none, quarantine or reject. No record is its own answer.",
    help: "The p= tag of the TXT record at _dmarc.<From domain>, or no record.",
    means: "For the verdict: what the From domain asks receivers to do with mail that fails. p=none asks nothing, so a fail may still arrive.",
    short: "p= at _dmarc.<From domain>." },
  { key: "dmarcResult", label: "DMARC result", kind: "dmarc",
    plain: "Pass if SPF or DKIM passed and matched the From domain. Fail if the From domain has a DMARC record and neither did. None if there is no record.",
    help: "RFC 9989 (DMARC, May 2026, Proposed Standard; obsoletes RFC 7489 and RFC 9091): pass when SPF or DKIM passes and aligns; fail when a record exists and neither does; none when there is no record, so DMARC is not applied (RFC 9989 section 4.10.1; Exchange Online then writes dmarc=none, or dmarc=bestguesspass when the message would have passed). A trusted ARC sealer can make Exchange Online deliver a message that failed DMARC (compauth reason 130); the DMARC result is still fail.",
    means: "For the verdict: pass proves the From domain sent it (not that the domain is honest); fail means it did not, or the message was changed; none proves nothing.",
    short: "Pass on one aligned pass; fail with a record; none without one." },
];

/**
 * Help per worksheet field, faded by level (R3 G9). Beginner and intermediate (R3 playtest) get the
 * plain text: no RFC numbers, no reason codes. The sending IP help names CIP only on Exchange Online.
 */
export function authFieldHelp(f: (typeof AUTH_FIELDS)[number], guidance: "full" | "medium" | "short" | "none", mailPlatform: string): string | null {
  if (guidance === "none") return null;
  if (guidance === "short") return f.short;
  if (guidance === "full" || guidance === "medium") return f.plain;
  if (f.key === "sendingIp" && /exchange online/i.test(mailPlatform)) return `${f.help} On Exchange Online it also appears as CIP in X-Forefront-Antispam-Report.`;
  return f.help;
}

/**
 * R4 playtest wave B: the grading rules in plain words, shown in the Decide panel and the play pack.
 * They restate what gradePhish does; grade.test.ts holds a test per sentence.
 */
export const GRADING_RULES: string[] = [
  "A verdict needs evidence. Malicious: at least one finding marked with the right label. Legitimate or spam: at least one part marked \"Checked: benign\" with the reason that proves it (for spam, the bulk marketing label also counts). A right verdict without evidence earns half its points.",
  "One right \"Checked: benign\" mark is enough for a legitimate or spam verdict; more add nothing. In an attack case each right one adds a point, at most 2.",
  "Marks cost when they are wrong: a label on a harmless part costs 3, on a part that only looks bad 5, and marking a real indicator benign costs 5.",
  "Below advanced, actions have no target: each one means doing it for what this case's evidence shows (the attack's own sender, its link, every account that gave something away), never for a real brand or an innocent user. A wrong action costs 5.",
  "At advanced and expert, actions with a target score by the targets you name, and the scope step counts who received it, which accounts and hosts are affected, and what the attacker did after the click.",
  // R5 playtest (2026-12-13): the action and label questions every tester asked.
  "Blocking a sender: block what the attacker controls. When a real company's exact address was forged in From, block the server or envelope domain that really sent it, not the forged address (that would stop the company's genuine mail). When a real partner's or contact's own mailbox was taken over, block only that address until they confirm it is clean, never their whole domain.",
  "Purge removes copies that reached mailboxes. When the gateway held every copy, there is nothing to purge: leave them in quarantine. \"Tell the user the result\" goes to the person who reported it, or, when the case began with an alert, the person it is about. The search for who else clicked, replied or acted is needed even when the message has no link.",
  "A real company's exact address in From that the company did not send is proven by authentication: mark the failing DMARC result on our stamp (our filter's spoof category in the antispam header is the same finding). \"Display name does not match\" is for a name over someone else's address; \"Claims to be a known contact\" is for a contact writing from a new address or number.",
  // R6 playtest (2026-12-13): which kind of spot each family of labels belongs on.
  "Where a label goes: Sender labels on the sender line, the header that shows the address, or its WHOIS block; Authentication labels on the result in our stamp; Content labels on the sentence that says it; Links and Web page labels on the link, the address bar, or the URL, proxy or WHOIS row that proves it; Aftermath labels on the tool row that shows what happened; \"Sent to many recipients\" on the message trace count or the delivery rows. Context labels on what shows the context: a reply or a text the user sent, the record that shows no consent, the record that shows the claimed charge, parcel or request never happened, the line that sounds out of place. In a web case, the partner or platform account that carried the lure goes on the mail search row or message that delivered the link, or on the record that shows who the account is: \"Sent from a real account that someone else now controls\" when the records show a real owner's account was taken over, \"Sent through a real platform from an account the attacker opened\" when they show an account the attacker set up (new, no history); when no record shows which, either counts. A real contact who passed the lure on from their own number or mailbox (the directory or their own words show they sent it themselves) gets \"A real contact passed on a lure without knowing it\" on the record that shows they sent it themselves, not a label that says the contact was imitated; their own number or address can be marked \"Checked: benign\", because it is theirs. A fact seen only on the page behind a link (a fee, a card form, a password box) goes on the link or button that leads to that page, or on the proxy row of that page. When one fact shows in two places (the thread sender and a text's sender name, the Reply-To in the draft and in the headers, a link and the proxy row of that link), either place counts.",
  // R7 playtest (newcomer): what proves a spam verdict.
  "What proves spam: a real sender sending in bulk that the user never agreed to, and nothing that tries to steal or harm. Mark either the bulk signs in the headers (\"Bulk marketing signals\") or the record that shows no consent (\"Marketing the user never signed up for\"), or a part marked \"Checked: benign\" that shows the sender is real. One of them is enough.",
  // R7 playtest (tier3): the expert first step.
  "At expert, when you call it malicious, you also say which of your actions comes first: the step that stops what is still happening (a live session, a beacon, a payee waiting at the bank). In an attack case it carries a fifth of the action points.",
  // R8 playtest (waves M and N): rules appended at the end, so the index-based filter in the Decide panel keeps working.
  "When two steps stop what is still happening in the same minute (ending a live session and denying the cloud keys it already handed out, isolating a beaconing device and revoking the token stolen from it), either one counts as the first step.",
  "In a text thread, genuine and forged texts can share one sender name. \"Forged sender ID\" goes on the forged text itself (its sender name or any part of it), on the thread's sender line, or on the record that proves the brand never sent it: any of them counts.",
  "Aftermath labels: a page opened and nothing sent is \"opened the link or the file\"; a form sent is \"sent a password, code or card data\"; any reply to the sender, even one that gives nothing away, is \"replied or did what it asked\" (it tells the sender the number or address is live), but a reply to a real contact who only passed the lure on is not; a runnable file downloaded but not started is \"opened the link or the file\" (downloading is opening, not doing what the message asked), and \"the payload ran\" needs a process it started, a file it wrote or a connection it made. For scope: an account counts when it gave something away or was used, a host when attack code ran on it; a file that was saved and never started puts neither in scope (quarantine the file instead).",
  // Wave O (R9 playtest, tier3): layered containment, appended at the end (index filter in the Decide panel).
  "Containment follows what left. After a token or an app consent was handed over (a device code, an app approval) and no password left, ending the app's grant and the account's sessions is the containment; a password reset is accepted but not required. After attack code ran under a user, reset the work password as well, and changing the passwords and sessions saved in that browser is accepted as an extra step unless the records show the browser files were never read.",
  // Wave S (R12 playtest): four rules appended at the end (index filter in the Decide panel).
  "A copy of a real service's sign-in box (its logo, fields and wording) on a domain that service does not own: mark the box with \"Asks for credentials, MFA code or personal data\" and its domain's WHOIS block with \"Newly registered domain\" when it is new. When the tools show the page passes what you type straight on to the real service (its own code prompt or session comes back), \"Page relays the real sign-in through the attacker\" is the finer label, and the box marked with the plainer one counts too.",
  "Scope counts a person who gave away a password, code, PIN or token of any system: our directory, an outside platform (a social, messaging or professional network account) or a carrier account. List them by their directory account; the reset or lock that follows depends on the system and is chosen in the response actions.",
  "Purge or warn: when the lure came inside a genuine platform notification (a booking, marketplace or network message), the same message also waits in the platform's own inbox, where purging our mail does not reach. Warning everyone who got it is then the required step and purging our copies is accepted. When the email is the only way to the lure (an e-signature envelope, a file-share invite, a look-alike sender), purge the copies.",
  "Texts: a number or sender name that the brand does not text from is \"Unexpected sender number or ID\". A text under the brand's own sender name that sits in the thread with its genuine texts, where a record shows the brand never sent it, is \"Forged sender ID\". A brand name alone, with no genuine thread to join, proves nothing either way.",
];

export const MAX_LABELS_PER_SPOT = 3;
/** R7: share of the actions part that the first step carries at expert (when the key names one). */
export const FIRST_SHARE = 0.2;
export const MAX_CLEAR_REASONS_PER_SPOT = 2;

export interface ActionChoice { action: ResponseAction; targets?: string[] }
export interface ScopeAnswer { recipients?: string[]; accounts?: string[]; hosts?: string[] }
export type ScopeKind = keyof ScopeAnswer;
export const SCOPE_KINDS: { key: ScopeKind; label: string; help: string }[] = [
  { key: "recipients", label: "Who received it", help: "Mailboxes the message was delivered to. Not the ones the gateway held back." },
  { key: "accounts", label: "Accounts affected", help: "An account counts when its owner gave away a password, code or token, replied or did what the message asked, or when the rows show someone else signed in with it, changed it, or ran attack code while it was signed in. Receiving or opening the message alone does not count, and neither does downloading a file it offered: a download is opening, and the account counts only once the file ran. This counts a password, code, PIN or token of any system: our directory, an outside platform or a carrier account. The list holds the person's directory account; the reset or lock that follows (and what a stolen account reached in connected apps, such as a cloud role or a bank portal) is chosen in the response actions." },
  // Wave O (R9 playtest, tier1): one rule, the same as the Aftermath rule and the keys. A saved file that never started
  // puts neither the device nor the account in scope; quarantine_file handles it.
  { key: "hosts", label: "Hosts affected", help: "A device counts when attack code ran on it: a process it started, a file it wrote, a connection it made. A file that was saved and never started does not put the device in scope (quarantine the file instead), and neither does opening a web page or typing a password into one." },
];

export interface PhishSubmission {
  verdict: Verdict;
  /** One entry per label; a spot may appear up to three times with different labels. */
  flags: { spot: string; type: IndicatorType }[];
  /**
   * "Checked: benign" marks: the learner checked this spot and it proves the message is fine. A
   * spot may carry up to two reasons (one entry each, R2 G7); the mark is right when either is.
   */
  clears?: { spot: string; reason: ClearReason }[];
  /** Plain ids, or an action with the targets it is aimed at (advanced and expert). */
  actions: (ResponseAction | ActionChoice)[];
  auth?: AuthAnswer;
  /** Scope step (advanced and expert; accounts only at intermediate). */
  scope?: ScopeAnswer;
  /** R7: at expert, which of the chosen actions comes first. */
  first?: ResponseAction;
}

const normDomain = (v: string) => v.trim().toLowerCase().replace(/^.*@/, "").replace(/^<|>$/g, "").replace(/\.$/, "");
function authFieldOk(field: keyof Omit<AuthKey, "explain">, want: unknown, got: unknown): boolean {
  if (got === undefined || got === null || got === "") return false;
  if (typeof want === "boolean") return got === want;
  if (field === "sendingIp") return String(got).trim() === want;
  if (field === "dmarcPolicy" || field === "dmarcResult") return String(got) === want;
  return normDomain(String(got)) === normDomain(String(want));
}

export type FlagOutcome =
  | "hit"            // right label on an indicator spot
  | "hit_wrong_type" // indicator spot, other label: half credit for one unfound indicator (or nothing left to claim)
  | "bonus"          // right label on a bonus indicator
  | "decoy"          // a spot that looks bad but is fine
  | "benign"         // a spot that is not an indicator
  | "duplicate";     // same label twice on a spot, or more than three labels on a spot: ignored

export type ClearOutcome =
  | "right"          // a key clear, right reason
  | "right_spot"     // a key clear, another reason
  | "indicator"      // the spot is an indicator: marking it benign is a miss and costs points
  | "neutral";       // a harmless spot that proves nothing either way

export interface PhishGradeResult {
  score: number;
  parts: { verdict: number; indicators: number; actions: number; auth?: number; scope?: number };
  max: { verdict: number; indicators: number; actions: number; auth?: number; scope?: number };
  verdictCorrect: boolean;
  /** Right verdict without a cited identifier (graded as a guess). */
  guessed: boolean;
  /** Worksheet, field by field (email cases). */
  auth?: { key: string; label: string; expected: string; given: string; ok: boolean }[];
  authExplain?: string;
  /** True when the worksheet could count as evidence for this case. */
  authDecisive: boolean;
  truth: Verdict;
  summary: string;
  reference: string;
  /** Per key indicator: found or missed, with the teaching text. `foundOn` = the spot the learner flagged. */
  indicators: { type: IndicatorType; weight: "required" | "bonus"; spots: string[]; found: boolean; typeCorrect: boolean; foundOn: string | null; explain: string; proof?: string;
    /** R4: a follow-up finding, scored in the scope part (advanced and expert). */
    followUp?: boolean }[];
  /**
   * Per learner flag: how it was judged. `indicator` = index in `indicators` of the finding this flag
   * counted for or sits on; `extra` = a right mark on a finding another flag already counted.
   */
  flags: { spot: string; type: IndicatorType; outcome: FlagOutcome; note?: string; indicator?: number; extra?: boolean }[];
  /** How the indicator part was computed (R3 playtest: nothing hidden on the results page). */
  indicatorMath: { credit: number; bonus: number; precision: number; scale: number; clearBonus: number; penalty: number; floor: boolean; capped: boolean };
  /** Per key clear (legitimate and spam cases): what proves it is fine, and whether the learner showed it. */
  clears: { spots: string[]; reason: ClearReason; explain: string; found: boolean; foundOn: string | null }[];
  /** R3: points from right "Checked: benign" marks in a malicious case (at most 2, inside the indicator part). */
  clearBonus: number;
  /** Per learner "Checked: benign" mark (one per spot; `reasons` holds every reason given, `reason` the first). */
  clearMarks: { spot: string; reason: ClearReason; reasons: ClearReason[]; outcome: ClearOutcome; note?: string }[];
  actions: {
    action: ResponseAction; chosen: boolean; expected: "required" | "wrong" | "neutral" | "optional";
    /** A required action met by an alternative that does the same job (R3 playtest). */
    via?: ResponseAction;
    /** Actions with targets: each target named or expected, and how it was judged. */
    targets?: { value: string; chosen: boolean; expected: "required" | "wrong" | "neutral" }[];
  }[];
  /** Scope step: every expected or selected entry, and how it was judged. */
  scope?: { kind: ScopeKind; value: string; chosen: boolean; expected: boolean; optional?: boolean }[];
  /** R7: the first step at expert (when the key names one): what was chosen, what is accepted and why. */
  firstStep?: { chosen: ResponseAction | null; right: boolean; accepted: ResponseAction[]; explain: string };
  /** Learning topics (from the key; never shipped before grading). */
  skills: string[];
  /** Our gateway's verification stamp, shown in the debrief at every level (set by the grade route). */
  gatewayStamp?: string;
  /** XP credited for this case (set by the grade route; first attempt only, signed-in learners). */
  xp?: { earned: number; firstAttempt: boolean; total: number | null } | null;
}

/** Scope and target values compare without case and surrounding space; URLs also without a trailing slash. */
export const normTarget = (v: string) => v.trim().toLowerCase().replace(/^<|>$/g, "").replace(/\/$/, "");
/**
 * Accounts (R2 G4): logs write a user as a bare name (a.fauvel) or as a UPN (a.fauvel@org). A bare
 * name equals the UPN with that local part; two UPNs must match whole.
 */
export function sameAccount(a: string, b: string): boolean {
  const x = normTarget(a), y = normTarget(b);
  if (x === y) return true;
  if (x.includes("@") && y.includes("@")) return false;
  return x.replace(/@.*$/, "") === y.replace(/@.*$/, "");
}
const sameExact = (a: string, b: string) => normTarget(a) === normTarget(b);
/** Actions whose every target is an account compare their targets as accounts. */
const accountOnly = (a: ResponseAction) => { const k = actionTargets(a); return k.length > 0 && k.every(x => x === "account"); };

/**
 * Matches the learner's picks against the expected values with `eq`. Each expected value takes at
 * most one pick; picks that name a value already matched (both forms of one account) are ignored,
 * not counted as wrong.
 */
function matchPicks(want: string[], got: string[], eq: (a: string, b: string) => boolean) {
  const usedGot = new Set<number>();
  const hits = want.map(w => { const i = got.findIndex((g, j) => !usedGot.has(j) && eq(w, g)); if (i >= 0) usedGot.add(i); return i >= 0; });
  const extra: string[] = [];
  got.forEach((g, j) => {
    if (usedGot.has(j)) return;
    if (want.some(w => eq(w, g))) return; // a second form of a value already matched
    if (extra.some(e => eq(e, g))) return;
    extra.push(g);
  });
  return { hits, extra };
}
const toChoice = (a: ResponseAction | ActionChoice): ActionChoice => (typeof a === "string" ? { action: a } : a);
const toSpec = (s: ActionSpec) => (typeof s === "string"
  ? { action: s, targets: undefined, wrongTargets: undefined, alt: [] as ResponseAction[], optional: false }
  : { action: s.action, targets: s.targets, wrongTargets: s.wrongTargets, alt: s.alt ?? [], optional: !!s.optional });

const round = (n: number) => Math.round(n * 10) / 10;
const PENALTY = { benign: 3, decoy: 5, clearedIndicator: 5 } as const;
const PRECISION_FLOOR = 0.75;
/** R3 (Tal 2026-12-11): a right "Checked: benign" in a malicious case earns 1, at most 2. */
const CLEAR_BONUS_EACH = 1, CLEAR_BONUS_MAX = 2;

export function gradePhish(key: PhishKey, sub: PhishSubmission, level: Level): PhishGradeResult {
  const hasAuth = !!key.auth;
  const deep = level === "advanced" || level === "expert";
  const hasScope = !!key.scope && (deep || level === "intermediate");
  const MAX = partMax(level, hasAuth, hasScope);
  /** R4: follow-up findings move to the scope part where the scope step exists. */
  const isFollowUp = (i: number) => hasScope && !!key.indicators[i].followUp;

  // ── Indicators: one flag claims one indicator ──
  const indSpots = new Set(key.indicators.flatMap(k => k.spots));
  const decoys = new Map((key.decoys ?? []).map(d => [d.spot, d.explain]));
  const onSpot = (spot: string) => key.indicators.map((k, i) => ({ k, i })).filter(({ k }) => k.spots.includes(spot));
  const matches = (k: PhishKey["indicators"][number], t: IndicatorType) => k.type === t || !!k.accept?.includes(t);

  // Normalise: drop exact repeats and labels beyond the third on a spot.
  const perSpot = new Map<string, number>();
  const seen = new Set<string>();
  const flags = sub.flags.map(f => {
    const id = `${f.spot}\u0000${f.type}`;
    const n = perSpot.get(f.spot) ?? 0;
    const dup = seen.has(id) || n >= MAX_LABELS_PER_SPOT;
    if (!dup) { seen.add(id); perSpot.set(f.spot, n + 1); }
    return { f, dup };
  });

  const found = new Map<number, { full: boolean; spot: string }>();
  const results: (PhishGradeResult["flags"][number] | null)[] = flags.map(({ f, dup }) => (dup ? { ...f, outcome: "duplicate" as const } : null));
  const earned = new Set<number>(); // flag indexes that earned credit or were rightly placed
  // Pass 1: right labels first, so a wrong label never takes an indicator a right label claims.
  flags.forEach(({ f, dup }, n) => {
    if (dup || !indSpots.has(f.spot)) return;
    const hit = onSpot(f.spot).filter(({ k }) => matches(k, f.type));
    if (!hit.length) return;
    const free = hit.find(({ i }) => !found.get(i)?.full) ?? hit[0];
    const extra = !!found.get(free.i)?.full;
    if (!extra) found.set(free.i, { full: true, spot: f.spot });
    earned.add(n);
    results[n] = { ...f, outcome: free.k.weight === "bonus" ? "bonus" : "hit", indicator: free.i,
      ...(extra ? { extra: true, note: "Right, and the same finding as another of your marks: it counts once." } : {}) };
  });
  // Pass 2: other labels on indicator spots claim one unfound indicator at half credit.
  flags.forEach(({ f, dup }, n) => {
    if (dup || results[n] || !indSpots.has(f.spot)) return;
    const here = onSpot(f.spot);
    const free = here.find(({ k, i }) => k.weight === "required" && !found.has(i)) ?? here.find(({ i }) => !found.has(i));
    const betterAt = here.find(({ i }) => !found.get(i)?.full) ?? here.find(({ k }) => k.weight === "required") ?? here[0];
    const better = betterAt.k;
    if (free) { found.set(free.i, { full: false, spot: f.spot }); earned.add(n); }
    results[n] = { ...f, outcome: "hit_wrong_type", indicator: free?.i ?? betterAt.i, ...(free ? {} : { extra: true }),
      note: free ? `This spot is right; the better label is "${INDICATOR_TYPES[better.type].label}".` : "This spot is right, but this label does not apply to it, and the finding here is already counted." };
  });
  let penalty = 0;
  flags.forEach(({ f, dup }, n) => {
    if (dup || results[n]) return;
    if (decoys.has(f.spot)) { penalty += PENALTY.decoy; results[n] = { ...f, outcome: "decoy", note: decoys.get(f.spot) }; }
    else { penalty += PENALTY.benign; results[n] = { ...f, outcome: "benign", note: "Nothing on this part is an indicator in this case." }; }
  });
  const flagResults = results as PhishGradeResult["flags"];

  // ── "Checked: benign" marks ──
  const keyClears = key.clears ?? [];
  const clearFound = new Map<number, string>();
  const clearMarks: PhishGradeResult["clearMarks"] = [];
  const reasonsBySpot = new Map<string, ClearReason[]>();
  let decoyCleared = 0;
  for (const c of sub.clears ?? []) {
    const rs = reasonsBySpot.get(c.spot) ?? [];
    if (!rs.includes(c.reason) && rs.length < MAX_CLEAR_REASONS_PER_SPOT) rs.push(c.reason);
    reasonsBySpot.set(c.spot, rs);
  }
  for (const [spot, reasons] of reasonsBySpot) {
    const base = { spot, reason: reasons[0], reasons };
    // R6 playtest: "opened but sent nothing" on a row whose only finding is that the user opened it is
    // true as well; it neither costs nor earns (the open still counts as the finding).
    if (indSpots.has(spot) && reasons.includes("opened_no_data") && onSpot(spot).every(o => o.k.type === "user_clicked")) {
      clearMarks.push({ ...base, reason: "opened_no_data", outcome: "neutral", note: "True: this person opened it and sent nothing. The open itself is still a finding (the user opened the link)." });
      continue;
    }
    if (indSpots.has(spot)) {
      penalty += PENALTY.clearedIndicator;
      const k = onSpot(spot)[0].k;
      clearMarks.push({ ...base, outcome: "indicator", note: `This spot is an indicator: ${INDICATOR_TYPES[k.type].label}.` });
      continue;
    }
    const idx = keyClears.findIndex(k => k.spots.includes(spot));
    if (idx < 0) {
      // R3: in a malicious case, a decoy rightly marked benign is a check that counts.
      if (key.verdict === "malicious" && decoys.has(spot)) { decoyCleared++; clearMarks.push({ ...base, outcome: "right", note: decoys.get(spot) }); continue; }
      clearMarks.push({ ...base, outcome: "neutral", note: decoys.get(spot) }); continue;
    }
    const kc = keyClears[idx];
    const ok = reasons.find(r => kc.reason === r || kc.accept?.includes(r));
    if (ok) {
      if (!clearFound.has(idx)) clearFound.set(idx, spot);
      clearMarks.push({ ...base, reason: ok, outcome: "right" });
    } else {
      clearMarks.push({ ...base, outcome: "right_spot", note: `The check is right; the reason that proves it is "${CLEAR_REASONS[kc.reason].label}".` });
    }
  }

  const requiredAll = key.indicators.map((k, i) => ({ k, i })).filter(({ k }) => k.weight === "required");
  const required = requiredAll.filter(({ i }) => !isFollowUp(i));
  const followUps = requiredAll.filter(({ i }) => isFollowUp(i));
  let credit: number;
  if (required.length === 0) credit = MAX.indicators;
  else {
    const share = MAX.indicators / required.length;
    credit = required.reduce((s, { i }) => s + (found.has(i) ? (found.get(i)!.full ? share : share / 2) : 0), 0);
  }
  const bonusPts = key.indicators.reduce((s, k, i) => s + (k.weight === "bonus" && !isFollowUp(i) && found.has(i) ? (found.get(i)!.full ? 2 : 1) : 0), 0);
  // Precision: the share of flags placed on indicator spots. Below 75% it scales the credit down,
  // so a learner who flags most of the artifact cannot collect half credit everywhere.
  const graded = flagResults.filter(f => f.outcome !== "duplicate");
  const onTarget = graded.filter(f => f.outcome === "hit" || f.outcome === "hit_wrong_type" || f.outcome === "bonus").length;
  const precision = graded.length ? onTarget / graded.length : 1;
  const scale = Math.min(1, precision / PRECISION_FLOOR);
  const clearBonus = key.verdict === "malicious" ? Math.min(CLEAR_BONUS_MAX, CLEAR_BONUS_EACH * (clearFound.size + decoyCleared)) : 0;
  const rawInd = (credit + Math.min(4, bonusPts)) * (required.length ? scale : 1) + clearBonus - penalty;
  // R4: follow-ups found (1 for the right label, 0.5 for another), scaled like the indicator credit.
  const followCredit = followUps.reduce((s, { i }) => s + (found.has(i) ? (found.get(i)!.full ? 1 : 0.5) : 0), 0) * scale;
  const indPts = Math.max(-MAX.indicators / 3, Math.min(MAX.indicators, rawInd));
  const indicatorMath: PhishGradeResult["indicatorMath"] = {
    credit: round(credit), bonus: Math.min(4, bonusPts), precision: round(precision * 100) / 100, scale: required.length ? round(scale * 100) / 100 : 1,
    clearBonus, penalty, floor: rawInd < -MAX.indicators / 3, capped: rawInd > MAX.indicators,
  };

  // ── Authentication worksheet ──
  let authRows: PhishGradeResult["auth"];
  let authShare = 0;
  if (key.auth) {
    const k = key.auth;
    authRows = AUTH_FIELDS.map(f => {
      const want = k[f.key];
      const got = sub.auth?.[f.key];
      const ok = authFieldOk(f.key, want, got);
      const show = (v: unknown) => v === undefined || v === "" ? "(blank)" : typeof v === "boolean" ? (v ? "Yes" : "No") : String(v);
      return { key: f.key, label: f.label, expected: show(want), given: show(got), ok };
    });
    authShare = authRows.filter(r => r.ok).length / authRows.length;
  }

  // ── Scope (W2-5) ──
  let scopeRows: PhishGradeResult["scope"];
  let scopeShare = 0;
  if (hasScope && key.scope) {
    scopeRows = [];
    let tp = 0, fp = 0, expectedN = followUps.length;
    for (const { key: kind } of SCOPE_KINDS) {
      const want = key.scope[kind], got = sub.scope?.[kind] ?? [];
      const { hits, extra } = matchPicks(want, got, kind === "accounts" ? sameAccount : sameExact);
      expectedN += want.length;
      want.forEach((v, i) => { if (hits[i]) tp++; scopeRows!.push({ kind, value: v, chosen: hits[i], expected: true }); });
      const eq = kind === "accounts" ? sameAccount : sameExact;
      for (const v of extra) {
        const ok = (key.scope.optional?.[kind] ?? []).some(o => eq(o, v));
        if (!ok) fp++;
        scopeRows.push({ kind, value: v, chosen: true, expected: false, ...(ok ? { optional: true } : {}) });
      }
    }
    scopeShare = expectedN === 0 ? (fp === 0 ? 1 : Math.max(0, 1 - 0.5 * fp)) : Math.max(0, (tp + followCredit - 0.5 * fp) / expectedN);
    // R3: the scope step collapses when the learner calls it legitimate or spam. Two non-malicious
    // verdicts score it full; a missed attack scores it nothing (nothing was scoped).
    if (sub.verdict !== "malicious") {
      scopeShare = key.verdict !== "malicious" ? 1 : 0;
      scopeRows = scopeRows.filter(r => r.expected).map(r => ({ ...r, chosen: false }));
    }
  }

  // ── Verdict, with the evidence rule ──
  const verdictCorrect = sub.verdict === key.verdict;
  // A follow-up row flagged with the right label proves it too (R4); a spray of flags cites nothing.
  const citedIndicator = requiredAll.some(({ i }) => found.get(i)?.full === true) && (indPts > 0 || penalty === 0);
  // W2-3: bulk marketing signals found with the right label prove a spam verdict.
  const citedBulk = key.verdict === "spam" && key.indicators.some((k, i) => (k.type === "bulk_marketing" || k.type === "unsolicited_marketing") && found.get(i)?.full === true) && indPts > 0;
  const citedClear = clearFound.size > 0 || citedBulk;
  const citedAuth = !!key.authDecisive && hasAuth && authShare >= 0.6;
  const cited = citedAuth || (key.verdict === "malicious" ? citedIndicator : citedClear);
  let verdictPts = 0;
  if (verdictCorrect) verdictPts = cited ? MAX.verdict : MAX.verdict / 2;
  else if (key.verdict !== "malicious" && sub.verdict !== "malicious") verdictPts = MAX.verdict / 4;

  // ── Actions (W2-4: with targets at advanced and expert) ──
  const choices = new Map<ResponseAction, string[]>();
  for (const a of sub.actions.map(toChoice)) {
    const t = choices.get(a.action) ?? [];
    for (const v of a.targets ?? []) if (!t.some(x => sameExact(x, v))) t.push(v);
    choices.set(a.action, t);
  }
  const specs = key.actions.required.map(toSpec), wrong = new Set(key.actions.wrong);
  const req = specs.filter(r => !r.optional);
  // R7 (tier3): at expert a fifth of the actions part is the first step, when the key names one.
  const firstOn = level === "expert" && key.verdict === "malicious" && !!key.firstStep;
  const actMax = firstOn ? MAX.actions * (1 - FIRST_SHARE) : MAX.actions;
  const share = req.length ? actMax / req.length : 0;
  let actPts = req.length ? 0 : actMax;
  let wrongTargets = 0;
  const targetRows = new Map<ResponseAction, NonNullable<PhishGradeResult["actions"][number]["targets"]>>();
  const via = new Map<ResponseAction, ResponseAction>();
  for (const r of specs) {
    const altHit = !choices.has(r.action) ? r.alt.find(a => choices.has(a)) : undefined;
    if (altHit) via.set(r.action, altHit);
    const got = choices.get(r.action) ?? (altHit ? choices.get(altHit) : undefined);
    const eq = accountOnly(r.action) ? sameAccount : sameExact;
    const want = r.targets ?? [], bad = r.wrongTargets ?? [];
    const { hits, extra } = matchPicks(want, got ?? [], eq);
    if (got && !r.optional) actPts += want.length ? share * hits.filter(Boolean).length / want.length : share;
    if (want.length || bad.length || got?.length) {
      const rows: NonNullable<PhishGradeResult["actions"][number]["targets"]> = [];
      want.forEach((v, i) => rows.push({ value: v, chosen: hits[i], expected: "required" }));
      for (const v of bad) {
        const chosenT = extra.some(e => eq(e, v));
        if (chosenT) wrongTargets++;
        rows.push({ value: v, chosen: chosenT, expected: "wrong" });
      }
      for (const v of extra) if (!bad.some(b => eq(b, v))) rows.push({ value: v, chosen: true, expected: "neutral" });
      targetRows.set(r.action, rows);
    }
  }
  const firstRight = firstOn && sub.verdict === "malicious" && !!sub.first && choices.has(sub.first) && key.firstStep!.actions.includes(sub.first);
  if (firstRight) actPts += MAX.actions * FIRST_SHARE;
  actPts = Math.max(0, actPts - 5 * [...choices.keys()].filter(a => wrong.has(a)).length - 5 * wrongTargets);
  const reqIds = req.map(r => r.action), optIds = specs.filter(r => r.optional).map(r => r.action);
  const viaUsed = new Set(via.values());
  const allActs = new Set<ResponseAction>([...reqIds, ...optIds, ...key.actions.wrong, ...[...choices.keys()].filter(a => !viaUsed.has(a))]);
  const actions: PhishGradeResult["actions"] = [...allActs].map(a => ({
    action: a, chosen: choices.has(a) || via.has(a),
    expected: (reqIds.includes(a) ? "required" : optIds.includes(a) ? "optional" : wrong.has(a) ? "wrong" : "neutral") as PhishGradeResult["actions"][number]["expected"],
    ...(via.has(a) ? { via: via.get(a) } : {}),
    ...(targetRows.has(a) ? { targets: targetRows.get(a) } : {}),
  }));

  const parts: PhishGradeResult["parts"] = {
    verdict: round(verdictPts), indicators: round(indPts), actions: round(actPts),
    ...(hasAuth ? { auth: round(authShare * MAX.auth!) } : {}),
    ...(hasScope ? { scope: round(scopeShare * MAX.scope!) } : {}),
  };
  return {
    score: Math.max(0, Math.round(parts.verdict + parts.indicators + parts.actions + (parts.auth ?? 0) + (parts.scope ?? 0))),
    parts,
    max: MAX,
    verdictCorrect,
    guessed: verdictCorrect && !cited,
    auth: authRows,
    authExplain: key.auth?.explain,
    authDecisive: !!key.authDecisive,
    truth: key.verdict,
    summary: key.summary,
    reference: key.reference,
    indicators: key.indicators.map((k, i) => ({
      type: k.type, weight: k.weight, spots: k.spots, found: found.has(i), typeCorrect: found.get(i)?.full === true,
      foundOn: found.get(i)?.spot ?? null, explain: k.explain, proof: k.proof, ...(isFollowUp(i) ? { followUp: true } : {}),
    })),
    flags: flagResults,
    indicatorMath,
    clears: keyClears.map((c, i) => ({ spots: c.spots, reason: c.reason, explain: c.explain, found: clearFound.has(i), foundOn: clearFound.get(i) ?? null })),
    clearMarks,
    clearBonus,
    actions,
    ...(scopeRows ? { scope: scopeRows } : {}),
    ...(firstOn ? { firstStep: { chosen: sub.first && choices.has(sub.first) ? sub.first : null, right: firstRight, accepted: key.firstStep!.actions, explain: key.firstStep!.explain } } : {}),
    skills: key.skills,
  };
}

export type SpotMark = "hit" | "missed" | "decoy" | "benign" | "bonus" | "cleared";

/**
 * Debrief marks on the artifact. A found indicator is marked only on the spot the learner
 * flagged (`foundOn`); a missed one only on its first spot, so one miss is one mark.
 */
export function spotMarks(r: PhishGradeResult): Record<string, SpotMark> {
  const m: Record<string, SpotMark> = {};
  for (const ind of r.indicators) {
    if (ind.found && ind.foundOn) m[ind.foundOn] = ind.weight === "bonus" && m[ind.foundOn] !== "hit" ? "bonus" : "hit";
  }
  // A right flag on a second spot of an indicator already found is still a right flag.
  for (const f of r.flags) {
    if (f.outcome === "hit" || f.outcome === "hit_wrong_type") m[f.spot] = "hit";
    else if (f.outcome === "bonus" && !m[f.spot]) m[f.spot] = "bonus";
  }
  for (const ind of r.indicators) {
    if (!ind.found && ind.weight === "required" && ind.spots[0] && !m[ind.spots[0]]) m[ind.spots[0]] = "missed";
  }
  for (const c of r.clearMarks) {
    if (c.outcome === "indicator") continue;
    if (!m[c.spot] && (c.outcome === "right" || c.outcome === "right_spot")) m[c.spot] = "cleared";
  }
  for (const f of r.flags) if ((f.outcome === "decoy" || f.outcome === "benign") && !m[f.spot]) m[f.spot] = f.outcome;
  return m;
}

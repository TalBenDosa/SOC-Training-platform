/**
 * Solo pools round (2026-12-12), identity and mail: single-player attacks told from the records the company's
 * own identity provider, mail platform and firewall wrote. No tooling, no commands.
 *
 *  1. okta-smish-lookalike-push-denied (foundation, Okta shops)
 *     A text message sends an employee to a lookalike "<company>-sso" page; the password typed there is accepted
 *     by Okta from a hosting address, two Okta Verify pushes follow and the employee rejects both, then reports
 *     the text to the service desk. The text and the lookalike page leave no record in the company's logs.
 *     Look-alike: the same employee's own morning sign-in from the office with an approved push.
 *     Reference: CISA and FBI advisory AA23-320A, Scattered Spider (SMS phishing, "targetsname-sso" domains,
 *     MFA push requests); Okta, System Log queries for attempted account takeover.
 *
 *  2. entra-password-spray-smart-lockout (foundation, Entra shops)
 *     One outside address tries one password against many accounts: 50126 for most, Smart Lockout (50053) on
 *     one, and on one account the password is right and the sign-in stops at the MFA requirement (50074): a
 *     password compromise without an account compromise. Look-alike: an employee mistyping their own password
 *     at the office before signing in. Reference: Microsoft Learn, Password spray investigation playbook.
 *     okta-password-spray-one-hit is the same attack at the Okta shops (same family, other companies): nine
 *     INVALID_CREDENTIALS from one address, then a policy CHALLENGE for the one account whose password was right
 *     and a push its owner rejects. Reference: Microsoft password spray playbook; Okta idp card section 3.3.
 *
 *  3. m365-inbox-rule-foreign-signin (foundation, Entra and Microsoft 365 shops)
 *     A sign-in from a hosting address in another country, with MFA satisfied by a claim in the token, is
 *     followed from the same session by an inbox rule that moves mail mentioning invoices and payments to
 *     Archive and marks it read; Defender for Cloud Apps raises "Suspicious inbox manipulation rule".
 *     Look-alike: the same user's own newsletter rule, created from the office. Reference: Microsoft Security
 *     blog, "Detecting and mitigating a multi-stage AiTM phishing and BEC campaign" (2023-06-08); T1564.008.
 *
 *     okta-m365-inbox-rule-foreign-signin is the same attack at an Okta shop on Microsoft 365 (quantumbank): the
 *     sign-in and the app sign-in are Okta's, the rule is Exchange's. One family: never dealt to one company twice.
 *
 *  4. credential-phish-mfa-denied (foundation, Entra and Microsoft 365 shops)
 *     A "shared document" mail sends a finance employee to a lookalike sign-in page; the firewall logs the visit,
 *     and minutes later the right password is used from an outside address and the employee declines the MFA
 *     prompt twice (500121), then reports it. Look-alike: a supplier's real document-share mail the same user
 *     opens with no sign-in after it. Reference: Microsoft Learn, Password spray investigation playbook
 *     ("successful password but failed MFA"); MITRE ATT&CK T1566.002.
 *
 *  5. okta-helpdesk-reset-super-admin (advanced, Okta shops)
 *     A caller convinces the service desk to reset all factors of an Okta administrator; the caller enrolls a
 *     new Okta Verify from an outside address, signs in, grants Super Administrator to a second account and
 *     creates an API token. Look-alike: the same desk resetting an employee's factors after a manager callback,
 *     then the employee enrolling from the office. Reference: Okta Security, "Cross-Tenant Impersonation:
 *     Prevention and Detection" (2023-08-31); Okta, System Log queries for attempted account takeover.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { entraSignIn } from "@/lib/sim/emitters/entra";
import { m365Operation } from "@/lib/sim/emitters/m365";
import { oktaAuthFailure, oktaMfa, oktaPolicyChallenge, oktaSignIn } from "@/lib/sim/emitters/okta";
import { mailClick, mailDelivered } from "@/lib/sim/scenario-packs/corroboratingTelemetry.events";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, authoredFor, benign, sentinel, ticket, web, withIncident } from "../ai-stories/wave4-shared";
import { oktaAppSso, oktaEvent } from "./shared";

/** Rows in time order: an alert authored next to the case it opens still lands at its own minute. */
const byTime = (rows: TelemetryEvent[]) => [...rows].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();
const OKTA_SHOPS = ["rocketstack", "quantumbank"];
const ENTRA_SHOPS = ["nexacorp", "medcore", "globallogis"];
const CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const EDGE_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.3537.71";
const UA_SPRAY = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

// ══════════════════════════════════════════════════════════════════════════════
// 1. okta-smish-lookalike-push-denied
// ══════════════════════════════════════════════════════════════════════════════
function oktaSmish(): TelemetryEvent[] {
  const T = at("2026-11-19T16:40:00Z");
  const v = "l.brandt@nexacorp.com";
  const outside = "203.0.113.198";
  const office = { companyId: CX, user: v, srcIp: OFFICE_EGRESS, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", sessionId: "102offL7mQ2wXc9Rt4Kp1sZ8y" };
  const away = { companyId: CX, user: v, srcIp: outside, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", isProxy: false, sessionId: "102awyD3nV8pQk2Lm7Wx4cR1t", geo: { country: "Netherlands", city: "Amsterdam" } };
  return withIncident(byTime([
    // Look-alike: the employee's own morning sign-in from the office.
    benign(oktaPolicyChallenge({ ...office, id: "osm00", ts: T(-470), severity: "low",
      description: `Okta sign-on policy CHALLENGE for ${v} from the office egress: password accepted, second factor required.` }),
      "The employee's own first sign-in of the day, from the office, on the corporate laptop."),
    benign(oktaMfa({ ...office, id: "osm01", ts: T(-469.8), result: "sent", severity: "low",
      description: `Okta Verify push sent to ${v} for the sign-in from the office egress.` }),
      "The push for the employee's own office sign-in."),
    benign(oktaMfa({ ...office, id: "osm02", ts: T(-469.5), result: "approved", severity: "low",
      description: `${v} approved the Okta Verify push for the sign-in from the office egress.` }),
      "Approved within seconds by the employee who started the sign-in."),
    // The lookalike page passes the password on: accepted from a hosting address, two pushes, both rejected.
    oktaPolicyChallenge({ ...away, id: "osm03", ts: T(0), severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `Okta sign-on policy CHALLENGE for ${v} from ${outside}: the password was accepted and a second factor was required.` }),
    oktaMfa({ ...away, id: "osm04", ts: T(0.2), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `Okta Verify push sent to ${v} for the sign-in from ${outside}.` }),
    oktaMfa({ ...away, id: "osm05", ts: T(0.8), result: "denied", severity: "medium", mitre: "T1621", tactic: "Credential Access",
      description: `${v} rejected the Okta Verify push for the sign-in from ${outside}.` }),
    oktaMfa({ ...away, id: "osm06", ts: T(1.9), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `A second Okta Verify push was sent to ${v} for a sign-in from ${outside}.` }),
    oktaMfa({ ...away, id: "osm07", ts: T(2.4), result: "denied", severity: "medium", mitre: "T1621", tactic: "Credential Access",
      description: `${v} rejected the second Okta Verify push for the sign-in from ${outside}.` }),
    ticket({ id: "osm08", ts: T(9), mitre: "T1621", tactic: "Credential Access", number: "INC0092871", state: "New", caller: v, severity: "medium",
      shortDescription: "Text message about my sign-in, then two approval prompts I did not start", eventType: "policy_modification",
      description: "ServiceNow incident INC0092871 from l.brandt: a text message said the company sign-in would be suspended and linked to nexacorp-sso.example; l.brandt typed the password there, then rejected two Okta Verify prompts that followed." }),
    sentinel({ id: "osm09", ts: T(3.2), user: v, srcIp: outside, alertName: "Okta Verify pushes denied for one user from an unfamiliar address", severity: "medium",
      mitre: "T1621", tactic: "Credential Access", subject: "signin",
      detail: "The user denied consecutive Okta Verify pushes for sign-ins that passed the password from an address not seen for this user in 30 days.",
      extendedProperties: { UserPrincipalName: v, IPAddress: outside, DeniedPushes: 2 },
      description: `Sentinel analytic: ${v} denied 2 Okta Verify pushes for sign-ins from ${outside}, an address not seen for this user; the password had been accepted.` }),
  ]), "inc:solo-pools:okta-smish-lookalike-push-denied");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. entra-password-spray-smart-lockout
// ══════════════════════════════════════════════════════════════════════════════
function entraSpray(): TelemetryEvent[] {
  const T = at("2026-11-23T03:10:00Z");
  const sprayer = "198.51.100.245";
  const sprayerGeo = { country: "Netherlands", city: "Amsterdam" };
  const targets = ["a.romero", "b.walsh", "c.duarte", "e.lindgren", "f.osei", "g.marino", "h.novak", "j.keller", "m.haas", "n.petrov"].map(u => `${u}@nexacorp.com`);
  const locked = "e.lindgren@nexacorp.com", hit = "j.keller@nexacorp.com";
  // The look-alike is the same account the spray guesses: its owner's own office sign-in sets the baseline.
  const typo = hit;
  const fail = (id: string, min: number, user: string, code: string, extra?: Partial<Parameters<typeof entraSignIn>[0]>) => entraSignIn({
    companyId: CX, id, ts: T(min), user, srcIp: sprayer, result: "failure", errorCode: code, app: "OfficeHome", userAgent: UA_SPRAY, os: "Windows 10", browser: "Chrome 120.0.0",
    managed: false, compliant: false, geo: sprayerGeo, severity: code === "50126" ? "low" : "medium", mitre: "T1110.003", tactic: "Credential Access",
    description: `Entra ID sign-in failure ${code} for ${user} to OfficeHome from ${sprayer}.`, ...extra,
  });
  const rows: TelemetryEvent[] = [
    // Look-alike: an employee mistypes their own password at the office, then signs in.
    benign(entraSignIn({ companyId: CX, id: "eps00", ts: T(-300), user: typo, srcIp: OFFICE_EGRESS, result: "failure", errorCode: "50126", app: "OfficeHome", userAgent: EDGE_WIN, os: "Windows 10", browser: "Edge 141.0.0",
      managed: true, compliant: true, severity: "low",
      description: `Entra ID sign-in failure 50126 for ${typo} to OfficeHome from the office egress, on a compliant device.` }),
      "The account owner mistyping their own password once at the office, on their compliant laptop, then signing in."),
    benign(entraSignIn({ companyId: CX, id: "eps01", ts: T(-299.5), user: typo, srcIp: OFFICE_EGRESS, app: "OfficeHome", userAgent: EDGE_WIN, os: "Windows 10", browser: "Edge 141.0.0",
      managed: true, compliant: true, mfa: true, severity: "low",
      description: `Entra ID sign-in success for ${typo} to OfficeHome from the office egress with MFA, on a compliant device.` }),
      "The same employee's successful sign-in seconds later, with MFA, from the same office and device."),
  ];
  targets.forEach((u, i) => {
    if (u === hit) return;
    rows.push(fail(`eps${String(2 + i).padStart(2, "0")}`, i * 0.35, u, "50126"));
  });
  rows.push(fail("eps12", 3.6, locked, "50053", { description: `Entra ID sign-in failure 50053 for ${locked} to OfficeHome from ${sprayer}, the second try at this account from this address: Entra ID blocked it (50053 is returned for a locked account and for a sign-in from an address with repeated failed sign-ins).` }));
  rows.push(fail("eps13", 3.9, hit, "50074", { severity: "high", mitre: "T1110.003", description: `Entra ID sign-in for ${hit} to OfficeHome from ${sprayer} interrupted with 50074: the password was accepted and MFA was required.` }));
  rows.push(sentinel({ id: "eps14", ts: T(8), user: hit, srcIp: sprayer, alertName: "Failed sign-ins across many accounts from one address", severity: "medium",
    mitre: "T1110.003", tactic: "Credential Access", subject: "signin",
    detail: "One IP address failed sign-in to nine accounts within five minutes; one further account from the same address passed the password and stopped at MFA.",
    extendedProperties: { IPAddress: sprayer, FailedAccounts: 9, ErrorCodes: ["50126", "50053"], InterruptedAccount: hit },
    description: `Sentinel analytic: ${sprayer} failed sign-in to nine accounts; ${hit} from the same address passed the password and stopped at MFA (50074).` }));
  rows.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
  return withIncident(rows, "inc:solo-pools:entra-password-spray-smart-lockout");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2b. okta-password-spray-one-hit (the Okta shops' telling of the same spray)
// ══════════════════════════════════════════════════════════════════════════════
function oktaSpray(): TelemetryEvent[] {
  const T = at("2026-11-26T02:40:00Z");
  const sprayer = "198.51.100.98";
  const geo = { country: "Germany", city: "Frankfurt am Main" };
  const targets = ["d.kowalski", "i.berger", "k.lund", "o.amari", "p.silva", "r.ivers", "t.moreno", "u.hale", "v.costa", "w.yildiz"].map(u => `${u}@nexacorp.com`);
  const hit = "t.moreno@nexacorp.com";
  const office = { companyId: CX, user: hit, srcIp: OFFICE_EGRESS, userAgent: EDGE_WIN, os: "Windows", browser: "EDGE", sessionId: "102tmoK2vR8pXq4Lz6Wc1nB3d" };
  const away = { companyId: CX, user: hit, srcIp: sprayer, userAgent: UA_SPRAY, os: "Windows", browser: "CHROME", isProxy: false, sessionId: "102spyH5wN1qTk7Rm3Xv9cL2f", geo };
  const rows: TelemetryEvent[] = [
    // Look-alike: the guessed account's owner mistypes at the office, then signs in with the push.
    benign(oktaAuthFailure({ ...office, id: "ops00", ts: T(-410), severity: "low",
      description: `Okta sign-in FAILURE (INVALID_CREDENTIALS) for ${hit} from the office egress.` }),
      "The account owner mistyping their own password once at the office."),
    benign(oktaPolicyChallenge({ ...office, id: "ops01", ts: T(-409.6), severity: "low",
      description: `Okta sign-on policy CHALLENGE for ${hit} from the office egress: password accepted, second factor required.` }),
      "The same employee's second try at the office, password right."),
    benign(oktaMfa({ ...office, id: "ops02", ts: T(-409.4), result: "approved", severity: "low",
      description: `${hit} approved the Okta Verify push for the sign-in from the office egress.` }),
      "The employee approving their own push at their desk."),
  ];
  targets.forEach((u, i) => {
    if (u === hit) return;
    rows.push(oktaAuthFailure({ companyId: CX, user: u, srcIp: sprayer, userAgent: UA_SPRAY, os: "Windows", browser: "CHROME", isProxy: false, geo,
      id: `ops${String(10 + i)}`, ts: T(i * 0.3), severity: "low", mitre: "T1110.003", tactic: "Credential Access",
      description: `Okta sign-in FAILURE (INVALID_CREDENTIALS) for ${u} from ${sprayer}.` }));
  });
  rows.push(
    oktaPolicyChallenge({ ...away, id: "ops30", ts: T(1.9), severity: "high", mitre: "T1110.003", tactic: "Credential Access",
      description: `Okta sign-on policy CHALLENGE for ${hit} from ${sprayer}: password accepted, second factor required.` }),
    oktaMfa({ ...away, id: "ops31", ts: T(2), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "medium",
      description: `Okta Verify push sent to ${hit} for the sign-in from ${sprayer}.` }),
    oktaMfa({ ...away, id: "ops32", ts: T(2.6), mitre: "T1621", tactic: "Credential Access", result: "denied", severity: "medium",
      description: `${hit} rejected the Okta Verify push for the sign-in from ${sprayer}.` }),
  );
  rows.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
  rows.push(sentinel({ id: "ops40", ts: T(6), user: hit, srcIp: sprayer, alertName: "Failed Okta sign-ins across many accounts from one address", severity: "medium",
    mitre: "T1110.003", tactic: "Credential Access", subject: "signin",
    detail: "One IP address failed Okta sign-in to many accounts within minutes; one account from the same address passed the password and was sent a push.",
    extendedProperties: { IPAddress: sprayer, FailedAccounts: targets.length - 1, PasswordAccepted: hit },
    description: `Sentinel analytic: ${sprayer} failed Okta sign-in to ${targets.length - 1} accounts; ${hit} from the same address passed the password and was sent an Okta Verify push.` }));
  return withIncident(rows, "inc:solo-pools:okta-password-spray-one-hit");
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. m365-inbox-rule-foreign-signin
// ══════════════════════════════════════════════════════════════════════════════
function inboxRule(): TelemetryEvent[] {
  const T = at("2026-11-24T05:50:00Z");
  const v = "t.verhoeven@nexacorp.com";
  const outside = "192.0.2.155";
  const session = "7c2e91b4-5d0a-4f6e-a1c8-3b9d27e0f514";
  return withIncident([
    // Look-alike: the user's own newsletter rule, made from the office the week before.
    benign(m365Operation({ companyId: CX, id: "mir00", ts: T(-600), user: v, operation: "New-InboxRule", workload: "Exchange", srcIp: OFFICE_EGRESS, severity: "low",
      extra: { "Parameters.Name": "Newsletters", "Parameters.SubjectOrBodyContainsWords": "newsletter;digest;webinar", "Parameters.MoveToFolder": "Newsletters", "Parameters.MarkAsRead": "True" },
      description: `Unified audit log: New-InboxRule for ${v} from the office egress, rule named Newsletters, moves mail mentioning newsletter, digest or webinar to Newsletters and marks it read.` }),
      "The user's own tidy-up rule, named for what it does, made from the office on the managed laptop."),
    entraSignIn({ companyId: CX, id: "mir01", ts: T(0), user: v, srcIp: outside, app: "OfficeHome", mfa: true, isInteractive: true, userAgent: CHROME_WIN, os: "Windows 10", browser: "Chrome 141.0.0",
      managed: false, compliant: false, geo: { country: "United States", city: "New York" }, sessionId: session, riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], authStepResultDetail: "MFA requirement satisfied by claim in the token",
      severity: "medium", mitre: "T1550.004", tactic: "Lateral Movement",
      description: `Entra ID sign-in for ${v} to OfficeHome from ${outside}, MFA satisfied by a claim in the token, unmanaged device, risk event unfamiliarFeatures.` }),
    m365Operation({ companyId: CX, id: "mir02", ts: T(4), user: v, operation: "New-InboxRule", workload: "Exchange", srcIp: outside, sessionId: session, severity: "high",
      mitre: "T1564.008", tactic: "Stealth",
      extra: { "Parameters.Name": ".", "Parameters.SubjectOrBodyContainsWords": "invoice;payment;remittance;bank", "Parameters.MoveToFolder": "Archive", "Parameters.MarkAsRead": "True" },
      description: `Unified audit log: New-InboxRule for ${v} from ${outside}, rule named '.', moves mail mentioning invoice, payment, remittance or bank to Archive and marks it read.` }),
    sentinel({ id: "mir03", ts: T(9), user: v, srcIp: outside, alertName: "Suspicious inbox manipulation rule", severity: "medium", alertKind: "mcas",
      mitre: "T1564.008", tactic: "Stealth",
      detail: "The user created an inbox rule that moves messages to Archive and marks them read, from an address not seen for this user.",
      extendedProperties: { UserPrincipalName: v, IPAddress: outside, RuleName: ".", MoveToFolder: "Archive" },
      description: `Defender for Cloud Apps alert in Sentinel: suspicious inbox manipulation rule by ${v} from ${outside}, moving mail to Archive and marking it read.` }),
  ], "inc:solo-pools:m365-inbox-rule-foreign-signin");
}

/** The same attack at an Okta shop on Microsoft 365: the sign-in is Okta's, the rule is Exchange's. */
function inboxRuleOkta(): TelemetryEvent[] {
  const T = at("2026-11-24T05:50:00Z");
  const v = "t.verhoeven@nexacorp.com";
  const outside = "203.0.113.249";
  const okta = { companyId: CX, user: v, srcIp: outside, sessionId: "102vrhB8nT4wQx6Lm2Zp9cK3d", userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", geo: { country: "Netherlands", city: "Amsterdam" } };
  return withIncident([
    benign(m365Operation({ companyId: CX, id: "mio00", ts: T(-600), user: v, operation: "New-InboxRule", workload: "Exchange", srcIp: OFFICE_EGRESS, severity: "low",
      extra: { "Parameters.Name": "Newsletters", "Parameters.SubjectOrBodyContainsWords": "newsletter;digest;webinar", "Parameters.MoveToFolder": "Newsletters", "Parameters.MarkAsRead": "True" },
      description: `Unified audit log: New-InboxRule for ${v} from the office egress, rule named Newsletters, moves mail mentioning newsletter, digest or webinar to Newsletters and marks it read.` }),
      "The user's own tidy-up rule, named for what it does, made from the office on the managed laptop."),
    oktaSignIn({ ...okta, id: "mio01", ts: T(0), mfaUsed: true, severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `Okta session started for ${v} from ${outside}, a hosting address in another country, with an approved push.` }),
    oktaAppSso({ ...okta, id: "mio02", ts: T(1), app: "Microsoft Office 365", severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `${v}'s Okta session from ${outside} signed in to Microsoft Office 365.` }),
    m365Operation({ companyId: CX, id: "mio03", ts: T(4), user: v, operation: "New-InboxRule", workload: "Exchange", srcIp: outside, severity: "high",
      mitre: "T1564.008", tactic: "Stealth",
      extra: { "Parameters.Name": ".", "Parameters.SubjectOrBodyContainsWords": "invoice;payment;remittance;bank", "Parameters.MoveToFolder": "Archive", "Parameters.MarkAsRead": "True" },
      description: `Unified audit log: New-InboxRule for ${v} from ${outside}, rule named '.', moves mail mentioning invoice, payment, remittance or bank to Archive and marks it read.` }),
    sentinel({ id: "mio04", ts: T(9), user: v, srcIp: outside, alertName: "Suspicious inbox manipulation rule", severity: "medium", alertKind: "mcas",
      mitre: "T1564.008", tactic: "Stealth",
      detail: "The user created an inbox rule that moves messages to Archive and marks them read, from an address not seen for this user.",
      extendedProperties: { UserPrincipalName: v, IPAddress: outside, RuleName: ".", MoveToFolder: "Archive" },
      description: `Defender for Cloud Apps alert in Sentinel: suspicious inbox manipulation rule by ${v} from ${outside}, moving mail to Archive and marking it read.` }),
  ], "inc:solo-pools:okta-m365-inbox-rule-foreign-signin");
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. credential-phish-mfa-denied
// ══════════════════════════════════════════════════════════════════════════════
function credPhish(): TelemetryEvent[] {
  const young = (e: TelemetryEvent): TelemetryEvent => ({ ...e, raw: { ...e.raw, "domain.registration_age_days": 4 } });
  const T = at("2026-11-26T08:20:00Z");
  const v = "p.santos@nexacorp.com";
  const desk = { host: "WS-FIN-2217", ip: "10.10.22.17", user: v };
  const outside = "198.51.100.246";
  const outsideGeo = { country: "United States", city: "New York" };
  const lureDomain = "docs-share-portal.example";
  const lure = `https://${lureDomain}/s/q4-bonus-schedule`;
  const realDomain = "files.harbourline-audit.example";
  const real = `https://${realDomain}/share/2026-q4-confirmations`;
  const INC = "inc:solo-pools:credential-phish-mfa-denied";
  return withIncident(byTime([
    // Look-alike: the external auditor's real document-share mail, opened, with no sign-in after it.
    benign(mailDelivered({ id: "cph00", ts: T(-140), incidentId: INC, user: v, sender: "confirmations@harbourline-audit.example", headerFrom: "\"Harbourline Audit\" <confirmations@harbourline-audit.example>",
      subject: "Q4 balance confirmations: document shared with you", messageId: "<5e2a90d1c7b4@harbourline-audit.example>", senderIp: "192.0.2.156", qid: "8Bc21D4E70",
      url: real, urlRewritten: real, domain: realDomain, spf: "pass", dkim: "pass", dmarc: "pass", phishScore: 3, spamScore: 5, severity: "low",
      description: `A document-share notice from the external auditor Harbourline Audit was delivered to ${desk.user}, linking to ${realDomain}.` }),
      "The external auditor's own file-share notice, from its usual domain, at audit season. The link opens the auditor's portal and no Microsoft sign-in follows."),
    benign({ ...mailClick({ id: "cph01", ts: T(-131), incidentId: INC, user: v, sender: "confirmations@harbourline-audit.example", messageId: "<5e2a90d1c7b4@harbourline-audit.example>", qid: "8Bc21D4E70",
      url: real, domain: realDomain, clickIp: OFFICE_EGRESS, userAgent: EDGE_WIN, severity: "low",
      description: `${v} opened the auditor's share link to ${realDomain} from the office.` }) },
      "The user opening the auditor's share link; nothing follows it."),
    mailDelivered({ id: "cph02", ts: T(0), incidentId: INC, user: v, sender: "noreply@docs-share-portal.example", headerFrom: "\"Document Center\" <noreply@docs-share-portal.example>",
      subject: "Q4 bonus schedule shared with you", messageId: "<b71c04e9a352@docs-share-portal.example>", senderIp: "192.0.2.158", qid: "8Bc21D9F11",
      url: lure, urlRewritten: lure, domain: lureDomain, spf: "pass", dkim: "pass", dmarc: "none", phishScore: 41, spamScore: 12, severity: "medium", mitre: "T1566.002", tactic: "Initial Access",
      description: `A document-share notice titled Q4 bonus schedule was delivered to ${v} from noreply@docs-share-portal.example, linking to ${lureDomain}.` }),
    { ...mailClick({ id: "cph03", ts: T(6), incidentId: INC, user: v, sender: "noreply@docs-share-portal.example", messageId: "<b71c04e9a352@docs-share-portal.example>", qid: "8Bc21D9F11",
      url: lure, domain: lureDomain, clickIp: OFFICE_EGRESS, userAgent: EDGE_WIN,
      description: `${v} followed the Q4 bonus schedule link to ${lureDomain} from the office.` }), mitre_technique: "T1204.001", mitre_tactic: "Execution" },
    // The lure host was registered days before the mail (the firewall's newly-registered-domain category): the
    // age the threat-intel lookup reads (iocIntel, domain.registration_age_days), so WHOIS agrees with the category.
    young(web(desk, { id: "cph04", ts: T(6.1), url: lure, domain: lureDomain, category: "newly-registered-domain", method: "GET", action: "alert", status: 200, dstIp: "192.0.2.181", bytesIn: 38_410, bytesOut: 1_220,
      userAgent: EDGE_WIN, severity: "medium", mitre: "T1566.002", tactic: "Initial Access",
      description: `Firewall URL log: ${desk.host} browsed ${lureDomain}, category newly-registered-domain, allowed with an alert.` })),
    young(web(desk, { id: "cph05", ts: T(7.2), url: `https://${lureDomain}/s/q4-bonus-schedule/verify`, domain: lureDomain, category: "newly-registered-domain", method: "POST", action: "alert", status: 302, dstIp: "192.0.2.181", bytesIn: 640, bytesOut: 2_310,
      userAgent: EDGE_WIN, severity: "medium", mitre: "T1056.003", tactic: "Credential Access",
      description: `Firewall URL log: ${desk.host} posted a form to ${lureDomain}/s/q4-bonus-schedule/verify.` })),
    entraSignIn({ companyId: CX, id: "cph06", ts: T(8), user: v, srcIp: outside, result: "failure", errorCode: "500121", app: "OfficeHome", userAgent: CHROME_WIN, os: "Windows 10", browser: "Chrome 141.0.0",
      managed: false, compliant: false, geo: outsideGeo, severity: "high", mitre: "T1078", tactic: "Initial Access",
      description: `Entra ID sign-in for ${v} to OfficeHome from ${outside}: the password was accepted, and the MFA request failed with 500121.` }),
    entraSignIn({ companyId: CX, id: "cph07", ts: T(9.5), user: v, srcIp: outside, result: "failure", errorCode: "500121", app: "OfficeHome", userAgent: CHROME_WIN, os: "Windows 10", browser: "Chrome 141.0.0",
      managed: false, compliant: false, geo: outsideGeo, severity: "high", mitre: "T1078", tactic: "Initial Access",
      description: `A second Entra ID sign-in for ${v} to OfficeHome from ${outside} with the right password failed at MFA with 500121.` }),
    ticket({ id: "cph08", ts: T(16), mitre: "T1566.002", tactic: "Initial Access", number: "INC0093355", state: "New", caller: v, severity: "medium",
      shortDescription: "Two sign-in approval requests I did not start after opening a shared document", eventType: "policy_modification",
      description: "ServiceNow incident INC0093355 from p.santos: after opening a shared Q4 bonus schedule and entering the work password on the page, two sign-in approval requests arrived; p.santos declined both." }),
    sentinel({ id: "cph09", ts: T(11), user: v, srcIp: outside, alertName: "Password accepted then MFA denied from an unfamiliar address", severity: "medium",
      mitre: "T1078", tactic: "Initial Access", subject: "signin",
      detail: "Sign-ins passed the password and were stopped at MFA (500121) from an address not seen for this user, minutes after the user clicked a link in an email.",
      extendedProperties: { UserPrincipalName: v, IPAddress: outside, ResultType: "500121" },
      description: `Sentinel analytic: ${v}'s password was accepted from ${outside}, an address not seen for this user, and the sign-ins stopped at MFA (500121).` }),
  ]), INC);
}

// ══════════════════════════════════════════════════════════════════════════════
// 5. okta-helpdesk-reset-super-admin (Okta shops)
// ══════════════════════════════════════════════════════════════════════════════
function helpdeskReset(): TelemetryEvent[] {
  const T = at("2026-11-27T14:05:00Z");
  const admin = "y.tanaka@nexacorp.com";
  const desk = "o.mensah@nexacorp.com";
  const staff = "w.gray@nexacorp.com";
  const second = "s.ivanova@nexacorp.com";
  const outside = "203.0.113.236";
  const deskCtx = { companyId: CX, user: desk, srcIp: OFFICE_EGRESS, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", sessionId: "102dskH4rT8wQm2Zp6Lx3cV9n" };
  const adm = { companyId: CX, user: admin, srcIp: outside, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", sessionId: "102admK9pW3xRn7Tq1Zc5vB2m", geo: { country: "Poland", city: "Warsaw" } };
  const staffCtx = { companyId: CX, user: staff, srcIp: OFFICE_EGRESS, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", sessionId: "102stfJ2mQ8vLx4Rp9Wn6cT3z" };
  return withIncident(byTime([
    // Look-alike: a verified reset for an employee with a new phone, then enrollment from the office.
    benign(ticket({ id: "ohr00", ts: T(-180), number: "INC0092204", state: "Resolved", caller: staff, severity: "low",
      shortDescription: "New phone: Okta Verify needs to be set up again", eventType: "account_modify",
      extra: { "servicenow.u_identity_verification": "Manager callback", "servicenow.u_verification_result": "Verified" },
      description: "ServiceNow incident INC0092204 (Resolved): w.gray has a new phone; identity verified by a callback to the line manager; all factors reset." }),
      "A routine new-phone request, verified by a callback to the employee's manager before the reset."),
    benign(oktaEvent({ ...deskCtx, id: "ohr01", ts: T(-176), eventType: "user.mfa.factor.reset_all", displayMessage: "Reset all factors for user", event_type: "account_modify",
      targetAlternateId: staff, severity: "low",
      description: `Okta: ${desk} reset all factors for ${staff} from the office egress.` }),
      "The service desk resetting the factors named in the verified ticket, from the office."),
    benign(oktaEvent({ ...staffCtx, id: "ohr02", ts: T(-161), eventType: "user.mfa.factor.activate", displayMessage: "Activate factor or authenticator enrollment method for user", event_type: "account_modify",
      severity: "low",
      description: `Okta: ${staff} enrolled Okta Verify from the office egress.` }),
      "The employee enrolling the new phone from the office, minutes after the verified reset."),
    // The call: an administrator's factors reset on an unverified request.
    ticket({ id: "ohr03", ts: T(0), mitre: "T1684.001", tactic: "Stealth", number: "INC0093402", state: "Resolved", caller: admin, severity: "low",
      shortDescription: "Lost phone, cannot approve Okta sign-in", eventType: "account_modify",
      extra: { "servicenow.u_identity_verification": "Employee ID and manager name", "servicenow.u_verification_result": "Verified" },
      description: "ServiceNow incident INC0093402 (Resolved): a caller identified as y.tanaka (IT, Okta administrator) reported a lost phone; verified by employee ID and manager name; all factors reset." }),
    oktaEvent({ ...deskCtx, id: "ohr04", ts: T(3), eventType: "user.mfa.factor.reset_all", displayMessage: "Reset all factors for user", event_type: "account_modify",
      targetAlternateId: admin, severity: "medium", mitre: "T1098", tactic: "Persistence",
      description: `Okta: ${desk} reset all factors for ${admin} from the office egress.` }),
    oktaPolicyChallenge({ ...adm, id: "ohr05", ts: T(9), severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `Okta sign-on policy CHALLENGE for ${admin} from ${outside}: password accepted, a factor required and none enrolled.` }),
    oktaEvent({ ...adm, id: "ohr06", ts: T(10), eventType: "user.mfa.factor.activate", displayMessage: "Activate factor or authenticator enrollment method for user", event_type: "account_modify",
      severity: "high", mitre: "T1098.005", tactic: "Persistence",
      description: `Okta: ${admin} enrolled Okta Verify from ${outside}.` }),
    oktaSignIn({ ...adm, id: "ohr07", ts: T(10.5), mfaUsed: true, severity: "high", mitre: "T1078", tactic: "Initial Access",
      description: `Okta session started for ${admin} from ${outside} with the newly enrolled Okta Verify.` }),
    oktaEvent({ ...adm, id: "ohr08", ts: T(14), eventType: "user.account.privilege.grant", displayMessage: "Grant user privilege", event_type: "privilege_escalation",
      targetAlternateId: second, targetDisplayName: "Super Administrator", severity: "high", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `Okta: ${admin} granted Super Administrator to ${second} from ${outside}.` }),
    oktaEvent({ ...adm, id: "ohr09", ts: T(17), eventType: "system.api_token.create", displayMessage: "Create API token", event_type: "account_modify",
      targetDisplayName: "directory-sync-02", severity: "high", mitre: "T1098.001", tactic: "Persistence",
      description: `Okta: ${admin} created the API token directory-sync-02 from ${outside}.` }),
    sentinel({ id: "ohr10", ts: T(15), user: admin, srcIp: outside, alertName: "Okta administrator role granted from an unfamiliar address", severity: "high",
      mitre: "T1098.003", tactic: "Persistence", subject: "identity",
      detail: "An Okta account granted an administrator role from an address not seen for that account, within minutes of its password and factor reset.",
      extendedProperties: { Actor: admin, IPAddress: outside, OktaEventType: "user.account.privilege.grant" },
      description: `Sentinel analytic: ${admin} granted an Okta administrator role from ${outside}, an address not seen for this account, minutes after the account's reset.` }),
  ]), "inc:solo-pools:okta-helpdesk-reset-super-admin");
}

export const SOLO_POOLS_IDENTITY: AiStoryDef[] = [
  { id: "okta-smish-lookalike-push-denied", title: "Password Typed into a Lookalike Sign-In Page from a Text, Then Two Pushes Rejected",
    complexity: "foundation", mode: "solo", companies: OKTA_SHOPS, officeEgress: OFFICE_EGRESS, events: authoredFor("rocketstack", oktaSmish()) },
  { id: "entra-password-spray-smart-lockout", title: "One Address Tries One Password Across Many Accounts; One Password Is Right",
    complexity: "foundation", mode: "solo", family: "password-spray-one-hit", companies: ENTRA_SHOPS, officeEgress: OFFICE_EGRESS, events: entraSpray() },
  { id: "okta-password-spray-one-hit", title: "One Address Tries One Password Across Many Okta Accounts; One Password Is Right",
    complexity: "foundation", mode: "solo", family: "password-spray-one-hit", companies: OKTA_SHOPS, officeEgress: OFFICE_EGRESS, events: authoredFor("rocketstack", oktaSpray()) },
  { id: "m365-inbox-rule-foreign-signin", title: "Sign-In from Abroad, Then an Inbox Rule Hides Payment Mail in Archive",
    complexity: "foundation", mode: "solo", family: "inbox-rule-after-foreign-signin", companies: ENTRA_SHOPS, officeEgress: OFFICE_EGRESS, events: inboxRule() },
  { id: "okta-m365-inbox-rule-foreign-signin", title: "Okta Sign-In from Abroad, Then an Inbox Rule Hides Payment Mail in Archive",
    complexity: "foundation", mode: "solo", family: "inbox-rule-after-foreign-signin", companies: ["quantumbank"], officeEgress: OFFICE_EGRESS, events: authoredFor("quantumbank", inboxRuleOkta()) },
  { id: "credential-phish-mfa-denied", title: "Shared-Document Lure Takes a Password; the Sign-In Stops at a Declined MFA Prompt",
    complexity: "foundation", mode: "solo", companies: ENTRA_SHOPS, seat: "finance", officeEgress: OFFICE_EGRESS, events: credPhish() },
  { id: "okta-helpdesk-reset-super-admin", title: "Service Desk Resets an Okta Admin's Factors; a New Super Administrator and an API Token Follow",
    complexity: "advanced", mode: "solo", companies: OKTA_SHOPS, seat: "it", officeEgress: OFFICE_EGRESS, events: authoredFor("rocketstack", helpdeskReset()) },
];

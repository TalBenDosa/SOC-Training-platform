/**
 * Learning Rooms — Batch 38
 *
 * Closes an F-09 external-audit gap: the platform's Google Workspace
 * scenarios (gws-phishing-attachment, gws-oauth-marketplace) require reading
 * Google Workspace audit records, but the platform only ever taught Microsoft 365 /
 * Exchange Online / SharePoint in depth. This room teaches the Google
 * Workspace audit-log model on its own terms and explicitly contrasts it
 * against the Microsoft 365 suite this platform already teaches.
 *
 * Rooms in this batch:
 *  1. google-workspace-security
 */

import type { TelemetryEvent } from "@/lib/sim/types";

// ===========================================================================
// ROOM — Google Workspace Security
// ===========================================================================

const oauthConsentEvent: TelemetryEvent = {
  id: "evt-gwsf-la1-001",
  ts: "2026-06-08T14:02:17.000Z",
  source: "gws",
  vendor: "Google Workspace",
  event_type: "account_modify",
  severity: "high",
  mitre_technique: "T1528",
  mitre_tactic: "Credential Access",
  user_email: "k.stensrud@medcorehealth.example",
  user_title: "Clinical Operations Manager",
  src_ip: "198.51.100.61",
  geo: { country: "United States", city: "Chicago" },
  description:
    "A token audit 'authorize' event recorded k.stensrud@medcorehealth.example granting scopes to a third-party app named FormFlow Sync.",
  // One Reports API activity (admin#reports#activity), stored by the SIEM under a gws. prefix with
  // Google's own nesting kept: gws.id.* is id{}, gws.actor.* is actor{}, gws.events is events[].
  raw: {
    "gws.kind": "admin#reports#activity",
    "gws.id.time": "2026-06-08T14:02:17.000Z",
    "gws.id.uniqueQualifier": "-6127459038812736451",
    "gws.id.applicationName": "token",
    "gws.id.customerId": "C02mq7vxr",
    "gws.actor.callerType": "USER",
    "gws.actor.email": "k.stensrud@medcorehealth.example",
    "gws.actor.profileId": "113862049571830264719",
    "gws.ownerDomain": "medcorehealth.example",
    "gws.ipAddress": "198.51.100.61",
    "gws.networkInfo.regionCode": "US",
    "gws.networkInfo.subdivisionCode": "US-IL",
    "gws.events": [
      {
        type: "auth",
        name: "authorize",
        parameters: [
          { name: "client_id", value: "719402883561-q8m3k7n2p9r4t6u1v0w5x8y3z2a7b6c1.apps.googleusercontent.com" },
          { name: "app_name", value: "FormFlow Sync" },
          { name: "client_type", value: "WEB" },
          {
            name: "scope",
            multiValue: [
              "https://www.googleapis.com/auth/calendar",
              "https://www.googleapis.com/auth/drive",
              "openid",
              "https://www.googleapis.com/auth/userinfo.email",
            ],
          },
        ],
      },
    ],
  },
};

const driveDownloadBurstEvent: TelemetryEvent = {
  id: "evt-gwsf-la2-001",
  ts: "2026-06-08T14:19:04.000Z",
  source: "gws",
  vendor: "Google Workspace",
  event_type: "cloud_storage_access",
  severity: "high",
  mitre_technique: "T1530",
  mitre_tactic: "Collection",
  user_email: "k.stensrud@medcorehealth.example",
  src_ip: "203.0.113.14",
  geo: { country: "Netherlands", city: "Amsterdam" },
  file: {
    name: "Patient_Intake_Q2.xlsx",
    path: "/Drive/Clinical/Q2/Patient_Intake_Q2.xlsx",
    extension: "xlsx",
    size: 5_812_224,
  },
  description:
    "The Drive audit recorded 340 download operations under k.stensrud's account within eleven minutes.",
  raw: {
    "gws.kind": "admin#reports#activity",
    "gws.id.time": "2026-06-08T14:19:04.000Z",
    "gws.id.uniqueQualifier": "4408217935561920374",
    "gws.id.applicationName": "drive",
    "gws.id.customerId": "C02mq7vxr",
    "gws.actor.callerType": "USER",
    "gws.actor.email": "k.stensrud@medcorehealth.example",
    "gws.actor.profileId": "113862049571830264719",
    "gws.ownerDomain": "medcorehealth.example",
    "gws.ipAddress": "203.0.113.14",
    "gws.networkInfo.regionCode": "NL",
    "gws.networkInfo.subdivisionCode": "NL-NH",
    "gws.events": [
      {
        type: "access",
        name: "download",
        parameters: [
          { name: "primary_event", boolValue: true },
          { name: "billable", boolValue: true },
          { name: "owner_is_shared_drive", boolValue: false },
          { name: "owner", value: "k.stensrud@medcorehealth.example" },
          { name: "doc_id", value: "1Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0" },
          { name: "doc_type", value: "msexcel" },
          { name: "is_encrypted", boolValue: false },
          { name: "doc_title", value: "Patient_Intake_Q2.xlsx" },
          { name: "visibility", value: "private" },
          { name: "originating_app_id", value: "719402883561" },
          { name: "actor_is_collaborator_account", boolValue: false },
        ],
      },
    ],
  },
};

const benignAllowlistedGrantEvent: TelemetryEvent = {
  id: "evt-gwsf-ac1-001",
  ts: "2026-06-06T09:40:00.000Z",
  source: "gws",
  vendor: "Google Workspace",
  event_type: "account_modify",
  severity: "informational",
  user_email: "p.duval@medcorehealth.example",
  user_title: "Executive Assistant",
  src_ip: "198.51.100.4",
  geo: { country: "United States", city: "Chicago" },
  description:
    "A token audit 'authorize' event recorded p.duval@medcorehealth.example granting the app DraftLark one Drive scope.",
  raw: {
    "gws.kind": "admin#reports#activity",
    "gws.id.time": "2026-06-06T09:40:00.000Z",
    "gws.id.uniqueQualifier": "-2290547168830412965",
    "gws.id.applicationName": "token",
    "gws.id.customerId": "C02mq7vxr",
    "gws.actor.callerType": "USER",
    "gws.actor.email": "p.duval@medcorehealth.example",
    "gws.actor.profileId": "102947730518846203157",
    "gws.ownerDomain": "medcorehealth.example",
    "gws.ipAddress": "198.51.100.4",
    "gws.networkInfo.regionCode": "US",
    "gws.networkInfo.subdivisionCode": "US-IL",
    "gws.events": [
      {
        type: "auth",
        name: "authorize",
        parameters: [
          { name: "client_id", value: "441029581763-h5j2k9l1m3n7o4p6q8r0s2t5u1v9w3x7.apps.googleusercontent.com" },
          { name: "app_name", value: "DraftLark" },
          { name: "client_type", value: "WEB" },
          { name: "scope", multiValue: ["https://www.googleapis.com/auth/drive.file"] },
        ],
      },
    ],
  },
};

const googleWorkspaceSecurityRoom = {
  id: "google-workspace-security",
  title: "Google Workspace Security",
  description:
    "The Google Workspace counterpart to this platform's Microsoft 365, Exchange Online, and SharePoint rooms: the Reports API activity model (id.applicationName, events[].type, events[].name and typed parameters), Gmail's SPF/DKIM/DMARC fields, the OAuth token audit (scopes, offline vs online access, allowlist and marketplace-verification status), the Drive sharing and download audit, the admin console audit log, and Alert Center. Includes a direct contrast against Microsoft 365 so an analyst who only knows Exchange Online and SharePoint doesn't misread a Google Workspace tenant.",
  difficulty: "intermediate" as const,
  category: "Cloud Security",
  estimatedMinutes: 60,
  xp: 385,
  icon: "📨",
  prerequisites: ["email-security", "microsoft-365-security"],
  tasks: [
    // ── Reading 1: intro ─────────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r1",
      heading: "Google Workspace in the SOC: Gmail, Drive, and the Admin Console",
      content:
        "This platform already teaches Microsoft 365 in depth: Exchange Online for mail, SharePoint and Teams for files and collaboration, Entra ID for identity. Google Workspace is Google's own answer to the same overall bundle of needs, and it is the productivity suite of choice for a large share of organizations that are not built primarily on Microsoft's stack: startups, education, healthcare systems, and many mid-market companies worldwide.\n\n" +
        "**The mental model.** Google Workspace bundles Gmail (mail), Drive (file storage and sharing), Calendar, Meet (video conferencing), and a handful of other apps under one subscription, all governed centrally through the Admin console: a single place where an administrator manages users, groups, security policy, and third-party app access for the whole organization (called, in Google's own terminology, the domain or the workspace). Every one of those apps writes its own dedicated audit trail, and this room's central job is teaching an analyst to read those trails on their own terms.\n\n" +
        "**Why an analyst who knows Microsoft 365 still needs this room.** The concepts genuinely rhyme. Mail security, file-sharing risk, OAuth consent abuse, and admin-console governance are universal SOC concerns regardless of vendor. But the field names, the event structure, and a handful of real behavioral differences do not carry over automatically. An analyst who assumes Google Workspace logs look like Exchange Online's Unified Audit Log, just with different field names sprinkled on top, will misread real evidence. This room exists specifically to prevent that.\n\n" +
        "**What this room does and does not cover.** Email-security fundamentals (what phishing looks like, what SPF/DKIM/DMARC exist to prove, how to read a suspicious message) are already taught in this platform's Email Security room, and those concepts transfer directly. What's new here is Google's own audit-log vocabulary for expressing them, the specific structure of Google's OAuth consent audit (a genuinely different and more consequential attack surface than most analysts expect), and where Google Workspace's own concepts map onto, and diverge from, the Microsoft 365 ecosystem this platform already teaches in depth.",
      checkpoint: {
        question: "An analyst who knows Microsoft 365 well is handed a Google Workspace tenant. Which part of their knowledge carries over directly?",
        options: [
          "The field names, since Workspace reuses the Unified Audit Log schema",
          "The judgment about what makes mail, sharing, OAuth or admin activity risky",
          "The event structure, since every Workspace app writes into one shared log",
          "Very little, because cloud-suite security concepts are vendor-specific",
        ],
        answer: 1,
        explanation:
          "The concepts rhyme; the schemas don't. Mail security, sharing risk, OAuth abuse and admin governance are the same SOC concerns on either suite, so that judgment transfers. The field names do not, Workspace has its own vocabulary, and neither does the structure: each Workspace app writes its own audit trail rather than one shared log. Saying very little transfers throws away exactly the judgment that does carry over.",
      },
    },
    // ── Reading 2: audit log model ─────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r2",
      heading: "The GWS Audit Log Model: id.applicationName and events[].name",
      content:
        "Google Workspace's audit activity comes from the Admin SDK Reports API, and every record is one activity resource (kind admin#reports#activity) in the exact shape activities.list returns it. Two parts of that resource work together, and understanding the pairing is the foundation for reading everything else in this room.\n\n" +
        "**id.applicationName: which log.** Inside the activity's id block sit its time (id.time, UTC with milliseconds), a uniqueQualifier, the customerId and applicationName, which names the audit log the activity came from: login (sign-in activity), admin (console configuration changes), drive (file access and sharing), token (OAuth app authorization and API activity), user_accounts (changes users make to their own account), gmail, mobile (device management), groups, and several more. Each application is a separate feed you request by name from the Reports API: an organization ingesting Google Workspace logs into a SIEM is typically pulling several of them in parallel, not one single unified feed the way Okta's System Log works.\n\n" +
        "**events[]: which action.** The activity carries an events array, usually with one element, and each element has a type, a name and a list of parameters. events[].name is the specific action: within the token log, authorize records a new OAuth consent grant, and activity records the app actually using an already-issued token to call an API. events[].type groups the names inside one log: token events have the type auth, drive file interactions (download, view, edit) have the type access, and permission changes (change_user_access, change_document_visibility) have the type acl_change. Within the admin log, specific actions like CHANGE_PASSWORD or TURN_OFF_2_STEP_VERIFICATION each get their own precise name, under types such as USER_SETTINGS.\n\n" +
        "**parameters[]: the details, each with a typed value.** Everything else about the action (the app, the file, the target user) is a parameter: a name plus exactly one typed value. value holds text, boolValue holds true or false, intValue holds a number (sent as a string), and multiValue holds a list. So a grant's app is the parameter named app_name, its permissions are the parameter named scope as a multiValue list, and a download's file is the parameter named doc_title. Admin parameter names are upper case (USER_EMAIL); login, drive and token parameter names are lower case.\n\n" +
        "**Why this structure differs from a single Operation field.** An analyst used to Microsoft 365's Unified Audit Log may expect one flat Operation field per event, covering everything from a mailbox rule change to a file share. Google Workspace instead separates 'which log' (id.applicationName) from 'which action within that log' (events[].name), so an analyst has to know which log they're looking at before an event name is fully meaningful.\n\n" +
        "**How a SIEM stores it.** Many SIEM pipelines flatten these records and rename the parts, which is exactly where analysts lose track of what Google actually sent. This room's SIEM keeps Google's own structure and only adds a gws. prefix: gws.id.applicationName is id.applicationName, gws.actor.email is actor.email, gws.ipAddress is ipAddress, and gws.events is the events array exactly as the API returned it, parameters included.\n\n" +
        "**actor and target, the same shape as elsewhere.** As in the other identity-flavored logs this platform teaches, actor.email names who performed the action and the top-level ipAddress says from where, and where relevant, parameters name what or whom the action affected: a file (doc_title), another user's account (USER_EMAIL, target_user), an application (app_name, client_id). Reading actor against the affected object is exactly as important here as it was in Okta's System Log: an admin resetting someone else's password is a different finding from an account somehow modifying its own settings unexpectedly.",
    },
    // ── Reading 3: SPF/DKIM/DMARC the GWS way ─────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r3",
      heading: "Email Authentication in Gmail: SPF, DKIM and DMARC, in Google's Own Fields",
      content:
        "The underlying concepts of SPF, DKIM and DMARC are universal. This platform's Email Security room already covers what each one actually verifies. This reading is specifically about where Gmail records the result of each check, and the one behavioral trap that catches analysts on any platform, Gmail included.\n\n" +
        "**Where the results live.** Gmail's log events (the gmail application in the Reports API, and the same records exported to BigQuery) describe each message in a message_info block, and the authentication results sit in its connection_info part: spf_pass, dkim_pass and dmarc_pass, each true or false. A companion list, authenticated_domain, names which domain each mechanism actually validated (type 1 is SPF, type 2 is DKIM), so you can see whether a passing DKIM signature belongs to the sender's own domain or to a bulk mailer's. What the log does not carry is the sending domain's published DMARC enforcement level (none, quarantine, or reject): you read that from the domain's own _dmarc DNS record. A message's spam verdict is recorded in message_info.spam_info.disposition (1 not spam, 2 spam, 3 phishing, 4 suspicious, 5 malware), with is_spam as a simple true or false.\n\n" +
        "**What a PASS on all three actually proves, and what it doesn't.** All three mechanisms together answer one specific question: did the domain that appears to have sent this message actually authorize it to be sent. They say nothing about the content of the message, and critically, nothing about whether the sending mailbox itself has been compromised. A message sent from a genuinely compromised mailbox at a real, trusted domain will pass SPF, DKIM and DMARC every single time, because it really was sent through that domain's own infrastructure by whoever currently controls the account: the authentication check is answering the question correctly; the question just isn't 'is this message safe.'\n\n" +
        "**Why this matters more, not less, in a Workspace-to-Workspace or Workspace-to-Exchange world.** Attackers increasingly favor hijacking a real vendor or partner mailbox and replying inside an existing, legitimate email thread, rather than spoofing a domain outright: exactly because spoofing is what SPF/DKIM/DMARC are built to catch, while a hijacked mailbox sails through untouched. An analyst reviewing a suspicious Gmail message should treat a clean SPF/DKIM/DMARC result as confirmation of sender infrastructure, and look instead at sender history (has this address ever sent this kind of attachment before), thread context (is this really a reply inside a conversation the recipient started), and the attachment or link itself for the actual verdict.\n\n" +
        "**spam_info.disposition, as a secondary signal.** Google's own spam classification contributes a verdict, but a not-spam disposition on a message from a currently-compromised legitimate sender is expected, not reassuring: the message genuinely resembles the sender's normal traffic, because it came from their real infrastructure.",
    },
    // ── Question 1 ───────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gwsf-q1",
      question:
        "A Gmail log event shows spf_pass, dkim_pass and dmarc_pass all true under message_info.connection_info, and the message arrived as a reply inside a real, ongoing invoice thread with a genuine long-term supplier. What is the most accurate interpretation?",
      options: [
        "The sending domain did authorize the message, which a compromised mailbox at that same real domain would also produce, so these three fields alone cannot establish that it is safe",
        "The message is very likely legitimate since all three mechanisms passed, so the only remaining risk is a lookalike display name, to be checked before the thread is trusted",
        "The passes indicate a permissive DMARC policy such as p=none on the sender's domain, so the result is advisory only and the message should be treated as effectively unauthenticated",
        "The three fields are Google's own re-evaluation of the message rather than the standard SPF, DKIM and DMARC outcomes, so no general conclusion can be drawn about the sender",
      ],
      answer: 0,
      explanation:
        "Reading 3 covered this exactly: all three checks answer 'did this domain authorize the message,' and a genuinely compromised mailbox at a real domain answers that question correctly too. Concluding safety from authentication alone is the precise trap, even with a display-name check added. A DMARC pass says nothing about whether the sender's policy is permissive like p=none; it is working as intended, against a threat it isn't designed to catch. And the fields are not a Google-only re-evaluation: the underlying mechanisms are the same industry-standard SPF/DKIM/DMARC everywhere; only the field names Google uses to record the result are specific to Google Workspace.",
      xp: 25,
    },
    // ── Reading 4: OAuth ────────────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r4",
      heading: "OAuth in Google Workspace: Scopes, Consent, and the Token Audit",
      content:
        "Third-party OAuth applications are one of the highest-impact, most under-appreciated attack surfaces in any cloud-identity environment, and Google Workspace's token audit is where an analyst reads exactly what was granted.\n\n" +
        "**The consent flow, briefly.** A user visiting a third-party app's website is redirected to a genuine Google consent screen, listing the specific permissions (scopes) the app is requesting, and clicks Allow. Nothing about this flow requires a password to be re-entered, and no malware needs to run on the user's device, the entire transaction happens between the user's browser and Google's own servers, which is exactly why this vector bypasses endpoint detection entirely and, just as importantly, bypasses MFA: there is no interactive login for a second factor to challenge, because delegation, not authentication, is what's happening.\n\n" +
        "**Reading the token audit event.** An activity from the token log (id.applicationName token) whose event is type auth, name authorize names the acting user in actor.email, and carries the rest as parameters: the app (app_name, and the durable client_id, which stays constant across every future use of the grant) and, most importantly, scope, a multiValue list of exactly what was requested. A scope like https://mail.google.com/ grants full read/write/delete access to the entire mailbox. A scope like https://www.googleapis.com/auth/drive grants the same breadth over the entire Drive. Compare that to a narrow scope like drive.file, which only grants access to files the app itself created or the user explicitly opened with it: a dramatically smaller blast radius for the exact same 'a user authorized an app' shape.\n\n" +
        "**Online vs offline access, and why it matters enormously.** An app chooses between two kinds of access in its consent request, through a parameter called access_type. An online grant gives it a short-lived access token: the token works until it expires, and once the user is gone the app cannot get a new one. An offline grant also issues a refresh token: a durable credential the app's own servers can use to obtain fresh access whenever they want, indefinitely, without the user present at all. Google's token log does not record this choice. You confirm it in the Admin console, where the user's connected-apps entry shows whether the app holds a refresh token, and in behavior: activity events for the same client_id that keep arriving long after the user has left. This is the persistence mechanism in an OAuth-abuse case: the grant itself, not any later action, is what keeps working. Be precise about what a password reset does here. Google documents that a refresh token stops working when the user changes their password AND the token contains Gmail scopes (such as https://mail.google.com/). A refresh token holding only other scopes (Drive, Calendar, Contacts) is not tied to the password and keeps working after a reset. So a reset may happen to cut off a Gmail grant, but it is never a reliable way to contain OAuth abuse: the specific grant must be explicitly revoked.\n\n" +
        "**Governance facts: app access setting, verification, publisher.** Google Workspace admins can restrict which third-party apps are allowed to request access at all, and the Admin console's API controls page (Security, API controls, App access control) shows each app's access setting and whether Google has verified it. The token event carries none of this, so you look it up there for the client_id in the event rather than reading it from the log. The access setting shows whether a given app was explicitly approved (Trusted), restricted (Limited or Blocked), or never reviewed at all (Unconfigured, so only the default user-consent policy applies). The verification status and the publisher named on the consent screen show whether Google has reviewed the app and whether it names a real, identifiable company. None of these facts is about what the user did. They're about the app's own governance status, and they are the fastest way to separate a sanctioned integration from an opportunistic one requesting the exact same kind of grant. A sanctioned app still produces a real authorize event, so a rule watching that event will fire on it. When a detection fires on something that really happened but is authorized, analysts call it a benign true positive and close it citing the authorization. A false positive is different: the rule matched something it was never meant to catch, so the behavior it describes did not occur.",
      diagram:
        "flowchart LR\n" +
        "  U[User clicks Allow on Google's own consent screen] --> T[Token log: events name authorize]\n" +
        "  T --> S{scope breadth}\n" +
        "  S -->|narrow, e.g. drive.file| N[Limited blast radius]\n" +
        "  S -->|broad, e.g. full Gmail + full Drive| B[Large blast radius]\n" +
        "  T --> AT{access_type}\n" +
        "  AT -->|online| O[Expires with the session]\n" +
        "  AT -->|offline| R[Refresh token, works indefinitely, non-Gmail scopes survive a password reset]\n",
      diagramCaption: "Scope breadth and access_type together determine how dangerous a single Allow click really is",
      checkpoint: {
        question: "Why does resetting a compromised user's password NOT stop an OAuth app that was already granted an offline (refresh) token for Drive and Calendar?",
        options: [
          "The refresh token is its own credential; a reset kills only Gmail-scoped ones",
          "The reset does revoke it, but only after the current access token expires",
          "The reset ends her browser sessions, and the app keeps the session it already had",
          "Offline tokens are bound to the device that consented, which a reset ignores",
        ],
        answer: 0,
        explanation:
          "This is the crux of Reading 4: an offline refresh token is a bearer credential in its own right, independent of the password. The one documented exception is Gmail: a password change invalidates refresh tokens that contain Gmail scopes. A Drive/Calendar grant has no such link, so only revoking the specific grant (not resetting the password) removes the app's access. The reset does not revoke it “later” either: the app simply uses the refresh token to get a fresh access token. The app never shared the user's browser session, so ending sessions does not touch it. And a refresh token is held by the app's own servers, not bound to the user's device.",
      },
    },
    // ── Log Analysis 1: OAuth consent grant ──────────────────────────────────
    {
      type: "log_analysis" as const,
      id: "gwsf-la1",
      heading: "One Click on a Consent Screen",
      context:
        "A custom activity rule on MedCore Health's OAuth log raised an Alert Center alert for a sensitive-scope grant. k.stensrud, a clinical operations manager, had clicked through a consent screen for an app called FormFlow Sync earlier that afternoon after receiving an email inviting her to connect it to her Google account for form automation. Before opening the record you check the Admin console for the client_id: App access control lists FormFlow Sync as Unconfigured (no admin has ever reviewed it), its consent screen is unverified with no identifiable publisher, and k.stensrud's connected-apps entry shows the app holds offline access (a refresh token).",
      event: oauthConsentEvent,
      questions: [
        {
          question:
            "The scope parameter (a multiValue list) includes https://www.googleapis.com/auth/calendar and https://www.googleapis.com/auth/drive, and the Admin console shows the app holds offline access. What did this single grant actually give FormFlow Sync?",
          options: [
            "Lasting read/write access to all of Calendar and Drive, via a refresh token",
            "Access only to Drive files the user creates or opens with FormFlow Sync",
            "Full Calendar and Drive access that lapses when one short-lived token expires",
            "Full Calendar and Drive access, but read-only until an admin approves it",
          ],
          answer: 0,
          explanation:
            "The two scopes are among the broadest Google issues (full Calendar, full Drive), and 'offline' means a refresh token was issued: a durable credential the app's servers can use without the user present. Because neither scope is a Gmail scope, a password change does not invalidate it either. “Only files the user opens with the app” describes the narrow drive.file scope, which is not what was granted. “Lapses when one short-lived token expires” describes an online grant, not offline. And the app's governance status does not turn a grant into read-only pending approval: the scopes requested are the access the app got.",
          xp: 25,
        },
        {
          question:
            "The Admin console lists FormFlow Sync as Unconfigured in App access control, with an unverified consent screen. What do these two facts tell you, distinct from the scope in the event?",
          options: [
            "Admins have not approved the app, and Google has not verified its publisher",
            "The app cannot call any Google API until an admin approves it in the console",
            "Admins reviewed the app and deliberately chose to leave it unrestricted",
            "Google has judged the app malicious and removed it from the Marketplace",
          ],
          answer: 0,
          explanation:
            "These are governance facts, separate from scope: Unconfigured shows the org's admins never explicitly approved the app, and the unverified consent screen shows Google has not reviewed its publisher, a red flag independent of the permissions requested. Neither setting blocks API calls; the Drive audit later in this room shows the app using its token. Unconfigured means only the default consent policy applied, not a reviewed decision to allow it. And “not verified” means no review happened, not that Google found it malicious.",
          xp: 25,
        },
        {
          question:
            "Given everything in this event, what should the analyst check next?",
          options: [
            "Whether the token has been used against Drive or Calendar, and from where",
            "Whether her sign-in before the consent passed 2-Step Verification",
            "Whether Gmail flagged the invitation email that led her to the app as spam",
            "Whether her password appears in a known breach, before resetting it",
          ],
          answer: 0,
          explanation:
            "The consent grant is the foothold; the next question is whether and how the token has been used: exactly what the next task investigates. Her own sign-in is not the issue: consent is delegation, so a perfectly MFA-protected session can still grant a malicious app. Whether Gmail flagged the lure is worth knowing later, but it does not tell you what the app is doing now. And her password plays no part in the grant: a breach check and a reset do not touch a Drive/Calendar refresh token.",
          xp: 30,
        },
      ],
    },
    // ── Reading 5: Drive sharing / download audit ─────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r5",
      heading: "Drive Sharing and the Drive Audit Log",
      content:
        "Google Drive is where most of an organization's working files live in a Workspace environment, and its audit log is where both sharing risk and exfiltration activity show up.\n\n" +
        "**The core fields.** An activity from the drive log (id.applicationName drive) names the affected document through parameters: doc_title and a stable doc_id, the file's owner, and its visibility (private, or shared at some broader level: shared_internally or people_within_domain_with_link inside the organization, or, most permissively, people_with_link, anyone with the link). events[].name distinguishes the kind of interaction: view, edit and download (type access), or a permission change specifically (type acl_change: change_user_access when a collaborator is added, change_document_visibility when the file's visibility level changes).\n\n" +
        "**Sharing risk.** A file moving from private or organization-only visibility to anyone-with-the-link is one of the highest-value events to alert on in any Drive environment. It means the access control protecting that file's content no longer depends on who the recipient is at all, only on whether they have the link, which can itself be forwarded, guessed, or leaked. This is conceptually identical to an external-sharing alert in SharePoint or OneDrive; only the field names differ.\n\n" +
        "**Download volume as a collection signal.** A single download event is unremarkable. Every normal workday produces many. What matters is volume and pattern. Google logs each download as its own event, so the volume is something you measure with a query (count events[].name download per actor.email over a short window, counting only records whose primary_event parameter is true), and hundreds of downloads in a short window, especially attributed to an OAuth app's token rather than an interactive user session, is the Drive equivalent of a mass-download insider-threat or exfiltration signal this platform already teaches for SharePoint and OneDrive.\n\n" +
        "**originating_app_id: the parameter that ties collection back to a grant.** This native Drive parameter holds the Google Cloud project number of the application that performed the action, the direct link between an earlier token authorize event and everything that app subsequently does. The project number is the same set of digits that opens the app's OAuth client_id (the part before the first hyphen), so you match the two by eye or with a lookup. An analyst investigating a suspicious download burst should always check this parameter and the activity's ipAddress: activity attributed to an app token, from an app's own infrastructure IP rather than the user's normal device, is a fundamentally different finding than the same volume of downloads from the user's own browser session.",
    },
    // ── Log Analysis 2: Drive download burst ─────────────────────────────────
    {
      type: "log_analysis" as const,
      id: "gwsf-la2",
      heading: "Three Hundred and Forty Downloads in Eleven Minutes",
      context:
        "Later that afternoon, a SIEM query counting Drive download events for k.stensrud@medcorehealth.example returns 340 of them between 14:08 and 14:19, all from the same source address. The event below is the last of them.",
      event: driveDownloadBurstEvent,
      questions: [
        {
          question:
            "Read the originating_app_id parameter and the ipAddress in this event, and compare them with the consent event's client_id and address. What does that combination establish?",
          options: [
            "The app's servers used the grant's token; her own browser was not involved",
            "She was traveling and downloaded the files herself from a hotel network",
            "Her session cookie was stolen and replayed from a server in Amsterdam",
            "Google's own servers prefetched the files so they would open faster",
          ],
          answer: 0,
          explanation:
            "originating_app_id is the project number of the app that acted, the same digits that open the consent grant's client_id, and the source is an Amsterdam address (networkInfo.regionCode NL) rather than the Chicago one she consented from (US): the app's backend is using its token. If she had downloaded the files herself while traveling, the events would not point at a third-party app. A stolen session cookie replays her browser session, which would not point at one either. And Google-side caching is not logged as hundreds of downloads by a third-party app.",
          xp: 25,
        },
        {
          question:
            "340 downloads in 11 minutes is far above k.stensrud's ordinary daily volume. Combined with the earlier OAuth grant, how should this be classified?",
          options: [
            "Collection using the access from the consent grant: the grant was the foothold",
            "Her own Drive syncing to a new laptop, which pulls many files in one go",
            "A sign her password was stolen too, since app tokens cannot download files",
            "A separate insider downloading under her account, unrelated to the grant",
          ],
          answer: 0,
          explanation:
            "The consent grant is the durable foothold and this burst is the collection carried out with it: two jobs tied together by the same app, through the grant's client_id and the burst's originating_app_id. A sync to her own laptop would run as her, from her device, with no third-party app attribution. App tokens with the drive scope can download files (that is what the scope grants) so nothing here requires a stolen password. And the shared app identity rules out an unrelated insider.",
          xp: 25,
        },
        {
          question:
            "What is the correct combined remediation, given both findings together?",
          options: [
            "Revoke the grant, blocklist the client ID, then scope what the token touched",
            "Reset k.stensrud's password, sign her out of all sessions, then close the case",
            "Block 203.0.113.14 at the perimeter firewall, then watch for new downloads",
            "Scope every file the token touched first, then revoke once scoping is done",
          ],
          answer: 0,
          explanation:
            "Only revoking the grant ends the app's access, and blocklisting the client_id stops it being re-authorized; then scope what was taken. A password reset and sign-out do not touch an offline token that holds only Drive/Calendar scopes. The app's API calls go to Google's servers, not through your perimeter, so blocking the IP neither reaches the app nor revokes anything. Scoping first is the right work at the wrong time: exfiltration is live, and revoking does not erase the audit history you need for scoping.",
          xp: 30,
        },
      ],
    },
    // ── Reading 6: Admin audit log ──────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r6",
      heading: "The Admin Audit Log: Console Actions That Change the Whole Tenant",
      content:
        "Beyond mail and files, the Google Workspace Admin console audit log records changes an administrator makes to the organization itself, and these events matter for two distinct reasons: they scope an incident, and they verify whether a remediation step actually worked.\n\n" +
        "**Common admin-category actions.** CHANGE_PASSWORD (an admin resetting a user's password), suspending or restoring a user account, changing 2-Step-Verification enforcement policy, and managing the organization's third-party app allowlist are all recorded here (id.applicationName admin), each carrying actor.email (the admin who acted) and a parameter naming the target, such as USER_EMAIL for a user account.\n\n" +
        "**Why this log matters for scoping.** If an account is suspected compromised, the admin log shows exactly what administrative changes have already been made around it, useful both for reconstructing a timeline and for confirming that a response action assumed to have happened actually did.\n\n" +
        "**The specific verification trap this room keeps returning to.** Google's CHANGE_PASSWORD record names the user and nothing else, so it cannot tell you what happened to the account's OAuth grants, and, per Reading 4, a plain password reset does not revoke grants by default (only Gmail-scoped refresh tokens stop working after a password change; Drive, Calendar and other grants carry on). A grant that really was removed leaves its own trace: REVOKE_3LO_TOKEN in this log when an admin removes it, or a revoke event in the token log, and after that no further activity events for that client_id. Reading the record of what a containment action actually did, rather than assuming what it probably did, is the single most reliable way to confirm an OAuth-abuse case has actually been closed rather than just appearing to be.\n\n" +
        "**Third-party app allowlist management.** When an admin adds an app to the organization's allowlist or removes one, that action is itself logged here, meaning the blocklisting step of an OAuth-abuse response (stopping a malicious client_id from being authorized again) leaves its own audit trail, useful for confirming a specific incident's remediation was actually completed and documented. Blocking an app is recorded as ADD_TO_BLOCKED_OAUTH2_APPS (type SECURITY_SETTINGS) with OAUTH2_APP_ID set to the client ID; an admin revoking one user's grant is REVOKE_3LO_TOKEN with APP_ID and USER_EMAIL.\n\n" +
        "**The order of an OAuth-abuse response.** Containment comes before scoping: while a grant is live the app can keep pulling data, and cutting its access erases nothing from the audit logs, so the full review of what it touched can safely follow. Revoke the grant first, then blocklist the client_id so it cannot be authorized again, and confirm both in the admin log before you start that review, because the list of what the app touched is only complete once it can no longer grow. Leave wider policy changes until the incident is closed.",
    },
    // ── Question 2 ───────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gwsf-q2",
      question:
        "An admin's CHANGE_PASSWORD event is logged for a compromised account. The token log shows no revoke event for the malicious app's client_id afterwards, and its activity events keep arriving. An analyst is about to close the OAuth-abuse ticket because a password reset was performed. What should these records change about that decision?",
      options: [
        "Nothing: a reset invalidates the user's session cookies and the refresh tokens issued under them, so these events are leftovers and the ticket can be closed",
        "It should stop the closure: they show the reset did NOT revoke the OAuth grant, so the malicious app's token stays valid and needs separate revocation",
        "It means the reset partly failed and must be retried by an admin, since token revocation is the last step of a successful password reset",
        "It matters only for marketplace-verified apps; for an unverified app like this one, the reset already blocks further API calls on its own",
      ],
      answer: 1,
      explanation:
        "Reading 6 built this scenario directly around Reading 4's core lesson: a missing revoke event and activity that keeps arriving are direct, first-party confirmation that the containment step assumed to work did not actually revoke the grant. Assuming a reset is always sufficient is the exact trap: Google only invalidates refresh tokens that contain Gmail scopes on a password change, and FormFlow Sync's Drive/Calendar grant has none. These records describe the grant, not whether the password reset itself succeeded. And a grant's survival has nothing to do with whether the app is marketplace-verified; verification is a governance signal, not a revocation mechanism.",
      xp: 25,
    },
    // ── Reading 7: Alert Center ──────────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r7",
      heading: "Alert Center: Google's Built-In Correlation Layer",
      content:
        "Google Workspace ships its own pre-built correlation and alerting layer, called Alert Center, and knowing what it is (and, just as importantly, what it isn't) saves an analyst real time.\n\n" +
        "**What it does.** Alert Center watches the same underlying audit streams this room has covered and raises a small number of specific, named alert types when a recognizable risky pattern occurs: a suspicious sign-in, a leaked-password match against a known breach corpus, a spike in suspicious email activity, and several more. There is no built-in alert for a third-party app being granted sensitive scopes, but admins can build one: an activity rule is a set of conditions and actions an administrator defines over audit-log events, and when it fires its alert lands here too. Each alert, as the Alert Center API returns it, carries a type naming which pattern fired (for example Suspicious login, or Activity Rule for an admin-built rule), a source naming the Google feature that raised it, a createTime, and a unique alertId for tracking.\n\n" +
        "**Why this is genuinely useful, not just noise.** Alert Center's whole value is pre-correlation: instead of an analyst needing to notice a broad-scope OAuth grant by scanning the raw token audit themselves, Alert Center surfaces it directly, once that rule exists, as a named, actionable item. This is directly comparable in role (though, as with everything in this room, not in specific mechanism or field names) to how Microsoft Defender's own alerts sit on top of the raw Azure AD sign-in and audit logs this platform already teaches: a pre-built detection layer over the same underlying telemetry.\n\n" +
        "**Why an analyst still pivots to the raw logs.** An Alert Center notification tells you what pattern fired and roughly why, but it does not replace reading the underlying token, drive, or admin audit events directly. Those raw events carry the specific scope list, the specific client_id, the specific source IP, and the specific timeline needed to actually scope and remediate an incident. Alert Center is where an investigation typically starts; the audit logs are where it's actually worked.",
    },
    // ── Reading 8: GWS vs M365 contrast ───────────────────────────────────────
    {
      type: "reading" as const,
      id: "gwsf-r8",
      heading: "Google Workspace vs Microsoft 365: Where the Concepts Rhyme, and Where They Don't",
      content:
        "This reading exists specifically because this platform teaches Microsoft 365, Exchange Online, and SharePoint in depth, and the biggest real risk for an analyst moving between the two suites is assuming more carries over than actually does.\n\n" +
        "**Mail.** Gmail and Exchange Online do the same job: hosted, cloud-based email with anti-spam and anti-phishing controls, and both support SPF/DKIM/DMARC identically at the protocol level. Where they diverge is the audit field structure: Gmail records spf_pass / dkim_pass / dmarc_pass under message_info.connection_info in its own Gmail log events (Email Log Search / the Gmail logs exported to BigQuery), not in the login audit, while Exchange Online records comparable information inside the Unified Audit Log's message-tracking and mail-flow fields under a single Operation-centric model.\n\n" +
        "**Files.** Drive and SharePoint/OneDrive are the direct equivalents for file storage and sharing, and both support the same core risk pattern this platform already teaches: a file's visibility being widened beyond what it should be, and abnormal download volume as an exfiltration signal. Drive uses the visibility parameter and events[].name (download, edit, view, change_document_visibility); SharePoint and OneDrive express the same ideas through their own SharingCapability and Operation fields.\n\n" +
        "**Administration.** Google's Admin console and Microsoft's combination of the Microsoft 365 admin center plus Entra ID split responsibility differently. Microsoft separates identity administration (Entra) from productivity-suite administration (the M365 admin center) into genuinely different consoles and, largely, different logs, while Google Workspace's Admin console is the single place both identity-adjacent settings (like 2-Step-Verification enforcement) and productivity-suite settings are managed and logged together.\n\n" +
        "**OAuth.** Both platforms support third-party app consent with the exact same underlying risk (broad scope plus unverified publisher plus offline/refresh access), but Google's scope strings (like https://www.googleapis.com/auth/drive) and Microsoft's Graph API permission names (like Mail.ReadWrite) are entirely different vocabularies naming conceptually similar levels of access: an analyst has to learn each platform's own scope/permission naming to judge breadth correctly, rather than pattern-matching one vendor's strings against the other's.\n\n" +
        "**Pre-built alerting.** Alert Center is Google's analog to Microsoft Defender's own alerting layered over Entra ID and M365 telemetry: same role, same reason to still check the raw logs behind it, different specific alert catalog and field names.\n\n" +
        "**The one habit this reading is trying to build.** Before running a single query against an unfamiliar tenant, confirm which productivity suite actually issues its logs. If it's Google Workspace, expect one Reports API activity per action, with id.applicationName naming the log, events[].type and events[].name naming the action, typed parameters, and Google's own scope strings. If it's Microsoft 365, expect the Unified Audit Log's Operation field and Microsoft Graph permission names. Treating the two as interchangeable is the single most avoidable mistake this room can prevent.",
      checkpoint: {
        question: "An analyst who knows Microsoft Graph permissions sees a Workspace grant with the scope https://www.googleapis.com/auth/drive and needs to judge how broad it is. What is the right approach?",
        options: [
          "Map it to the closest-looking Graph permission name and judge it from that",
          "Judge it in Google's own scope vocabulary, e.g. drive versus drive.file",
          "Treat googleapis.com scopes as low risk until Alert Center raises an alert",
          "Skip the scope and judge only the publisher field, since scopes don't compare",
        ],
        answer: 1,
        explanation:
          "The risk pattern is universal but the scope vocabulary is vendor-specific, so breadth must be read in Google's own terms: drive is the whole Drive, drive.file only the app's own or opened files. Pattern-matching to a similar-looking Graph name is exactly the cross-vendor guess this reading warns against. Alert Center is a starting point, not a substitute for reading the scope. And the publisher field is a governance signal that sits alongside scope breadth. It does not replace it.",
      },
    },
    // ── Analyst Choice: benign narrow-scope grant ─────────────────────────────
    {
      type: "analyst_choice" as const,
      id: "gwsf-ac1",
      heading: "Verdict: Another User Authorizes Another Third-Party App",
      scenario:
        "MedCore's SIEM has a rule that raises an alert for every OAuth authorize event in the Workspace token audit. The event below fired for a different user, two days before the FormFlow Sync grant. Looking its client_id up in the Admin console shows DraftLark set to Trusted in App access control, a verified consent screen naming DraftLark Software Ltd, and offline access (a refresh token) on p.duval's connected-apps entry. Review the event before deciding how to handle it.",
      event: benignAllowlistedGrantEvent,
      correct_verdict: "benign_true_positive",
      explanation:
        "The shape is identical to the FormFlow Sync incident (a user consenting to a third-party OAuth app), but every discriminator points the other way. The scope parameter lists only drive.file, a narrow scope limited to files the app itself created or the user explicitly opened with it, nowhere near the breadth of full Calendar plus full Drive. The Admin console lists it as Trusted (the org's admins have explicitly approved this app) with a verified consent screen naming a real, identifiable publisher. It does hold offline access, a refresh token, the one signal it shares with FormFlow Sync. On its own that is not suspicious: sanctioned add-ons often need to work while the user is away. What decides it is what that refresh token can reach (only drive.file) and who holds it (an approved, verified publisher). None of the governance red flags from Reading 4 are present here. This is a benign true positive: the rule fired correctly on a real OAuth authorize event, and the Trusted access setting plus the verified publisher are the justification for closing it; it is not a false positive, because the rule did exactly its job and calling it a misfire would invite weakening the alert that caught FormFlow Sync.",
      fp_trap:
        "A token 'authorize' event is precisely the shape this room has taught you to scrutinize closely, since it's exactly how the FormFlow Sync compromise began. But real, legitimate productivity add-ons authorize this way constantly, requesting narrow, purpose-specific scopes and carrying real publisher verification. Escalating every OAuth consent event on shape alone, or on the offline token alone, without weighing scope breadth, the app's access setting and its publisher together, trains a team to drown in noise on the one pattern that most needs real scrutiny when it's genuinely malicious.",
      xp: 30,
    },
    // ── Matching: GWS term to M365 equivalent ─────────────────────────────────
    {
      type: "matching" as const,
      id: "gwsf-m1",
      heading: "Match the Google Workspace Concept to Its Microsoft 365 Equivalent",
      instructions: "Match each Google Workspace concept to the Microsoft 365 concept that plays the same role.",
      pairs: [
        { id: "gmail", left: "Gmail", right: "Exchange Online: hosted mail with SPF/DKIM/DMARC support" },
        { id: "drive", left: "Google Drive", right: "SharePoint / OneDrive: hosted file storage and sharing" },
        { id: "admin", left: "Admin console", right: "Microsoft 365 admin center + Entra ID: tenant-wide configuration and identity administration" },
        { id: "alertcenter", left: "Alert Center", right: "Microsoft Defender's own alerting layer: a pre-correlated view over the same underlying raw audit telemetry" },
        { id: "tokenaudit", left: "Token audit (id.applicationName token)", right: "Azure AD / Entra sign-in and audit logs recording OAuth app consent and Microsoft Graph API activity" },
      ],
      explanation:
        "Every pairing here plays the same SOC role across both suites, but reaches for a different field name and, for OAuth specifically, an entirely different permission-string vocabulary to express it, which is exactly why Reading 8's habit of confirming which suite you're looking at matters.",
      xp: 35,
    },
    // ── Ordering: OAuth-abuse response ─────────────────────────────────────────
    {
      type: "ordering" as const,
      id: "gwsf-o1",
      heading: "Order the Response to a Confirmed Malicious OAuth Grant",
      instructions: "Arrange these steps in the order they should actually be carried out once a malicious third-party OAuth grant is confirmed.",
      items: [
        { id: "scope_activity", text: "Scope what the token was actually used for: check the token activity log for Drive/Calendar API calls and any download bursts" },
        { id: "revoke", text: "Revoke the specific app's OAuth grant for the affected user (not just a password reset)" },
        { id: "blocklist", text: "Add the app's client_id to the organization's app blocklist so it cannot be re-authorized by anyone" },
        { id: "verify", text: "Confirm in the admin audit log that both the revocation and the blocklist entry actually took effect, rather than assuming they did" },
        { id: "policy", text: "Review and tighten the organization's third-party app access policy so unlisted apps require admin approval going forward" },
      ],
      correct_order: ["revoke", "blocklist", "verify", "scope_activity", "policy"],
      explanation:
        "The grant is confirmed malicious and exfiltration is active, so contain first: revoke the grant directly. Reading 4 and Reading 6 both established that a password reset alone does not do this for a Drive/Calendar token. Blocklist the client_id so the same app cannot simply be re-authorized by the same or another user. Verify both actions in the admin log itself, rather than assuming they worked, exactly the way Question 2 in this room tested. Only then scope what the token was used for, because that list is final only once the app can no longer add to it. Revoking does not erase the token and Drive audit history, so nothing is lost by scoping after containment, while every minute spent scoping first is another minute of live exfiltration. And only once the immediate incident is closed does it make sense to address the underlying policy gap that allowed an unlisted, unverified app to be authorized in the first place.",
      xp: 35,
    },
    // ── Flag ──────────────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "gwsf-f1",
      event: driveDownloadBurstEvent, // the collection event; the consent event is in 'One Click on a Consent Screen'
      prompt:
        "FormFlow Sync's consent grant ('One Click on a Consent Screen') was recorded at 2026-06-08T14:02:17Z. The Drive event shown here is the last download of the burst. How many complete minutes passed between the consent grant and this last download? Drop any leftover seconds and enter a whole number.",
      answer: "16",
      hint: "Read the UTC timestamp on the card and subtract the consent time given in the prompt. Ignore the leftover seconds.",
      xp: 20,
    },
    // ── Question 3 ───────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gwsf-q3",
      question:
        "A Drive change_document_visibility event shows a file's visibility going from 'private' to 'people_with_link' (anyone with the link), and shortly afterward the same file shows up as viewed from an unfamiliar external IP address. Which statement best matches how this platform teaches the same pattern in SharePoint/OneDrive?",
      options: [
        "A Google-specific risk with no Microsoft 365 counterpart, since Drive links can be publicly indexed whereas SharePoint links require the recipient to sign in",
        "The same risk as sharing a SharePoint/OneDrive file with anyone-with-the-link: access depends on holding the link, not on who the recipient is",
        "Usually benign, since link sharing is a default collaboration setting, and worth review when the file carries a confidential classification label",
        "A change to discoverability in search, since who can actually open a file is decided by Docs-level permissions rather than by Drive visibility",
      ],
      answer: 1,
      explanation:
        "Reading 8's contrastive framing applies directly here: this is the same universal file-sharing risk this platform already teaches for SharePoint/OneDrive, expressed through Google's own visibility parameter rather than Microsoft's SharingCapability. It is not Google-specific (SharePoint and OneDrive have anyone-with-the-link sharing too); it is not something to treat as benign by default just because a classification label is absent, and visibility genuinely does govern who can open the file without further permission checks, so it is not a search-discoverability setting only.",
      xp: 25,
    },
    // ── Question 4: synthesis ──────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "gwsf-q4",
      question:
        "Summarizing this room: an OAuth grant with a broad, unverified scope is followed by a large download burst attributed to the same app token, and after an admin's later password reset the token log shows no revoke event while the app's activity continues. What is the single most accurate classification and required action?",
      options: [
        "OAuth application abuse with confirmed collection and incomplete remediation: the grant must be explicitly revoked and blocklisted, since the reset alone left the token and its access intact",
        "A contained incident: the password reset ended the compromised account's access, so only a review of what the app downloaded remains before the ticket is closed",
        "A false positive pending review: OAuth consent is a normal user action in Workspace, and the download burst is consistent with the app's declared sync purpose",
        "An issue limited to the downloaded Drive files: once they are identified the ticket can close, since the grant's Calendar scope was never used and needs no action"
      ],
      answer: 0,
      explanation:
        "This draws the room's threads together: the broad-scope, unverified grant (Reading 4) is the persistence mechanism; the download burst tied to the same client_id (Reading 5) is the collection; and the token log, with no revoke event and activity still arriving (Reading 6), proves the password reset did not actually close the gap. Calling this a contained incident or a false positive both repeat mistakes this room specifically targeted. And limiting it to the downloaded files ignores that the token itself is still live: the grant spans full Drive and full Calendar together, and stays usable until it is explicitly revoked.",
      xp: 30,
    },
  ],
};

export const roomsBatch38 = [googleWorkspaceSecurityRoom];

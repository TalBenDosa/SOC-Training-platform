/**
 * google-workspace-security, wave 2 production task: the weekly third-party app review at MedCore
 * Health after the FormFlow Sync incident. The learner reads a week of token audit authorize events
 * against the Admin console's App access control list, decides which apps to block and whose grants to
 * revoke, and writes the review note. Applies gwsf-r4 (OAuth in Google Workspace) and gwsf-r6 (the Admin
 * audit log).
 *
 * The token rows are a flattened export of Reports API activities (applicationName token, event
 * authorize: actor.email, app_name, client_id, scope). Client IDs are shown by their numeric project
 * prefix only; the full value ends in Google's user-content domain, which the fixture check does not
 * allow in mission text.
 */
import type { MissionTask } from "../types";

const TOKENS = [
  "Token audit, event authorize, 15 to 19 June 2026 (UTC) · export of Reports API activities, applicationName = token",
  "",
  "time               actor.email                          app_name        client_id (prefix)  scope",
  "06-15 08:41:12     a.ruiz@medcorehealth.example         Calendly        303917284410        calendar.readonly, userinfo.email",
  "06-15 10:05:47     r.adeyemi@medcorehealth.example      PDF Merge Pro   852201946377        drive, userinfo.email",
  "06-16 09:22:03     j.morales@medcorehealth.example      Grammarly       776120443985        openid, userinfo.email, userinfo.profile",
  "06-16 13:48:30     s.chen@medcorehealth.example         InboxZen AI     590338172264        https://mail.google.com/, userinfo.email",
  "06-17 07:59:18     t.kowal@medcorehealth.example        PDF Merge Pro   852201946377        drive, userinfo.email",
  "06-17 11:30:55     m.osei@medcorehealth.example         DocuSign        226614093518        drive.file, userinfo.email",
  "06-18 15:12:09     a.ruiz@medcorehealth.example         Grammarly       776120443985        openid, userinfo.email, userinfo.profile",
  "06-19 09:03:41     l.berg@medcorehealth.example         Calendly        303917284410        calendar.readonly, userinfo.email",
  "",
  "Scopes other than the Gmail one are shown without their common Google API prefix (.../auth/), as the console lists them.",
].join("\n");

const APPS = [
  "Admin console > Security > Access and data control > API controls > App access control (19 June 2026)",
  "",
  "app             client_id (prefix)  verified by Google  access         note",
  "Calendly        303917284410        yes                 Trusted        approved in the 2025 vendor review",
  "DocuSign        226614093518        yes                 Trusted        approved in the 2025 vendor review",
  "Grammarly       776120443985        yes                 Unconfigured   not reviewed",
  "PDF Merge Pro   852201946377        no                  Unconfigured   not reviewed",
  "InboxZen AI     590338172264        no                  Unconfigured   not reviewed",
  "FormFlow Sync   719402883561        no                  Blocked        INC-2291, 8 June",
  "",
  "Settings: Unconfigured third-party apps: Allow users to access third-party apps (all scopes).",
].join("\n");

export const GWSF_APP_REVIEW: MissionTask = {
  type: "mission",
  id: "gwsf-mx1",
  heading: "The Weekly Third-Party App Review",
  mentor: "Mei-Ling Castro, Workspace Security Admin",
  story: "After FormFlow Sync, MedCore reviews every new OAuth grant once a week. Mei-Ling puts this week's authorize events next to the App access control list. \"Same question as June: what can each app reach, and has anyone here ever said yes to it? Block what should never have been granted, tell me whose grants to revoke, then write it up so the setting that let them in gets changed.\"",
  objective: "Decide which apps to block and whose grants to revoke from the token audit and the access list, then write the review note.",
  artifacts: [
    { id: "tokens", title: "Token audit: authorize events, 15 to 19 June", format: "mono", body: TOKENS },
    { id: "apps", title: "App access control list", format: "mono", body: APPS },
  ],
  steps: [
    {
      kind: "fields",
      id: "decide",
      xp: 30,
      prompt: "1. For each app granted this week, read its scopes in the token audit.\n2. Look up its verification and access setting in the App access control list.\n3. Name the apps to block now, and every user whose grant to them must be revoked.",
      artifactIds: ["tokens", "apps"],
      fields: [
        {
          id: "block", label: "Apps to block", format: "set", item: "text",
          placeholder: "App names, separated by commas",
          accept: ["PDF Merge Pro", "InboxZen AI"],
          coach: "Unreviewed, unverified, and able to read a whole mailbox or a whole Drive.",
          traps: [
            { value: "Grammarly", item: true, say: "Grammarly is unreviewed, but it asked only for sign-in scopes (openid, email, profile): it can read no mail and no files. Review it; it is not an emergency." },
            { value: "DocuSign", item: true, say: "DocuSign is verified and Trusted, and drive.file reaches only the files the user opens with it." },
          ],
        },
        {
          id: "revoke", label: "Users whose grants must be revoked", format: "set", item: "email",
          placeholder: "Addresses, separated by commas",
          accept: ["r.adeyemi@medcorehealth.example", "t.kowal@medcorehealth.example", "s.chen@medcorehealth.example"],
          coach: "Every actor.email that authorized one of the apps you block. Blocking stops new grants; it does not remove the ones already given.",
          traps: [{ value: "j.morales@medcorehealth.example", item: true, say: "j.morales granted Grammarly, which you are not blocking." }],
        },
      ],
      hint: "Read the scope column first: drive and https://mail.google.com/ reach everything. Then the access column: Trusted was reviewed, Unconfigured never was.",
      where: "The scope column of the token audit, and the verified and access columns of the App access control list.",
      worked: "Block **PDF Merge Pro** (unverified, never reviewed, full Drive) and **InboxZen AI** (unverified, never reviewed, the whole mailbox). Revoke the grants of **r.adeyemi** and **t.kowal** (PDF Merge Pro) and **s.chen** (InboxZen AI). Grammarly is unreviewed too, but its scopes only identify the user; Calendly and DocuSign are Trusted with narrow scopes.",
      debrief: "Blocking an app stops the next grant; the grants already given keep working until each one is revoked. The decision comes from two facts together: what the scopes reach, and whether anyone at MedCore ever reviewed the app.",
    },
    {
      kind: "report",
      id: "note",
      xp: 30,
      prompt: "Write the review note. One slot per part; the checklist reads for facts, not length.",
      slots: [
        {
          id: "blocked", label: "Blocked, and why", maxWords: 60, placeholder: "The apps, and the two facts behind each decision.",
          checks: [
            { label: "PDF Merge Pro, full Drive", anyOf: ["pdf merge"] },
            { label: "InboxZen AI, the whole mailbox", anyOf: ["inboxzen"] },
            { label: "unverified or never reviewed (Unconfigured)", anyOf: ["unverified", "not verified", "unconfigured", "never reviewed", "not reviewed"] },
          ],
        },
        {
          id: "revoked", label: "Revocations and follow-up", maxWords: 60, placeholder: "Whose grants, and what you check next.",
          checks: [
            { label: "the three users", anyOf: ["adeyemi", "kowal", "chen"] },
            { label: "revoke the grant itself, not only a password reset", anyOf: ["revoke"] },
            { label: "check what the tokens were used for (token, Drive or Gmail activity)", anyOf: ["drive log", "drive audit", "gmail log", "token activity", "activity", "downloads", "what it accessed", "used for"] },
          ],
          forbidden: [{ pattern: "re:password reset (is|will be) enough|reset (their|the) passwords? (only|instead)", say: "A password reset leaves a Drive refresh token working. Revoke the grant." }],
        },
        {
          id: "control", label: "Setting to change", maxWords: 50, placeholder: "What lets an unreviewed app ask for everything today.",
          checks: [{ label: "restrict unconfigured apps (sign-in scopes only, or trusted apps only)", anyOf: ["unconfigured", "sign-in", "basic", "trusted apps only", "only trusted", "restrict", "admin approval", "allowlist"] }],
        },
      ],
      hint: "Two apps, three users, one setting. The last line of the access list shows the setting.",
      where: "The Settings line of the App access control list, and the reading on revoking grants.",
      worked: "Blocked: PDF Merge Pro (full Drive) and InboxZen AI (the whole mailbox), both unverified and never reviewed. Revoked: the grants of r.adeyemi and t.kowal to PDF Merge Pro and of s.chen to InboxZen AI, then their Drive and Gmail activity since the grant is checked for downloads or forwarding. Setting: unconfigured apps limited to basic sign-in scopes, so any app that wants mail or Drive needs an admin review first.",
      debrief: "The weekly review turns one incident into a routine: scopes against reviews, blocks plus revocations, and the setting that made the grants possible in the first place.",
      solution: {
        slots: {
          blocked: "PDF Merge Pro (full Drive) and InboxZen AI (the whole mailbox), both unverified and Unconfigured, never reviewed.",
          revoked: "Revoke the grants of r.adeyemi, t.kowal and s.chen, then check their Drive and Gmail activity since the grant.",
          control: "Limit unconfigured apps to basic sign-in scopes so mail and Drive access needs an admin review.",
        },
      },
    },
  ],
};

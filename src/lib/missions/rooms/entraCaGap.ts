/**
 * Room "entra-id", signature exercise (room review wave 2): did Conditional Access
 * really apply? A morning of SigninLogs rows at Larchmont Health with their
 * Conditional Access results, and the export of the tenant's three policies. The
 * learner finds who got in on a password alone from outside the office, why each
 * policy did not apply (an excluded "trusted" location that holds a hotel range, a
 * policy left in report-only), reads one row's error code, and picks the change.
 */
import type { MissionTask } from "../types";

const ROWS = [
  "SigninLogs (Microsoft Sentinel), Larchmont Health, 2026-04-14 07:00-09:00 UTC, interactive sign-ins to Office 365 Exchange Online",
  "",
  "{\"TimeGenerated\":\"2026-04-14T07:02:18Z\",\"UserPrincipalName\":\"a.berg@larchmonthealth.example\",\"IPAddress\":\"198.51.100.212\",\"ResultType\":\"0\",\"AuthenticationRequirement\":\"multiFactorAuthentication\",\"ConditionalAccessStatus\":\"success\",\"NetworkLocationDetails\":\"[]\",\"ConditionalAccessPolicies\":[{\"displayName\":\"CA01 Require MFA outside trusted locations\",\"result\":\"success\",\"enforcedGrantControls\":[\"Mfa\"]},{\"displayName\":\"CA03 Require MFA for contractors\",\"result\":\"reportOnlyNotApplied\",\"enforcedGrantControls\":[\"Mfa\"]}]}",
  "{\"TimeGenerated\":\"2026-04-14T07:11:40Z\",\"UserPrincipalName\":\"t.nguyen@larchmonthealth.example\",\"IPAddress\":\"198.51.100.77\",\"ResultType\":\"0\",\"AuthenticationRequirement\":\"singleFactorAuthentication\",\"ConditionalAccessStatus\":\"notApplied\",\"NetworkLocationDetails\":\"[{\\\"networkType\\\":\\\"trustedNamedLocation\\\",\\\"networkNames\\\":[\\\"Partner hotels\\\"]}]\",\"ConditionalAccessPolicies\":[{\"displayName\":\"CA01 Require MFA outside trusted locations\",\"result\":\"notApplied\",\"enforcedGrantControls\":[\"Mfa\"]},{\"displayName\":\"CA03 Require MFA for contractors\",\"result\":\"reportOnlyNotApplied\",\"enforcedGrantControls\":[\"Mfa\"]}]}",
  "{\"TimeGenerated\":\"2026-04-14T07:26:03Z\",\"UserPrincipalName\":\"p.haas@larchmonthealth.example\",\"IPAddress\":\"203.0.113.140\",\"ResultType\":\"50126\",\"AuthenticationRequirement\":\"singleFactorAuthentication\",\"ConditionalAccessStatus\":\"notApplied\",\"NetworkLocationDetails\":\"[]\",\"ConditionalAccessPolicies\":[]}",
  "{\"TimeGenerated\":\"2026-04-14T07:26:51Z\",\"UserPrincipalName\":\"p.haas@larchmonthealth.example\",\"IPAddress\":\"203.0.113.140\",\"ResultType\":\"50076\",\"AuthenticationRequirement\":\"multiFactorAuthentication\",\"ConditionalAccessStatus\":\"failure\",\"NetworkLocationDetails\":\"[]\",\"ConditionalAccessPolicies\":[{\"displayName\":\"CA01 Require MFA outside trusted locations\",\"result\":\"failure\",\"enforcedGrantControls\":[\"Mfa\"]},{\"displayName\":\"CA03 Require MFA for contractors\",\"result\":\"reportOnlyNotApplied\",\"enforcedGrantControls\":[\"Mfa\"]}]}",
  "{\"TimeGenerated\":\"2026-04-14T07:48:22Z\",\"UserPrincipalName\":\"k.osei@larchmonthealth.example\",\"IPAddress\":\"203.0.113.205\",\"ResultType\":\"0\",\"AuthenticationRequirement\":\"singleFactorAuthentication\",\"ConditionalAccessStatus\":\"notApplied\",\"NetworkLocationDetails\":\"[]\",\"ConditionalAccessPolicies\":[{\"displayName\":\"CA01 Require MFA outside trusted locations\",\"result\":\"notApplied\",\"enforcedGrantControls\":[\"Mfa\"]},{\"displayName\":\"CA03 Require MFA for contractors\",\"result\":\"reportOnlyInterrupted\",\"enforcedGrantControls\":[\"Mfa\"]}]}",
  "{\"TimeGenerated\":\"2026-04-14T08:31:09Z\",\"UserPrincipalName\":\"m.ruiz@larchmonthealth.example\",\"IPAddress\":\"192.0.2.20\",\"ResultType\":\"0\",\"AuthenticationRequirement\":\"singleFactorAuthentication\",\"ConditionalAccessStatus\":\"notApplied\",\"NetworkLocationDetails\":\"[{\\\"networkType\\\":\\\"trustedNamedLocation\\\",\\\"networkNames\\\":[\\\"HQ office\\\"]}]\",\"ConditionalAccessPolicies\":[{\"displayName\":\"CA01 Require MFA outside trusted locations\",\"result\":\"notApplied\",\"enforcedGrantControls\":[\"Mfa\"]},{\"displayName\":\"CA03 Require MFA for contractors\",\"result\":\"reportOnlyNotApplied\",\"enforcedGrantControls\":[\"Mfa\"]}]}",
].join("\n");

const POLICIES = [
  "Conditional Access policies (export), Larchmont Health",
  "",
  "CA01 Require MFA outside trusted locations",
  "  state: enabled",
  "  users: include group 'All staff'; exclude group 'Contractors'",
  "  apps: All cloud apps",
  "  locations: include Any location; exclude 'HQ office', 'Partner hotels'",
  "  grant: Require multifactor authentication",
  "",
  "CA02 Block legacy authentication",
  "  state: enabled",
  "  users: All users   client apps: Exchange ActiveSync clients, Other clients",
  "  grant: Block access",
  "",
  "CA03 Require MFA for contractors",
  "  state: enabledForReportingButNotEnforced (Report-only)",
  "  users: include group 'Contractors'",
  "  apps: All cloud apps",
  "  grant: Require multifactor authentication",
  "",
  "Named locations",
  "  'HQ office'       trusted  192.0.2.0/27",
  "  'Partner hotels'  trusted  198.51.100.64/26   (added 2025-09 for the conference season; owner: Travel desk)",
  "",
  "Group membership: k.osei is in 'Contractors'. a.berg, t.nguyen, p.haas and m.ruiz are in 'All staff'.",
].join("\n");

const CAUSES = [
  "Its IP is inside a named location the policy excludes as trusted",
  "The only policy that covers this user is in report-only mode",
  "Legacy authentication was used",
  "The user completed MFA earlier and the session was reused",
];

export const ENTRA_CA_GAP: MissionTask = {
  type: "mission",
  id: "entra-ca-gap",
  heading: "Did Conditional Access Really Apply?",
  mentor: "Mirela Popescu, Identity Engineer",
  story: "Larchmont Health's rule is simple on paper: MFA everywhere outside the office. Mirela wants proof. \"Every sign-in row records which policies looked at it and what each decided. `ConditionalAccessStatus` is the overall outcome: success, failure, or notApplied when no enforced policy applied. Each entry in `ConditionalAccessPolicies` has its own `result`: success, failure, notApplied, and for a policy in report-only mode the same words with reportOnly in front, which change nothing for the user. `AuthenticationRequirement` says what the user actually had to give. Read the rows against the policies and tell me who got in on a password alone, and why.\"",
  objective: "Find the outside sign-ins that got through on a password alone, explain each from the policies, read one error code, and pick the change.",
  artifacts: [
    { id: "rows", title: "SigninLogs rows", format: "mono", body: ROWS },
    { id: "policies", title: "Policy and named-location export", format: "mono", body: POLICIES },
  ],
  steps: [
    {
      kind: "fields", id: "gap", xp: 55,
      prompt: "1. List the accounts that **signed in successfully** (ResultType 0) with **singleFactorAuthentication** from **outside the HQ office**, one per line.\n2. For each, pick why no MFA was asked, using the policy export.\n3. Name the account whose **password was right** but which was stopped for MFA.\n4. Pick the policy change.",
      artifactIds: ["rows", "policies"],
      fields: [
        {
          id: "accounts", label: "Single-factor successes from outside the office", format: "set", item: "account",
          accept: ["t.nguyen", "k.osei"],
          coach: "Three rows are successes on a password alone. One of them comes from the HQ office range, where the policy means to skip MFA.",
          traps: [
            { value: "m.ruiz", item: true, say: "m.ruiz signed in from 192.0.2.20, inside 'HQ office' (192.0.2.0/27). Skipping MFA there is what the policy intends." },
            { value: "a.berg", item: true, say: "a.berg's row says multiFactorAuthentication and CA01 success: MFA was done." },
            { value: "p.haas", item: true, say: "p.haas never signed in: one wrong password, then a stop for MFA." },
          ],
        },
        {
          id: "nguyen", label: "Why t.nguyen got no MFA", format: "choice", options: CAUSES, accept: [CAUSES[0]],
          coach: "Read NetworkLocationDetails on the row, then CA01's location exclusions and the named locations list.",
        },
        {
          id: "osei", label: "Why k.osei got no MFA", format: "choice", options: CAUSES, accept: [CAUSES[1]],
          coach: "k.osei is in 'Contractors', which CA01 excludes. Which policy covers contractors, and what is its state? Its result on the row starts with reportOnly.",
          traps: [{ value: CAUSES[0], say: "k.osei's row has no named location at all. CA01 did not apply because contractors are excluded from it; CA03 would have asked for MFA (reportOnlyInterrupted) but only reports." }],
        },
        {
          id: "mfaStop", label: "Password right, stopped for MFA", format: "account", accept: ["p.haas"],
          coach: "Find the error code the reading gives for 'MFA required but not performed'.",
        },
        {
          id: "change", label: "The policy change", format: "choice",
          options: [
            "Remove 'Partner hotels' from CA01's exclusions and switch CA03 from report-only to on",
            "Add the hotel range to the 'HQ office' named location",
            "Turn CA01 off and rely on CA03",
            "Block all sign-ins from outside the country",
          ],
          accept: ["Remove 'Partner hotels' from CA01's exclusions and switch CA03 from report-only to on"],
          coach: "Fix each gap where it was made: one exclusion that trusts a range nobody controls, one policy that only watches.",
        },
      ],
      hint: "Start from AuthenticationRequirement and ResultType, then read ConditionalAccessPolicies on each row you kept.",
      where: "Rows with ResultType 0 and singleFactorAuthentication: check each IP against the named locations. For each one outside HQ, read the per-policy result: notApplied with a trustedNamedLocation, or reportOnlyInterrupted.",
      worked: "**t.nguyen** (198.51.100.77) and **k.osei** (203.0.113.205) got in on a password alone. t.nguyen's IP is in **'Partner hotels'**, a trusted location CA01 excludes, so CA01 says notApplied. k.osei is a contractor, excluded from CA01, and **CA03 is report-only**: reportOnlyInterrupted means it would have asked for MFA. **p.haas** had the right password at 07:26:51 (50076) after a wrong one (50126). Change: **remove the hotel exclusion and turn CA03 on**. m.ruiz's single-factor sign-in from the HQ range is the policy working as designed.",
      debrief: "A policy that exists is not a policy that applied. The sign-in row says what really happened, policy by policy: an exclusion added for convenience months ago, and a report-only policy someone forgot to switch on, both look fine in the policy list and both let a password alone in. p.haas is the opposite lesson: a 50076 after a 50126 means the password was right on the second try, so the account still needs a reset even though MFA held.",
    },
  ],
};

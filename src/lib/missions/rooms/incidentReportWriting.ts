/**
 * Room "incident-report-writing": the change-calendar check before the d.whitfield verdict.
 *
 *   doc-chg1  which change record, if any, covers the 02:10 Azure Portal sign-in        (fields)
 *
 * Artifacts: the Entra ID sign-in (SigninLogs columns), the ServiceNow change_request export
 * and the VPN egress register. Answers are server-side.
 */
import type { MissionTask } from "../types";

const SIGNIN = [
  "// Microsoft Entra ID, SigninLogs",
  "TimeGenerated:              2026-06-03T02:10:44Z",
  "UserPrincipalName:          d.whitfield@solstice-actuarial.example",
  "AppDisplayName:             Azure Portal",
  "IPAddress:                  203.0.113.9",
  "ResultType:                 0",
  "AuthenticationRequirement:  multiFactorAuthentication",
  "ConditionalAccessStatus:    success",
  "DeviceDetail.isManaged:     true",
  "RiskLevelDuringSignIn:      none",
].join("\n");

const CHANGES = [
  `"number","short_description","cmdb_ci","assigned_to","start_date","end_date","state","approval"`,
  `"CHG-2284","Certificate renewal, web proxy","PRX-01","r.oyelaran","2026-06-02 22:00:00","2026-06-02 23:00:00","Closed","Approved"`,
  `"CHG-2288","Patch deployment AP-SRV14, AP-SRV15, AP-SRV16 (via Azure Portal)","AP-SRV14","d.whitfield","2026-06-02 01:30:00","2026-06-02 04:00:00","Closed","Approved"`,
  `"CHG-2291","Patch deployment AP-SRV14, AP-SRV15, AP-SRV16, second wave (via Azure Portal)","AP-SRV14","d.whitfield","2026-06-03 01:30:00","2026-06-03 04:00:00","Implement","Approved"`,
  `"CHG-2295","Patch deployment AP-SRV14, AP-SRV15, AP-SRV16, third wave (via Azure Portal)","AP-SRV14","d.whitfield","2026-06-04 01:30:00","2026-06-04 04:00:00","Scheduled","Requested"`,
].join("\n");

const VPN = [
  "VPN egress register (network team)",
  "203.0.113.9    corporate VPN concentrator, static, all remote staff",
  "203.0.113.10   corporate VPN concentrator, standby",
].join("\n");

export const DOC_CHG1: MissionTask = {
  type: "mission",
  id: "doc-chg1",
  heading: "Is This Sign-In Covered?",
  mentor: "Priyanka Hale, IR Report Lead",
  story: "An admin sign-in to the Azure Portal at 02:10 UTC, on the night the scheduled task was found on AP-SRV14. Priyanka: \"Before anything goes into the IOC list, check it. Patch waves run every night this week, so 'there's a change for that' is easy to say. Which record covers this night, this account and this time? If none does, it goes in.\"",
  objective: "Name the change record that covers the sign-in, or prove there is none.",
  artifacts: [
    { id: "signin", title: "The sign-in", format: "mono", body: SIGNIN },
    { id: "changes", title: "ServiceNow change_request export (times UTC)", format: "mono", body: CHANGES },
    { id: "vpn", title: "VPN egress register", format: "mono", body: VPN },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 25,
      prompt: "1. Note the account, the date and time, and where the sign-in came from.\n2. Find the change record assigned to that account whose window holds that exact time and that is approved.\n3. Type its number.",
      artifactIds: ["signin", "changes", "vpn"],
      fields: [
        {
          id: "record", label: "Covering change record", format: "text", placeholder: "CHG-", accept: ["CHG-2291"],
          coach: "Three patch waves look alike. Compare each one's start_date and end_date with 2026-06-03 02:10, and check the approval column.",
          traps: [
            { value: "CHG-2288", say: "Same admin, same servers, same hours, but on 2026-06-02 and already closed. Last night's record does not cover tonight's sign-in." },
            { value: "CHG-2295", say: "That is tomorrow's wave, and it is not approved yet." },
            { value: "CHG-2284", say: "A proxy certificate on another night, assigned to someone else." },
          ],
        },
      ],
      hint: "The records differ only in their dates and their state. Read the date, not only the hours.",
      where: "2026-06-03 02:10:44 sits inside exactly one start_date to end_date range assigned to d.whitfield.",
      worked: "**CHG-2291**: d.whitfield, AP-SRV14 to AP-SRV16, 2026-06-03 01:30 to 04:00, approved and in Implement, done through the Azure Portal. The sign-in at 02:10:44 came through the corporate VPN (203.0.113.9) with MFA on a managed device. CHG-2288 is the near miss: the same work, the night before.",
      debrief: "A report that lists an authorized admin as an IOC loses credibility for every other finding in it. Verification means the record matches the account, the date and the time, and you cite it, so the reader can check why the sign-in was left out.",
    },
  ],
};

/**
 * cloud-identity-evidence (IR track): the room's practical missions.
 *
 *  - ircld-mx1 (SIGNATURE) "Which Messages Did PolicyDocs Viewer Read?": from raw MailItemsAccessed
 *    records the learner builds the message list a data-exposure notice is written from.
 *  - ircld-mx2 "Does CHG-2026-1187 Cover This Assignment?": before the verdict on the night role
 *    assignment the learner checks the change record and a near miss against the Activity record.
 */
import type { MissionTask } from "../types";

const MENTOR = "Desmond Blakiston";
const POLICYDOCS = "2b0ce33f-97c2-4d6e-a767-f9e57d8e48f5";
const CLAIMSDESK = "6f1a9c2e-3b7d-4e58-a0c4-91d2e7b5f803";

const mia = (o: { id: string; time: string; app: string; ip: string; count: number; ids: string[]; session: string }) => JSON.stringify({
  Id: o.id, CreationTime: o.time, Operation: "MailItemsAccessed", RecordType: 50, Workload: "Exchange", UserType: 0,
  UserId: "i.marwood@vesperhealth.example", ResultStatus: "Succeeded", ClientIPAddress: o.ip, AppId: o.app,
  MailboxOwnerUPN: "i.marwood@vesperhealth.example", LogonType: 0, ExternalAccess: false, SessionId: o.session,
  OperationCount: o.count,
  OperationProperties: [{ Name: "MailAccessType", Value: "Bind" }, { Name: "IsThrottled", Value: "False" }],
  Folders: [{ Path: "\\Inbox", FolderItems: o.ids.map(i => ({ InternetMessageId: `<${i}@vesperhealth.example>` })) }],
});

export const IRCLD_MX1: MissionTask = {
  type: "mission",
  id: "ircld-mx1",
  heading: "Which Messages Did PolicyDocs Viewer Read?",
  mentor: MENTOR,
  story: "Tuesday 11:00 UTC. Vesper's privacy officer needs one thing from the investigation before she can judge notification: the exact list of messages the app read. Desmond exports every MailItemsAccessed record on Ivetta's mailbox from the consent onward and hands it to you. \"Not the records, the messages. Every one the app touched, once each, and nothing another app read.\"",
  objective: "From the mailbox audit export, list every message PolicyDocs Viewer read, count them, and date the first access.",
  artifacts: [
    {
      id: "ual",
      title: "Unified Audit Log export, Operation MailItemsAccessed, mailbox i.marwood@vesperhealth.example, 23 to 24 November (CreationTime is UTC)",
      format: "mono",
      body: [
        mia({ id: "1c0e5f7a-8b2d-4a61-9e3f-5d7c2b8a4e10", time: "2026-11-23T14:09:12", app: POLICYDOCS, ip: "192.0.2.77", count: 2, session: "8c440ed1-4676-47ed-935b-200a2e4d2c37", ids: ["broker-commission-schedule-2026", "member-appeal-8831-2026"] }),
        mia({ id: "4b7d2e91-0c3a-4f58-b6e2-7a1d9c5f3e22", time: "2026-11-23T16:20:31", app: CLAIMSDESK, ip: "10.40.12.8", count: 2, session: "2f6b8e03-91c4-4d7a-8e5b-0c3d6a9f1b47", ids: ["claims-q4-escalations-0412", "weekly-claims-sla-report-47"] }),
        mia({ id: "b74d68d5-2d2d-4ff8-b041-bd89d354c237", time: "2026-11-24T03:11:47", app: POLICYDOCS, ip: "192.0.2.77", count: 4, session: "8c440ed1-4676-47ed-935b-200a2e4d2c37", ids: ["claims-q4-escalations-0412", "member-appeal-8831-2026", "provider-payment-run-1123", "fraud-review-panel-notes-17"] }),
        mia({ id: "e2a91c47-6d3f-4b08-a5e1-3f8c7d2b9a65", time: "2026-11-24T05:42:03", app: POLICYDOCS, ip: "192.0.2.77", count: 3, session: "8c440ed1-4676-47ed-935b-200a2e4d2c37", ids: ["provider-payment-run-1123", "stoploss-reinsurance-draft-v3", "claims-fraud-hotline-weekly-48"] }),
      ].join("\n"),
    },
    {
      id: "apps",
      title: "Enterprise applications with delegated mail access, Vesper tenant (extract)",
      format: "text",
      body: `PolicyDocs Viewer: application id ${POLICYDOCS}, user consent by i.marwood on 23 November 2026 14:02 UTC, scopes openid profile offline_access User.Read Mail.Read. Not reviewed.\nVesper ClaimsDesk: application id ${CLAIMSDESK}, admin consent on 2 March 2026 (change CHG-2026-0214), scope Mail.Read for the claims team, runs from 10.40.12.8. Approved line-of-business app.`,
    },
  ],
  steps: [
    {
      kind: "fields", id: "list", xp: 40,
      prompt: "1. Keep only the records whose AppId is PolicyDocs Viewer's application id.\n2. From those records, list every InternetMessageId under Folders. A message read twice goes on the list once.\n3. Count the distinct messages and note the first access time.\n4. Decide whether LogonType 0 (Owner) takes any record off the list.",
      artifactIds: ["ual", "apps"],
      fields: [
        {
          id: "msgs", label: "Every message the app read (InternetMessageId values, comma separated)", format: "set", item: "email",
          accept: [
            "broker-commission-schedule-2026@vesperhealth.example", "member-appeal-8831-2026@vesperhealth.example",
            "claims-q4-escalations-0412@vesperhealth.example", "provider-payment-run-1123@vesperhealth.example",
            "fraud-review-panel-notes-17@vesperhealth.example", "stoploss-reinsurance-draft-v3@vesperhealth.example",
            "claims-fraud-hotline-weekly-48@vesperhealth.example",
          ],
          coach: "Filter on AppId first. Then take every InternetMessageId from those records only, and list each message once.",
          traps: [{ value: "weekly-claims-sla-report-47@vesperhealth.example", item: true, say: "That message was read by Vesper ClaimsDesk, the approved claims app, from 10.40.12.8. Its record has a different AppId, so it does not belong on the list for PolicyDocs Viewer." }],
        },
        {
          id: "count", label: "How many distinct messages did the app read?", format: "int",
          accept: ["7"],
          coach: "Count distinct InternetMessageId values, not records and not the sum of OperationCount: two messages were read twice.",
          traps: [{ value: "9", say: "9 is the sum of OperationCount over the app's records. Two messages were opened twice, so they count once on a list of exposed messages." }],
        },
        {
          id: "first", label: "First time the app read mail (UTC)", format: "utc", tolerance: 1,
          accept: ["2026-11-23 14:09", "14:09"],
          coach: "The earliest CreationTime among the app's records. UAL CreationTime is UTC.",
          traps: [{ value: "2026-11-24 03:11", say: "That is the record the alert fired on. The app was already reading mail the afternoon before." }],
        },
        {
          id: "owner", label: "Does LogonType 0 (Owner) take any of these records off the list?", format: "choice",
          options: ["No: an app acting under a delegated grant acts as the user", "Yes: Owner means Ivetta opened them herself"],
          accept: ["No: an app acting under a delegated grant acts as the user"],
          coach: "Read the reading's note on LogonType and delegated grants. Who does the app act as?",
        },
      ],
      hint: "Filter first, list second, count third. A record is not a message: one Bind record can list several messages, and the same message can appear in two records.",
      where: "Each record's application id, CreationTime and Folders.FolderItems. The applications extract tells you which id is which app.",
      worked: "PolicyDocs Viewer's AppId appears in three records: 23 Nov 14:09:12 (2 messages), 24 Nov 03:11:47 (4) and 05:42:03 (3). Distinct messages: broker-commission-schedule-2026, member-appeal-8831-2026, claims-q4-escalations-0412, provider-payment-run-1123, fraud-review-panel-notes-17, stoploss-reinsurance-draft-v3, claims-fraud-hotline-weekly-48, all @vesperhealth.example: 7 (OperationCount sums to 9 because two were read twice). First access 14:09 UTC on 23 November, seven minutes after consent. weekly-claims-sla-report-47 was read by ClaimsDesk, not the app. LogonType 0 removes nothing: under a delegated grant the app acts as Ivetta.",
      debrief: "The message list, not the alert, is what the privacy officer can work with: each InternetMessageId opens one message whose content decides whether personal or health data was exposed. Filtering on AppId keeps an approved app's reads out of the notice, and counting distinct messages keeps the number honest.",
    },
  ],
};

export const IRCLD_MX2: MissionTask = {
  type: "mission",
  id: "ircld-mx2",
  heading: "Does CHG-2026-1187 Cover This Assignment?",
  mentor: MENTOR,
  story: "Tuesday 02:31 UTC. While Desmond works the consent, the rule \"Azure role assignment created outside business hours\" fires on the claims analytics subscription. The platform on-call says a release was due tonight. Desmond: \"Due tonight is a sentence. The record is the check: identity, time, role and scope, all four, against the Activity record.\"",
  objective: "Compare the Activity record with the change records and the platform register, and name the change that covers it, if any.",
  artifacts: [
    {
      id: "chg",
      title: "Change records, claims analytics platform (times UTC)",
      format: "text",
      body: "CHG-2026-1187, approved 21 November. Window: 24 November 02:00 to 03:00. Implementer: release pipeline vesper-platform-deploy. Change: grant Reader (role definition acdd72a7-3385-48ef-bd42-f606fba81ae7) on resource group rg-claims-analytics to the scoring function's managed identity, principal id a062737a-ff87-4d9a-9182-250c93968799.\n\nCHG-2026-1192, approved 23 November. Window: 25 November 02:00 to 03:00. Implementer: release pipeline vesper-platform-deploy. Change: grant Contributor (role definition b24988ac-6180-42a0-ab88-20f7382dd24c) on resource group rg-claims-reporting to the reporting job's managed identity, principal id 5d93e0b4-7c21-4a8f-9e6d-c1b07f42a3e8.",
    },
    {
      id: "reg",
      title: "Platform team register (extract)",
      format: "text",
      body: "vesper-platform-deploy: application id d38dd0f5-5903-4bb1-b4e4-74f056d0ee38, service principal object id 77b6b8be-de69-4077-99e0-eff9566152c0, holds Owner on the claims analytics subscription to run releases, build agents behind 203.0.113.40.",
    },
    {
      id: "act",
      title: "Azure Activity log record (resource-log export)",
      format: "mono",
      body: JSON.stringify({
        time: "2026-11-24T02:30:05.4418832Z",
        operationName: "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
        category: "Administrative", resultType: "Success", resultSignature: "Succeeded.Created", callerIpAddress: "203.0.113.40",
        identity: {
          authorization: {
            scope: "/subscriptions/6501d399-660a-4b96-8a0e-a056fbe7cbd2/resourceGroups/rg-claims-analytics/providers/Microsoft.Authorization/roleAssignments/42326655-2da5-4523-a0ee-46a7f62ab981",
            action: "Microsoft.Authorization/roleAssignments/write",
            evidence: { role: "Owner", principalId: "77b6b8be-de69-4077-99e0-eff9566152c0", principalType: "ServicePrincipal" },
          },
          claims: { appid: "d38dd0f5-5903-4bb1-b4e4-74f056d0ee38", "http://schemas.microsoft.com/identity/claims/objectidentifier": "77b6b8be-de69-4077-99e0-eff9566152c0" },
        },
        properties: {
          statusCode: "Created",
          requestbody: "{\"Id\":\"42326655-2da5-4523-a0ee-46a7f62ab981\",\"Properties\":{\"PrincipalId\":\"a062737a-ff87-4d9a-9182-250c93968799\",\"PrincipalType\":\"ServicePrincipal\",\"RoleDefinitionId\":\"/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7\",\"Scope\":\"/subscriptions/6501d399-660a-4b96-8a0e-a056fbe7cbd2/resourceGroups/rg-claims-analytics\"}}",
        },
      }, null, 2),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. From the Activity record, read who made the call (identity.claims.appid), when, and what was granted to whom (properties.requestbody).\n2. Check each against both change records and the register.\n3. Name the change that covers it, or type none.",
      artifactIds: ["act", "chg", "reg"],
      fields: [
        {
          id: "role", label: "Which role did this write grant?", format: "choice",
          options: ["Reader", "Owner", "Contributor"], accept: ["Reader"],
          coach: "The granted role is the RoleDefinitionId inside properties.requestbody. identity.authorization.evidence is the caller's own role, the one that allowed it to make the write.",
          traps: [{ value: "Owner", say: "Owner is in identity.authorization.evidence: the pipeline's own role that allowed the call. The role granted is in the request body." }],
        },
        {
          id: "chg", label: "The change that covers this assignment (number, or none)", format: "text",
          accept: ["CHG-2026-1187", "CHG20261187"],
          coach: "Four things must fit: the implementer's application id, the window, the role definition, and the principal and scope in the request body.",
          traps: [
            { value: "CHG-2026-1192", say: "Same pipeline, but that change grants Contributor on rg-claims-reporting to another principal, tomorrow night. It covers nothing here." },
            { value: "none", say: "One record fits on all four points. Compare the request body with each change." },
          ],
        },
      ],
      hint: "Two different principals appear in this record: the one that made the call and the one that received the role. Keep them apart before you compare.",
      where: "Activity record: time, the caller's claims, properties.requestbody (PrincipalId, RoleDefinitionId, Scope). Change records: window, role definition, principal, resource group.",
      worked: "The caller is appid d38dd0f5-5903-4bb1-b4e4-74f056d0ee38, the pipeline in the register, from 203.0.113.40. The request body grants role definition acdd72a7-3385-48ef-bd42-f606fba81ae7 (Reader) to principal a062737a-ff87-4d9a-9182-250c93968799 on rg-claims-analytics at 02:30:05 UTC. CHG-2026-1187 matches all four: implementer, window 02:00 to 03:00, Reader, principal and resource group. CHG-2026-1192 is Contributor on another resource group for another principal, tomorrow.",
      debrief: "A role write has two principals: the caller, whose own role sits in evidence, and the recipient in the request body. A change covers the alert only when the caller, the window, the granted role and the recipient with its scope all match. Here they do, so the verdict that follows can rest on a record you checked yourself.",
    },
  ],
};

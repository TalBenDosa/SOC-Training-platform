/**
 * containment-strategy-timing (room review wave 2).
 *  - IRCS_CC1: the plan-row check before the 13:31 detection verdict (ircs-ac2).
 *  - IRCS_MX1 (signature): the 13:46 verification board. Mark which plan rows are requested but not
 *    yet effective, set the follow-up for the offline laptop, and write the register update for the IC.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRCS_CC1: MissionTask = changeCheck({
  id: "ircs-cc1",
  heading: "Before the Verdict: Which Plan Row Covers the 13:31 Disable?",
  story: "13:31:40 UTC. The custom detection Account disabled outside a change window fires. No change ticket covers it, but the containment plan is the authorization for this window, and two of its rows disable accounts as the same admin within a minute. Match the record to its row before you classify it.",
  alert: {
    title: "Entra ID directory audit (Microsoft Graph directoryAudit, trimmed)",
    body: [
      "activityDateTime: 2026-11-16T13:31:12.0846113Z   activityDisplayName: Disable account   category: UserManagement   result: success",
      "initiatedBy.user.userPrincipalName: adm.avalcourt@rowanpike.example   initiatedBy.user.ipAddress: 203.0.113.20",
      "targetResources[0].userPrincipalName: svc-scan02@rowanpike.example   modifiedProperties: AccountEnabled [true] -> [false]",
    ].join("\n"),
  },
  calendar: {
    title: "Containment plan IR-1147, T0 13:30 UTC (rows that change accounts or mail)",
    body: [
      "ID   | Time  | Action                                                        | Owner (signed in as)",
      "C-03 | 13:30 | Disable adm.rp-it03 and revoke its sessions                    | Augustin (adm.avalcourt)",
      "C-05 | 13:31 | Disable svc-scan02; revoke sessions for it and for l.zelinska  | Augustin (adm.avalcourt)",
      "C-06 | 13:33 | Remove the forwarding rule from Lucan's mailbox                | Oona Tsvetkova (adm.otsvetkova)",
      "",
      "Expected alerts: Account disabled outside a change window, once for C-03 and once for C-05. Office address 203.0.113.20.",
    ].join("\n"),
  },
  recordNoun: "plan row",
  record: ["C-05", "C05"],
  coachRecord: "Two rows disable accounts as adm.avalcourt. Which one names this target?",
  nearMiss: {
    id: "C-03",
    reason: "It is for a different account",
    say: "C-03 is the same owner and the same minute, but it disables adm.rp-it03. The record's target is svc-scan02.",
  },
  otherTraps: [{ value: "C-06", say: "C-06 removes a mailbox rule, run by Oona. The record is an account disable by adm.avalcourt." }],
  reasonOptions: ["It is for a different account", "Its time does not match 13:31", "It names a different owner", "Nothing, it covers the alert as well"],
  coachReason: "Same owner, nearly the same time. What is being disabled?",
  hint: "Initiator, address, target, time: the row must match all four.",
  where: "initiatedBy, ipAddress, targetResources and activityDateTime in the record; every column of the plan rows.",
  worked: "C-05 covers it: adm.avalcourt from the office address 203.0.113.20 disables svc-scan02 at 13:31, the planned time, and the plan lists this alert as expected. C-03 is the same owner a minute earlier, for adm.rp-it03.",
  debrief: "Rows that share an owner and a minute are easy to rubber-stamp. Had the target been an account in no row, or the initiator adm.rp-it03, this alert would have meant the intruder acting inside the window.",
});

const BOARD = [
  "Verification pull, 13:46 UTC Monday 16 November (Ilinca)",
  "V1  Defender machine action  RP-FS-02   Isolate                     Status Succeeded   LastUpdate 13:15:52   (C-00)",
  "V2  Defender machine action  RP-WS-114  CollectInvestigationPackage Status Succeeded   LastUpdate 13:24:10   (C-02)",
  "V3  Defender machine action  RP-FS-02   CollectInvestigationPackage Status Succeeded   LastUpdate 13:26:37   (C-02)",
  "V4  Entra audit  13:30:22  Disable account                               target adm.rp-it03   initiatedBy adm.avalcourt  success",
  "V5  Entra audit  13:30:25  Update StsRefreshTokenValidFrom Timestamp     target adm.rp-it03   initiatedBy adm.avalcourt  success",
  "V6  Defender machine action  RP-WS-114  Isolate                     Status Succeeded   LastUpdate 13:30:41   (C-04)",
  "V7  Defender machine action  RP-LT-031  Isolate                     Status Pending     LastUpdate 13:30:09   (C-04)",
  "V8  Entra audit  13:31:12  Disable account                               target svc-scan02    initiatedBy adm.avalcourt  success",
  "V9  Entra audit  13:31:19  Update StsRefreshTokenValidFrom Timestamp     target svc-scan02    initiatedBy adm.avalcourt  success",
  "V10 Exchange admin audit  13:33:40  Remove-InboxRule  -Identity 'l.zelinska\\Inv fwd'   Caller adm.otsvetkova   Succeeded",
  "V11 Defender indicator  203.0.113.88  IpAddress  Action BlockAndRemediation  created 13:35:10 by adm.otsvetkova; firewall policy deny-ioc-1147 enabled 13:35:44",
  "",
  "Searched, no rows returned:",
  "N1  Entra audit, target l.zelinska, 13:00 to 13:46",
  "N2  DeviceNetworkEvents, RemoteIP 203.0.113.88, after 13:36",
  "N3  Entra audit, Add user or New-InboxRule, after 13:30",
].join("\n");

const PLAN = [
  "Plan IR-1147 rows (from the plan in the reading)",
  "C-00 Isolate RP-FS-02 | C-02 Packages and memory, RP-WS-114 and RP-FS-02 | C-03 Disable adm.rp-it03, revoke its sessions",
  "C-04 Isolate RP-WS-114 and RP-LT-031 | C-05 Disable svc-scan02; revoke sessions for it and for l.zelinska",
  "C-06 Remove Lucan's forwarding rule | C-07 Block 203.0.113.88 (firewall and Defender indicator) | C-08 Verify",
].join("\n");

export const IRCS_MX1: MissionTask = {
  type: "mission",
  id: "ircs-mx1",
  heading: "The 13:46 Board: Requested or Contained?",
  story: "13:46 UTC. Every owner on the bridge says done. Augustin wants the containment register updated before anyone leaves the call, and a row is marked contained only when a record proves its whole action. You have the verification pull and the plan rows.",
  objective: "Mark the plan rows that are not yet fully effective, set the follow-up for the offline laptop, and write the register update for Augustin.",
  artifacts: [
    { id: "board", title: "Verification pull, 13:46", format: "mono", body: BOARD },
    { id: "plan", title: "Plan rows", format: "mono", body: PLAN },
  ],
  steps: [
    {
      kind: "fields",
      id: "board",
      prompt: [
        "1. For each plan row from C-00 to C-07, find the record that proves every part of its action.",
        "2. A machine action proves containment only at Succeeded. A row with two parts needs a record for both.",
        "3. Type the rows that are not yet fully effective.",
        "4. RP-LT-031 is offline. Type the time by which Ilinca must reissue its isolation if it never comes online.",
      ].join("\n"),
      artifactIds: ["board", "plan"],
      fields: [
        { id: "open", label: "Rows not yet fully effective", format: "set", item: "text", accept: ["C-04", "C-05"],
          coach: "One row has a device that has not received its action. One row has a part with no record at all.",
          traps: [
            { value: "C-03", item: true, say: "C-03 is proven: V4 disables adm.rp-it03 and V5 revokes its sessions." },
            { value: "C-06", item: true, say: "C-06 is proven: V10 shows Remove-InboxRule Succeeded for Lucan's rule." },
            { value: "C-07", item: true, say: "C-07 is proven: V11 shows the indicator and the firewall policy, and N2 shows nothing reaching the address after the block." },
            { value: "C-00", item: true, say: "C-00 is proven: V1 shows RP-FS-02 isolated, Succeeded at 13:15:52." },
            { value: "C-02", item: true, say: "C-02 is proven: V2 and V3 show both packages Succeeded." },
          ] },
        { id: "reissue", label: "Reissue the RP-LT-031 isolation by (UTC)", format: "utc", accept: ["2026-11-19T13:30:09Z"], tolerance: 5,
          coach: "How long does Defender keep retrying an isolation for an offline device, counted from when it was created?",
          traps: [{ value: "2026-11-17T13:30:09Z", say: "Defender keeps retrying for up to three days, not one." }] },
      ],
      xp: 30,
      hint: "Read each two-part row word by word: how many accounts does its revoke cover, and how many revoke records are there?",
      where: "The machine action statuses, the revoke records and the searches with no rows; the requested-is-not-contained section of the reading for the retry period.",
      worked: "C-04: RP-WS-114 is isolated (V6), but RP-LT-031 is Pending (V7), so it is requested, not contained. C-05: svc-scan02 is disabled and its sessions revoked (V8, V9), but N1 shows no revocation for l.zelinska. Defender retries an offline isolation for up to three days from 13:30:09, so reissue by 19 November 13:30 if the laptop never checks in.",
      debrief: "Both gaps hide behind owners who said done. A Pending action looks like an action, and a row with two parts reads as done when the first part has a record. The register only reflects what the records prove.",
    },
    {
      kind: "report",
      id: "register",
      prompt: "Write the register update Augustin reads out on the bridge. The checklist reads for facts, not length.",
      slots: [
        {
          id: "update", label: "Register update, 13:46", maxWords: 110, placeholder: "What is contained (with records), what is only requested, the next action and owner for each gap.",
          checks: [
            { label: "RP-LT-031 is requested, not contained (Pending)", anyOf: ["pending", "requested", "not contained", "not yet contained", "not isolated"] },
            { label: "the laptop gap is named", anyOf: ["rp-lt-031", "lt-031", "laptop"] },
            { label: "Lucan's sessions have no revocation record", anyOf: ["l.zelinska", "zelinska", "lucan"] },
            { label: "the next action for Lucan's account: revoke his sessions now", anyOf: ["revoke", "revocation", "stsrefreshtoken"] },
            { label: "a follow-up for the laptop: reissue or watch for it coming online (by 19 November)", anyOf: ["reissue", "re-issue", "comes online", "come online", "checks in", "19 nov", "three days", "3 days", "watch"] },
          ],
          forbidden: [
            { pattern: "re:\\b(all|everything|every row|containment)\\s+(is\\s+|are\\s+)?(complete|contained|done|held)\\b(?!\\s+except)", say: "Two rows are not yet effective. The register cannot report containment complete." },
          ],
        },
      ],
      hint: "Lead with the gaps: each one gets its record, its state and an owner.",
      where: "Your answers to the step before; the success criteria in the reading.",
      worked: "- **Contained (record):** RP-FS-02 and RP-WS-114 isolated (V1, V6); adm.rp-it03 and svc-scan02 disabled with sessions revoked (V4, V5, V8, V9); forwarding rule removed (V10); 203.0.113.88 blocked, no traffic since (V11, N2); no new account or rule (N3).\n- **Requested, not contained:** RP-LT-031 isolation Pending since 13:30:09. Ilinca watches for it coming online and reissues by 19 November 13:30.\n- **Missing:** no session revocation for l.zelinska (N1). Augustin revokes now as adm.avalcourt; Ilinca confirms the record.\n- **Criteria clock:** keeps running from 13:30; not reported met until both gaps close.",
      debrief: "The update tells the bridge exactly what is proven and who closes each gap. Reporting containment complete at 13:46 would have sent everyone off the call with a laptop and a session still open.",
      solution: { slots: {
        update: "Contained with records: RP-FS-02, RP-WS-114, adm.rp-it03, svc-scan02, the forwarding rule, the block. Gaps: RP-LT-031 isolation is Pending, requested not contained; Ilinca watches for it to come online and reissues by 19 November. No revocation record for l.zelinska; Augustin revokes the sessions now.",
      } },
      xp: 30,
    },
  ],
};

/**
 * recovery-planning-clean-restore (room review wave 2).
 *  - IRREC_CC1: the change record check before the vault-lock verdict (irrec-ac1).
 *  - IRREC_MX1 (signature): pick the restore point for each server from the locked vault's copy
 *    list and scan results, applying each server's cutoff first and the scan state second.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRREC_CC1: MissionTask = changeCheck({
  id: "irrec-cc1",
  heading: "Before the Verdict: Which Change Record Covers the Vault Lock?",
  story: "28 November. The rule AWS Backup vault configuration changed during an open incident fires in the new recovery account. Bastian has three backup changes in flight this week. Match the call to the change record that covers this vault and this action before you give a verdict.",
  alert: {
    title: "AWS CloudTrail record, recovery account 562093817406 (trimmed)",
    body: [
      "eventTime: 2026-11-28T10:02:41Z   eventName: PutBackupVaultLockConfiguration (AWS Backup)",
      "userIdentity.arn: arn:aws:sts::562093817406:assumed-role/CobblefordBackupAdmin/b.abernethy   sourceIPAddress: 198.51.100.24",
      "requestParameters: backupVaultName=cg-recovery-daily  changeableForDays=3  minRetentionDays=35  maxRetentionDays=400",
      "responseElements: null",
    ].join("\n"),
  },
  calendar: {
    title: "ServiceNow change records, recovery account (approved by Nell)",
    body: [
      "Number      | Short description                                                     | Planned | Implementer",
      "CHG0048209  | Create vault cg-recovery-daily and the daily backup plan                | 27 Nov  | b.abernethy",
      "CHG0048213  | Compliance-mode lock on cg-recovery-daily (grace 3 days, 35 to 400 days) | 28 Nov  | b.abernethy",
      "CHG0048215  | Compliance-mode lock on cg-recovery-weekly (grace 3 days, 35 to 400 days) | 28 Nov  | b.abernethy",
      "",
      "Head office internet address: 198.51.100.24.",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG0048213"],
  coachRecord: "Two records lock a vault on the same day. Which vault is in backupVaultName?",
  nearMiss: {
    id: "CHG0048215",
    reason: "It names a different vault",
    say: "CHG0048215 is the same lock, same day, same implementer, but for cg-recovery-weekly. The call locked cg-recovery-daily.",
  },
  otherTraps: [{ value: "CHG0048209", say: "CHG0048209 creates the vault and its plan. It does not approve a lock." }],
  reasonOptions: ["It names a different vault", "It approves a different action", "It is for a different day", "Nothing, it covers the call as well"],
  coachReason: "Same action, same day. Compare the vault names.",
  hint: "Vault, action, parameters, caller: the record must match all four.",
  where: "eventName, backupVaultName and the lock parameters in the record; every row of the change list.",
  worked: "CHG0048213 covers it: a compliance-mode lock on cg-recovery-daily with a 3-day grace and 35 to 400 days, by b.abernethy from the head office address. CHG0048215 is the same lock for cg-recovery-weekly.",
  debrief: "The backup API is the one the intruder abused on 21 November. If this call had weakened a lock, or named a vault no record covers, the same rule would be catching the next attempt on the recovery copies.",
});

const COPIES = [
  "aws backup list-recovery-points-by-backup-vault --backup-vault-name cg-lag-vault (shared to the recovery account), with the latest full GuardDuty Malware Protection scan of each",
  "",
  "Server    | Created (UTC)  | Recovery point ID                     | Scan state             | Scan result",
  "CG-SUP01  | 03 Nov 22:00   | 5C2E81A4-0B9D-4F6E-9A13-7D48C0E25B61  | COMPLETED              | NO_THREATS_FOUND",
  "CG-SUP01  | 04 Nov 22:00   | A7F0D3B2-61C8-4E95-B2D4-0E9F7A1C3586  | COMPLETED              | NO_THREATS_FOUND",
  "CG-SUP01  | 22 Nov 22:00   | 1D9B46E0-C3A7-4B28-8F51-62E0D9A7B4C3  | COMPLETED              | THREATS_FOUND",
  "CG-SQL01  | 08 Nov 22:00   | 3E8A0F71-D24B-4C69-A0E5-B91C7F2D6A48  | COMPLETED              | NO_THREATS_FOUND",
  "CG-SQL01  | 09 Nov 22:00   | 9B14C6D2-7E3F-4A80-B5C1-D06E2A8F9137  | COMPLETED              | NO_THREATS_FOUND",
  "CG-SQL01  | 10 Nov 22:00   | E2D7A5C9-14B6-4F03-8C7A-5A91B3E0D268  | COMPLETED              | NO_THREATS_FOUND",
  "CG-SQL01  | 22 Nov 22:00   | 6F0C9B38-A2E1-4D57-91B6-C83D47E5F012  | COMPLETED              | NO_THREATS_FOUND",
  "CG-WMS01  | 08 Nov 22:00   | D0073DAD-716F-481B-A85B-A1B03D39375C  | COMPLETED              | NO_THREATS_FOUND",
  "CG-WMS01  | 09 Nov 22:00   | B7038E0C-903F-49D7-BAD1-F599E57846E4  | COMPLETED_WITH_ISSUES  | NO_THREATS_FOUND (second scan: same)",
  "CG-WMS01  | 10 Nov 22:00   | F95DF062-8510-4A52-8064-B797EAD88C2D  | COMPLETED              | NO_THREATS_FOUND",
  "CG-ORD01  | 08 Nov 22:00   | 0A6E3D95-B71C-4F28-9E04-37C5A1D8B26F  | COMPLETED              | NO_THREATS_FOUND",
  "CG-ORD01  | 09 Nov 22:00   | B64AEF4D-5FAD-4171-8571-D175E1618639  | COMPLETED              | NO_THREATS_FOUND",
  "CG-ORD01  | 19 Nov 22:00   | 8C51F2A7-3D90-4B6E-A7C8-F14B09E3D527  | COMPLETED              | THREATS_FOUND (tools dropped 18 Nov)",
  "",
  "Cutoffs from the timeline: domain-joined servers 09 Nov 23:40; CG-SUP01 (not domain-joined) 04 Nov 02:17.",
].join("\n");

export const IRREC_MX1: MissionTask = {
  type: "mission",
  id: "irrec-mx1",
  heading: "Pick the Restore Point for Each Server",
  story: "27 November. The clean room is ready and Bastian is waiting for the restore list. The locked vault holds every candidate, and each one has a scan result. Your list decides what Cobbleford runs on for the next year, so each pick follows the cutoff first and the scan second.",
  objective: "Give the recovery point for CG-SUP01's content, and the restore point for CG-SQL01, CG-WMS01 and CG-ORD01.",
  artifacts: [{ id: "copies", title: "cg-lag-vault copies and scans", format: "mono", body: COPIES }],
  steps: [
    {
      kind: "fields",
      id: "picks",
      prompt: [
        "1. For each server, drop every copy taken after its cutoff.",
        "2. Of the copies left, drop any whose scan did not examine the whole copy.",
        "3. Type the newest remaining recovery point ID for each server. CG-SUP01 is rebuilt from the gold image; its pick is only the copy its content is loaded from.",
      ].join("\n"),
      artifactIds: ["copies"],
      fields: [
        { id: "sup", label: "CG-SUP01 content copy, recovery point ID", format: "text", accept: ["5C2E81A4-0B9D-4F6E-9A13-7D48C0E25B61"],
          coach: "CG-SUP01 is not domain-joined. Its cutoff is the web shell, 04 Nov 02:17.",
          traps: [{ value: "A7F0D3B2-61C8-4E95-B2D4-0E9F7A1C3586", say: "The 04 Nov 22:00 copy was taken twenty hours after the web shell was written. A clean scan does not prove a copy is clean." }] },
        { id: "sql", label: "CG-SQL01 recovery point ID", format: "text", accept: ["9B14C6D2-7E3F-4A80-B5C1-D06E2A8F9137"],
          coach: "Domain-joined: the cutoff is 09 Nov 23:40.",
          traps: [
            { value: "6F0C9B38-A2E1-4D57-91B6-C83D47E5F012", say: "The 22 Nov copy is the newest and scans clean, but it was taken after nearly 13 days of domain admin control." },
            { value: "E2D7A5C9-14B6-4F03-8C7A-5A91B3E0D268", say: "The 10 Nov copy is after the 09 Nov 23:40 cutoff." },
            { value: "3E8A0F71-D24B-4C69-A0E5-B91C7F2D6A48", say: "The 08 Nov copy is clean, but the 09 Nov 22:00 copy is also before the cutoff and fully scanned. Restore the newest safe copy." },
          ] },
        { id: "wms", label: "CG-WMS01 recovery point ID", format: "text", accept: ["D0073DAD-716F-481B-A85B-A1B03D39375C"],
          coach: "Check the scan state of the copy just before the cutoff.",
          traps: [{ value: "B7038E0C-903F-49D7-BAD1-F599E57846E4", say: "The 09 Nov copy finished COMPLETED_WITH_ISSUES twice: part of it was never scanned, so its clean result does not cover it." }] },
        { id: "ord", label: "CG-ORD01 recovery point ID", format: "text", accept: ["B64AEF4D-5FAD-4171-8571-D175E1618639"],
          coach: "Domain-joined, so the same cutoff as CG-SQL01.",
          traps: [{ value: "8C51F2A7-3D90-4B6E-A7C8-F14B09E3D527", say: "The 19 Nov copy holds the tools dropped on 18 Nov, and it is after the cutoff anyway." }] },
      ],
      xp: 45,
      hint: "Cutoff first, then scan state, then newest.",
      where: "The Created, Scan state and Scan result columns; the cutoff line under the list.",
      worked: "CG-SUP01: 03 Nov 22:00 (5C2E81A4...), the last copy before the 04 Nov 02:17 web shell. CG-SQL01: 09 Nov 22:00 (9B14C6D2...), the newest before 09 Nov 23:40, fully scanned. CG-WMS01: 08 Nov 22:00 (D0073DAD...), because the 09 Nov copy was only partly scanned. CG-ORD01: 09 Nov 22:00 (B64AEF4D...), the newest before the cutoff; its 19 Nov copy carries the tools. CG-SUP01 itself is rebuilt; the 03 Nov copy only supplies its content, scanned again before loading.",
      debrief: "Each pick is the newest copy the evidence lets you trust. The newest clean scan is a trap twice over: CG-SQL01's 22 Nov copy scans clean after thirteen days of domain admin control, and CG-WMS01's 09 Nov copy was never fully scanned. A scan hit in a copy before its cutoff would have meant the timeline was wrong.",
    },
  ],
};

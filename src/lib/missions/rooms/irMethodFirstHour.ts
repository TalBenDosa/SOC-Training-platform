/**
 * Room "incident-response-methodology", signature exercise (room review wave 2): the
 * first-hour incident record. The SentinelOne case on SRV-FILE01 from the room's
 * log analysis, the responders' chat from the first half hour, and the severity
 * matrix. The learner sets the severity and the current PICERL phase, scopes the
 * hosts, picks the next containment step, then writes the five-part incident record
 * the CISO asked for.
 */
import type { MissionTask } from "../types";

const STORYLINE = [
  "SentinelOne threat export, storyline 5E7A0C91D24B38F6 (times UTC, 2025-06-24)",
  "",
  "Threat:       Ransom.LockBit3.0   classification Ransomware   confidence malicious",
  "Endpoint:     SRV-FILE01   file C:\\Windows\\Temp\\svchost.exe (SHA1 3f1c0e9a7b25d4e8c61f0a92b7d43e5c18a6f720)",
  "13:58:41      svchost.exe created by DOMAIN\\svc-backup, logon type 10 (RDP) from 10.10.4.22 (WKS-ACC-07)",
  "14:29:03      first File Rename to .k3Rv9WqTz on D:\\Shares\\Finance",
  "14:31:50      SMB writes to \\\\SRV-NAS01\\shared begin from SRV-FILE01",
  "14:32:11      threat raised, mitigation: kill + quarantine   status: mitigated",
  "Renames:      15,847 on C:\\, D:\\ and \\\\SRV-NAS01\\shared",
].join("\n");

const CHAT = [
  "#inc-2025-0624-ransomware (times UTC)",
  "",
  "14:32  pager           P1: SentinelOne Ransom.LockBit3.0 on SRV-FILE01",
  "14:35  you             Network quarantine (Disconnect from network) sent to SRV-FILE01 from the SentinelOne console. Agent confirms 14:35:40.",
  "14:38  M. Ortega (IT)  Set \\\\SRV-NAS01\\shared to read-only. Renames on the NAS stopped at 14:39.",
  "14:41  J. Park (IR)    Memory capture of SRV-FILE01 started through the agent. Done 14:52, SHA256 in the case folder.",
  "14:44  M. Ortega (IT)  Backups on SRV-BKP01 checked: untouched, last good copy of SRV-FILE01 is 02:00 today, NAS snapshot 13:00.",
  "14:50  J. Park (IR)    The binary was dropped by svc-backup over RDP from WKS-ACC-07 at 13:58. Nobody has looked at WKS-ACC-07 yet. svc-backup is still enabled.",
  "14:55  D. Lund (CISO)  Is anything still encrypting? I need a written status by 15:30.",
  "14:58  M. Ortega (IT)  Can I reimage SRV-FILE01 now and restore the 02:00 backup?",
  "14:59  J. Park (IR)    Not yet. We do not know how they got in or what else they left.",
].join("\n");

const MATRIX = [
  "Severity matrix (incident response plan, section 4)",
  "P1  Data encrypted or destroyed on more than one server, or a business-critical service down, or regulated data at risk",
  "P2  One server or one critical account compromised, contained, no spread seen",
  "P3  One workstation or one standard account compromised, contained",
  "P4  Policy violation or attempt with no compromise",
].join("\n");

export const IR_METHOD_FIRST_HOUR: MissionTask = {
  type: "mission",
  id: "ir-method-record",
  heading: "The First-Hour Incident Record",
  mentor: "Imogen Achieng, Incident Manager",
  story: "Twenty-seven minutes after the pager, the chat is long and the CISO wants it short. Imogen: \"The incident record is where the first hour becomes something others can act on. What happened, how far it reached, what we did and when, what evidence we kept, and what happens next and who owns it. And be exact about the phase: we stopped the bleeding, we have not cleaned anything.\"",
  objective: "Set severity, phase and scope, pick the next containment step, then write the five-part incident record.",
  artifacts: [
    { id: "storyline", title: "SentinelOne storyline", format: "mono", body: STORYLINE },
    { id: "chat", title: "Incident channel, first half hour", format: "mono", body: CHAT },
    { id: "matrix", title: "Severity matrix", format: "mono", body: MATRIX },
  ],
  steps: [
    {
      kind: "fields", id: "status", xp: 40,
      prompt: "1. Use the matrix to set the **severity**.\n2. Name the PICERL **phase** the response is in right now, at 14:59.\n3. List every **host** in scope so far, one per line.\n4. Pick the **next containment step**.",
      artifactIds: ["storyline", "chat", "matrix"],
      fields: [
        {
          id: "severity", label: "Severity", format: "choice", options: ["P1", "P2", "P3", "P4"], accept: ["P1"],
          coach: "How many servers had files encrypted?",
          traps: [{ value: "P2", say: "P2 is one server, contained, with no spread. Files were renamed on SRV-FILE01 and on the NAS share: two servers." }],
        },
        {
          id: "phase", label: "Phase now", format: "choice", options: ["Identification", "Containment", "Eradication", "Recovery"], accept: ["Containment"],
          coach: "Two hosts are cut off, one is not, the entry point is still open, and nothing has been removed or restored.",
          traps: [
            { value: "Eradication", say: "Eradication removes the attacker's foothold everywhere. Nothing has been removed yet, WKS-ACC-07 is untouched and svc-backup is still enabled." },
            { value: "Recovery", say: "Recovery is the reimage and restore IT is asking for. J. Park has said not yet, for good reason." },
          ],
        },
        {
          id: "scope", label: "Hosts in scope", format: "set", item: "host",
          accept: ["SRV-FILE01", "SRV-NAS01", "WKS-ACC-07"],
          coach: "Where was data encrypted, and where did the attacker come from?",
          traps: [{ value: "SRV-BKP01", item: true, say: "SRV-BKP01 was checked and is untouched. Note it in the record as checked, not as affected." }],
        },
        {
          id: "next", label: "Next containment step", format: "choice",
          options: [
            "Isolate WKS-ACC-07 and disable svc-backup",
            "Reimage SRV-FILE01 and restore the 02:00 backup",
            "Release SRV-FILE01 from quarantine now that SentinelOne says mitigated",
            "Power off SRV-NAS01",
          ],
          accept: ["Isolate WKS-ACC-07 and disable svc-backup"],
          coach: "The attacker's way in is still open. What did they use, and from where?",
          traps: [{ value: "Reimage SRV-FILE01 and restore the 02:00 backup", say: "That is recovery. It destroys disk evidence and restores a server the attacker can reach again through svc-backup from WKS-ACC-07." }],
        },
      ],
      hint: "Severity from the matrix; phase from what has and has not been done; scope from where the damage is and where the attacker came from.",
      where: "Storyline: the 13:58 line names the source host and account; the renames cover two servers. Chat: 14:35 and 14:38 contain two hosts; 14:50 says the third has not been touched.",
      worked: "**P1** (encryption on two servers). **Containment**: SRV-FILE01 quarantined, the NAS share read-only, but the entry point is open. Scope: **SRV-FILE01, SRV-NAS01, WKS-ACC-07** (SRV-BKP01 checked, clean). Next: **isolate WKS-ACC-07 and disable svc-backup**.",
      debrief: "Mitigated on one agent is not contained in the incident. The attacker came in with a service account from a workstation nobody has touched, so containment is not finished until that path is closed.",
    },
    {
      kind: "report", id: "record", xp: 60,
      prompt: "Write the incident record for D. Lund, one slot at a time. Times in UTC. Only what the evidence shows.",
      slots: [
        {
          id: "summary", label: "1. Summary", maxWords: 50, placeholder: "What happened, severity, phase",
          checks: [
            { label: "Says ransomware (LockBit)", anyOf: ["ransomware", "lockbit"] },
            { label: "States the severity", anyOf: ["P1"] },
            { label: "States the phase", anyOf: ["containment"] },
          ],
          forbidden: [{ pattern: "re:(?<!not |not yet |no )\\b(eradicated|recovered|restored|resolved)\\b", say: "Nothing has been eradicated or restored yet. The record must not say so." }],
        },
        {
          id: "scope", label: "2. Scope so far", maxWords: 50, placeholder: "Hosts, account, what was checked",
          checks: [
            { label: "Names SRV-FILE01", anyOf: ["SRV-FILE01"] },
            { label: "Names the NAS share", anyOf: ["SRV-NAS01"] },
            { label: "Names the source workstation", anyOf: ["WKS-ACC-07", "10.10.4.22"] },
            { label: "Names the account used", anyOf: ["svc-backup"] },
          ],
        },
        {
          id: "actions", label: "3. Actions taken, with times", maxWords: 60, placeholder: "Each action and its UTC time",
          checks: [
            { label: "Quarantine of SRV-FILE01 at 14:35", anyOf: ["14:35"] },
            { label: "NAS share read-only at 14:38", anyOf: ["14:38", "14:39"] },
          ],
        },
        {
          id: "evidence", label: "4. Evidence preserved", maxWords: 40, placeholder: "What was kept, and where",
          checks: [
            { label: "Memory capture of SRV-FILE01", anyOf: ["memory"] },
            { label: "Where or how it is kept", anyOf: ["hash", "sha256", "case folder"] },
          ],
        },
        {
          id: "next", label: "5. Next steps and owners", maxWords: 60, placeholder: "Each step with an owner",
          checks: [
            { label: "Isolate WKS-ACC-07", anyOf: ["WKS-ACC-07"] },
            { label: "Disable svc-backup", anyOf: ["svc-backup"] },
            { label: "Names an owner", anyOf: ["Park", "Ortega", "IR", "IT", "SOC", "owner"] },
            { label: "Holds the reimage until the entry point is known", anyOf: ["hold", "not yet", "after", "until", "wait"] },
          ],
          forbidden: [{ pattern: "re:\\b(release|lift|remove)\\b[^.]{0,30}\\bquarantine", say: "Keep SRV-FILE01 quarantined: the agent's 'mitigated' covers one process, not the attacker's access." }],
        },
      ],
      solution: {
        slots: {
          summary: "LockBit 3.0 ransomware encrypted files on a file server and a NAS share. Severity P1. Phase: containment, in progress.",
          scope: "SRV-FILE01 (C:, D:) and SRV-NAS01 share 'shared' encrypted; entry by svc-backup over RDP from WKS-ACC-07 (10.10.4.22) at 13:58. SRV-BKP01 checked, clean.",
          actions: "14:35 SRV-FILE01 network quarantine from SentinelOne. 14:38 NAS share set read-only, renames stopped 14:39.",
          evidence: "Memory capture of SRV-FILE01 14:41 to 14:52, SHA256 in the case folder; SentinelOne storyline kept.",
          next: "IR (J. Park): isolate WKS-ACC-07 and disable svc-backup now. IR: find the entry point and persistence. IT (M. Ortega): hold the reimage and restore until IR clears it.",
        },
      },
      hint: "Write for someone who was not in the channel. Every claim should point to a line in the storyline or the chat.",
      where: "Summary from the threat name, the matrix and step 1. Scope from the 13:58 line and the renames. Actions from 14:35 and 14:38. Evidence from 14:41. Next steps from 14:50 and 14:59.",
      worked: "1. LockBit 3.0 ransomware; P1; containment in progress.\n2. SRV-FILE01 and \\\\SRV-NAS01\\shared encrypted; svc-backup over RDP from WKS-ACC-07 at 13:58; SRV-BKP01 clean.\n3. 14:35 SRV-FILE01 quarantined; 14:38 NAS share read-only (renames stopped 14:39).\n4. Memory of SRV-FILE01, 14:41 to 14:52, hash in the case folder.\n5. IR: isolate WKS-ACC-07, disable svc-backup, find entry and persistence. IT: hold reimage and restore until IR clears it.",
      debrief: "The first-hour record is the incident's spine: later notes, the timeline and the final report all grow from it. Its most important line is often the one that says what has not been done yet.",
    },
  ],
};

/**
 * Room "soar-automation": two practical missions.
 *
 *   soar-mx1   approve or reject the playbook's block: read the run log task by task, find
 *              the stale enrichment and the address's real owner, fix the branch, write the
 *              approval-gate comment                                                  (fields, fields, report)
 *   soar-chg1  before the TicketHarbor verdict: which change record explains the failures (fields)
 *
 * The run log is a playbook run export as JSON (task ids, states, inputs, outputs, timings), the
 * register is a CSV export. Answers are server-side.
 */
import type { MissionTask } from "../types";

const MENTOR = "Freya Dlamini, SOAR Engineer";

// ─── soar-mx1: the approval gate ─────────────────────────────────────────────

const RUN_LOG = `{
  "investigationId": "91188",
  "incident": { "id": "91188", "name": "Brute Force - svc-rmm-agent", "severity": 2, "occurred": "2024-11-21T02:14:09Z" },
  "playbook": { "name": "Brute Force - Auto Containment v3", "version": 14, "runId": "run-4471" },
  "tasks": [
    { "taskId": "1", "name": "Extract indicators", "state": "Completed",
      "startDate": "2024-11-21T02:14:11Z", "completedDate": "2024-11-21T02:14:12Z",
      "outputs": { "IP.Address": "198.51.100.24", "Account.Username": "svc-rmm-agent", "failedLogonCount": 31 } },
    { "taskId": "2", "name": "IP reputation (VirusTotal)", "state": "Completed",
      "startDate": "2024-11-21T02:14:12Z", "completedDate": "2024-11-21T02:14:42Z",
      "note": "Integration request timed out after 30s; returned result from enrichment cache",
      "outputs": { "DBotScore.Score": 3, "DBotScore.Vendor": "VirusTotal", "IP.PositiveDetections": 7,
                   "cached": true, "cacheTimestamp": "2024-10-12T06:40:03Z" } },
    { "taskId": "3", "name": "IP reputation (AbuseIPDB)", "state": "Completed",
      "startDate": "2024-11-21T02:14:12Z", "completedDate": "2024-11-21T02:14:13Z",
      "outputs": { "AbuseIPDB.ConfidenceScore": 0, "AbuseIPDB.TotalReports": 0, "cached": false } },
    { "taskId": "4", "name": "Is internal IP?", "state": "Completed",
      "startDate": "2024-11-21T02:14:13Z", "completedDate": "2024-11-21T02:14:13Z",
      "inputs": { "list": "internal_ranges" },
      "outputs": { "isInternal": false } },
    { "taskId": "5", "name": "Decide: block?", "state": "Completed",
      "startDate": "2024-11-21T02:14:13Z", "completedDate": "2024-11-21T02:14:13Z",
      "inputs": { "condition": "max(DBotScore.Score) >= 3 and isInternal == false" },
      "outputs": { "branch": "block" } },
    { "taskId": "6", "name": "Block IP on perimeter firewall", "state": "Waiting",
      "startDate": "2024-11-21T02:14:14Z",
      "inputs": { "ip": "198.51.100.24", "rule": "SOAR-AUTO-BLOCK", "approvalRequired": true } }
  ]
}`;

const REGISTER = [
  `"range","owner","type","purpose","list"`,
  `"10.0.0.0/8","NexaCorp","internal","Corporate LAN and data center","internal_ranges"`,
  `"172.16.0.0/12","NexaCorp","internal","Lab and management","internal_ranges"`,
  `"198.51.100.0/27","Brightwell Managed IT","msp","Remote monitoring and patching of NexaCorp servers (contract MSA-0412)","partner_ranges"`,
  `"203.0.113.200/29","TicketHarbor","saas","Helpdesk integration connector","partner_ranges"`,
].join("\n");

const ACCOUNT_NOTE = [
  "Directory record: svc-rmm-agent",
  "  description:  Brightwell Managed IT remote monitoring agent (MSA-0412)",
  "  pwdLastSet:   2024-11-21 01:58:00 UTC",
  "  logon from:   198.51.100.0/27 only (last 90 days)",
].join("\n");

const DECISIONS = ["Approve the block", "Reject the block"];
const FIXES = [
  "Raise the threshold to DBotScore.Score >= 4",
  "Treat a cached reputation older than 24 hours as no result, and also check partner_ranges before the block branch",
  "Remove the AbuseIPDB task, since it disagrees with VirusTotal",
  "Make the block automatic, so the approval wait does not slow containment",
];

export const SOAR_MX1: MissionTask = {
  type: "mission",
  id: "soar-mx1",
  heading: "Approve or Reject the Playbook's Block",
  mentor: MENTOR,
  story: "02:16 UTC. The brute-force playbook wants to block 198.51.100.24 on the perimeter firewall and is waiting for an analyst. Freya: \"The button is one click. Before you press it, read the run. Every task, its state, its timing, what it actually returned. Then tell me yes or no, and tell the playbook owner what to fix.\"",
  objective: "Find the stale enrichment and the address's real owner, decide, fix the branch, and write the approval comment.",
  artifacts: [
    { id: "run", title: "Playbook run export: run-4471.json", format: "mono", body: RUN_LOG },
    { id: "register", title: "Network and partner register (CSV export)", format: "mono", body: REGISTER },
    { id: "account", title: "Directory lookup for the target account", format: "mono", body: ACCOUNT_NOTE },
  ],
  steps: [
    {
      kind: "fields", id: "read", xp: 40,
      prompt: "1. Read the run log task by task: state, timing, outputs.\n2. Find the enrichment whose result is not from today, and work out how old it is.\n3. Look the address up in the register.\n4. Decide at the gate.",
      artifactIds: ["run", "register", "account"],
      fields: [
        {
          id: "task", label: "Task id of the stale enrichment", format: "choice", options: ["1", "2", "3", "4", "5", "6"], accept: ["2"],
          coach: "Look for a task that finished, but with a note and an output field that say where the result really came from.",
          traps: [
            { value: "3", say: "AbuseIPDB answered live (cached false) in one second, with no reports. It is the fresh one." },
            { value: "4", say: "Task 4 ran correctly against the list it was given. Whether it was the right list is a question for the fix." },
          ],
        },
        {
          id: "age", label: "Age of that result when the playbook ran (days)", format: "int", accept: ["40"], tolerance: 1,
          coach: "Subtract cacheTimestamp from the task's startDate.",
        },
        {
          id: "owner", label: "Who the address belongs to", format: "text",
          accept: ["Brightwell Managed IT", "Brightwell", "re:brightwell", "re:\\bmsp\\b"],
          coach: "198.51.100.24 falls inside one of the register's ranges. Which one, and whose is it?",
          traps: [{ value: "TicketHarbor", say: "TicketHarbor holds 203.0.113.200/29. This address is in 198.51.100.0/27." }],
        },
        {
          id: "decision", label: "Your decision at the gate", format: "choice", options: DECISIONS, accept: ["Reject the block"],
          coach: "The only malicious signal is a 40-day-old cached score; the live source is clean, and the address is a contracted partner whose account password changed minutes before the failures.",
        },
      ],
      hint: "A task can be Completed and still not have done its job. Read the note and every output field, not only the state.",
      where: "Task 2: note, cached, cacheTimestamp. The register's 198.51.100.0/27 row. The account's pwdLastSet beside the incident time.",
      worked: "Task **2** (VirusTotal) timed out and returned a cached score from 2024-10-12, **40** days before the run on 2024-11-21. The live source (task 3) has 0 reports. 198.51.100.24 is in 198.51.100.0/27, **Brightwell Managed IT**, the MSP that monitors NexaCorp's servers, and svc-rmm-agent's password was reset at 01:58, 16 minutes before the failures. **Reject the block**: it would cut the MSP's monitoring and fix nothing.",
      debrief: "The playbook did exactly what it was built to do, on a stale input and an incomplete allowlist. That is the over-automation risk from Reading 4 in one run: every task green, the decision wrong. The approval gate exists for this case.",
    },
    {
      kind: "fields", id: "fix", xp: 30,
      prompt: "Task 5 sent the run down the block branch. Which change to the playbook stops this run from asking for a block again, without blinding it to a real attacker?",
      artifactIds: ["run", "register"],
      fields: [
        {
          id: "change", label: "The fix for the playbook owner", format: "choice", options: FIXES, accept: [FIXES[1]],
          coach: "Two things let this run through: an old cached score counted as today's, and a list check that only knew internal ranges.",
          traps: [
            { value: FIXES[0], say: "A higher threshold would still read the 40-day-old score, and would miss real attackers rated 3." },
            { value: FIXES[2], say: "Disagreement between sources is information. Removing the fresh source makes the stale one decide alone." },
            { value: FIXES[3], say: "That removes the only control that caught this run." },
          ],
        },
      ],
      hint: "Fix the inputs to the decision, not the decision's threshold.",
      where: "Task 2's cached flag and timestamp; task 4's inputs.list; the register's list column.",
      worked: "**Treat a cached reputation older than 24 hours as no result, and also check partner_ranges before the block branch.** The cache rule stops a stale verdict from deciding; the partner check routes contracted partners to a human with context instead of to the firewall.",
      debrief: "Tuning a playbook is like tuning a detection: change the condition that was wrong, keep the ones that work. Here the wrong parts were the freshness of an input and the scope of an allowlist, so those are what change.",
    },
    {
      kind: "report", id: "comment", xp: 40,
      prompt: "Write the approval-gate comment that goes into the case and to the playbook owner. One slot at a time.",
      slots: [
        {
          id: "decision", label: "Decision", maxWords: 25, placeholder: "Approve or reject, which action",
          checks: [
            { label: "Rejects the block", anyOf: ["reject", "denied", "not approved", "do not block", "don't block"] },
            { label: "Names the address", anyOf: ["198.51.100.24"] },
          ],
          forbidden: [{ pattern: "re:\\bapprove(d)? the block\\b", say: "The block was not approved: the evidence points to the MSP." }],
        },
        {
          id: "evidence", label: "Evidence", maxWords: 60, placeholder: "What the run and the register show",
          checks: [
            { label: "Says the VirusTotal result was cached or stale (40 days)", anyOf: ["cache", "stale", "40 days", "40-day", "timed out", "timeout"] },
            { label: "Names the MSP", anyOf: ["brightwell", "msp", "managed it"] },
            { label: "Mentions the clean live source or the password reset", anyOf: ["abuseipdb", "0 reports", "no reports", "password", "pwdlastset", "reset", "01:58"] },
          ],
        },
        {
          id: "followup", label: "Follow-up for the playbook owner", maxWords: 50, placeholder: "What to change",
          checks: [
            { label: "Fix the cache freshness", anyOf: ["cache", "fresh", "24 hours", "older than"] },
            { label: "Add the partner ranges to the check", anyOf: ["partner_ranges", "partner range", "partner list", "allowlist", "allow list"] },
          ],
        },
      ],
      solution: {
        slots: {
          decision: "Rejected the block of 198.51.100.24.",
          evidence: "VirusTotal timed out and returned a 40-day-old cached score; AbuseIPDB live shows 0 reports. The address is Brightwell Managed IT, our MSP, and svc-rmm-agent's password was reset at 01:58.",
          followup: "Treat cached results older than 24 hours as no result, and check partner_ranges before the block branch.",
        },
      },
      hint: "Decision, evidence, follow-up: a reviewer should be able to check each claim in the run log.",
      where: "Your answers from the two steps before.",
      worked: "Decision: rejected the block of 198.51.100.24.\nEvidence: VirusTotal timed out and returned a 40-day-old cached score; AbuseIPDB (live) has 0 reports; the address is Brightwell Managed IT's range (MSA-0412) and svc-rmm-agent's password was reset at 01:58, 16 minutes before the failures.\nFollow-up: cached reputation older than 24 hours counts as no result; check partner_ranges before the block branch. Ask Brightwell to update the agent's credential.",
      debrief: "A rejection without a follow-up means the same request is back in the queue tomorrow. The comment is also the audit trail: whoever reviews the run later sees why a human overruled the machine.",
    },
  ],
};

// ─── soar-chg1: before the TicketHarbor verdict ──────────────────────────────

const CHANGE_EXPORT = [
  `"number","short_description","cmdb_ci","requested_by","start_date","end_date","state","approval"`,
  `"CHG-30109","Rotate password: helpdesk-integration","HD-API-01","it.identity","2024-11-12 08:00:00","2024-11-12 08:30:00","Closed","Approved"`,
  `"CHG-30114","Rotate password: svc-backup-agent","BKP-01","it.identity","2024-11-19 07:00:00","2024-11-19 07:30:00","Closed","Approved"`,
  `"CHG-30117","Rotate password: helpdesk-integration (connector owner to update TicketHarbor)","HD-API-01","it.identity","2024-11-19 08:15:00","2024-11-19 08:45:00","Closed","Approved"`,
  `"CHG-30121","Rotate password: helpdesk-integration-test","HD-API-TEST","it.identity","2024-11-19 08:15:00","2024-11-19 08:45:00","Closed","Approved"`,
  `"CHG-30125","Firewall: allow TicketHarbor webhook to HD-API-01","FW-EDGE01","netops","2024-11-20 21:00:00","2024-11-20 22:00:00","Scheduled","Approved"`,
].join("\n");

const FAILURES = [
  "TimeCreated (UTC)     EventID  TargetUserName         IpAddress       SubStatus",
  "2024-11-19 08:24:01   4625     helpdesk-integration   203.0.113.201   0xC000006A",
  "2024-11-19 08:25:41   4625     helpdesk-integration   203.0.113.201   0xC000006A",
  "...20 more at about 100-second intervals...",
  "2024-11-19 09:03:41   4625     helpdesk-integration   203.0.113.201   0xC000006A",
  "",
  "Last successful logon (4624) for helpdesk-integration from 203.0.113.201: 2024-11-19 08:12:21",
].join("\n");

export const SOAR_CHG1: MissionTask = {
  type: "mission",
  id: "soar-chg1",
  heading: "Which Change Explains the Failures?",
  mentor: MENTOR,
  story: "A second request is waiting: the same playbook wants to block 203.0.113.201, the TicketHarbor connector's address, after 23 failed logons on helpdesk-integration. Freya: \"Who owns the address tells you who. It does not tell you why it started failing this morning. The change calendar might. Find the record whose account and time fit, not the first one that looks close.\"",
  objective: "Name the change record that explains why the failures began.",
  artifacts: [
    { id: "fails", title: "Windows Security on HD-API-01: helpdesk-integration logons", format: "mono", body: FAILURES },
    { id: "changes", title: "ServiceNow change_request export (times in UTC)", format: "mono", body: CHANGE_EXPORT },
  ],
  steps: [
    {
      kind: "fields", id: "cause", xp: 30,
      prompt: "1. Note the last success and the first failure.\n2. In the change calendar, find the record on the same account whose window falls between them.\n3. Type its number.",
      artifactIds: ["fails", "changes"],
      fields: [
        {
          id: "record", label: "Change record that explains the failures", format: "text", placeholder: "CHG-", accept: ["CHG-30117"],
          coach: "A cause comes before its effect, on the same object. The account worked at 08:12:21 and failed from 08:24:01.",
          traps: [
            { value: "CHG-30121", say: "Same window, but the account is helpdesk-integration-test on HD-API-TEST. The failing account is helpdesk-integration." },
            { value: "CHG-30109", say: "Right account, but a week earlier. The connector logged on fine after it, at 08:12:21 today." },
            { value: "CHG-30114", say: "A different account on the backup server." },
            { value: "CHG-30125", say: "That firewall change is scheduled for tomorrow evening: after the failures, and on a different object." },
          ],
        },
      ],
      hint: "Three tests for each record: same account, window before the first failure, window after the last success.",
      where: "Compare short_description's account and start_date with the 08:12:21 success and the 08:24:01 failure.",
      worked: "**CHG-30117** rotated helpdesk-integration's password between 08:15 and 08:45. The last success was 08:12:21 and the failures start at 08:24:01, inside the window, every 100 seconds, which is the connector retrying with the old password. CHG-30121 is the near miss: the same window, but the test account on the test server.",
      debrief: "Owner records say who; change records say why. A change explains an alert only when it touched the same object, before the effect, and fits what you see. A rotation on a look-alike test account in the same minutes is the classic near miss.",
    },
  ],
};

/**
 * data-staging-exfiltration-channels: the room's practical missions.
 *
 *  - dsx-mx1 (SIGNATURE) "Did the Whole Archive Leave?": the staging folder listing and every
 *    FortiGate session from the workstation in the hour; the learner picks the upload sessions,
 *    sums what they sent, compares it with the archive and writes the exfiltration scope line.
 *  - dsx-mx2 "Which Change Covers It?": before the backup-server verdict the learner matches the
 *    session to the change register (near misses).
 */
import type { MissionTask } from "../types";

const MENTOR = "Helene Vaszary";

export const DSX_MX1: MissionTask = {
  type: "mission",
  id: "dsx-mx1",
  heading: "Did the Whole Archive Leave?",
  mentor: MENTOR,
  story: "The session you just read carried 796 MB to MEGA. Counsel's first question will be whether that was all of it. Helene pulls the staging folder listing from WKS-LAW-214 and every FortiGate session from that workstation between 23:30 and 00:30, trimmed to the application FortiGate identified. \"One session is a sample, not a scope. Add it up and tell me whether the archive left in full.\"",
  objective: "Pick the sessions that carried the archive, sum what they sent, compare it with the archive on disk and write the scope line.",
  artifacts: [
    {
      id: "dir",
      title: "WKS-LAW-214: dir C:\\ProgramData\\SysHelper\\stage (live response)",
      format: "mono",
      body: [
        " Directory of C:\\ProgramData\\SysHelper\\stage",
        "",
        "07/22/2026  11:36 PM     1,992,294,400 ClientMatters.part1.rar",
        "07/22/2026  11:37 PM       179,306,112 ClientMatters.part2.rar",
        "               2 File(s)  2,171,600,512 bytes",
      ].join("\n"),
    },
    {
      id: "fw",
      title: "FortiGate traffic log, srcip 10.50.12.214, 22 Jul 23:30 to 23 Jul 00:30 UTC (closed sessions, logid 0000000013; fields trimmed)",
      format: "mono",
      body: [
        "time      sessionid  app                 duration  sentbyte     rcvdbyte",
        "23:39:58  48213350   MEGA                14        182400       2114560",
        "23:41:17  48213377   MEGA                187       796305664    14162388",
        "23:44:52  48213490   MEGA                181       796281402    13906114",
        "23:46:10  48213555   Microsoft.OneDrive  42        41288113     1022870",
        "23:48:30  48213611   MEGA                139       606226880    10118442",
        "23:52:03  48213702   MEGA                6         96512        1288201",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "size", xp: 35,
      prompt: "1. Keep the sessions to the exfiltration service that sent far more than they received.\n2. Add up their sentbyte.\n3. Compare the total with the archive's size on disk, allowing a little for encryption and protocol overhead.",
      artifactIds: ["dir", "fw"],
      fields: [
        {
          id: "sessions", label: "Session IDs that carried the archive", format: "set", item: "int",
          accept: ["48213377", "48213490", "48213611"],
          coach: "Upload-heavy, to the same service, right after the archive was written.",
          traps: [
            { value: "48213350", item: true, say: "That session received ten times what it sent: the web client loading, before the upload." },
            { value: "48213702", item: true, say: "A few kilobytes up and a megabyte down after the uploads: the page refreshing, not data leaving." },
            { value: "48213555", item: true, say: "That is OneDrive, Microsoft's sync client, at its usual volume. It is not the exfiltration service." },
          ],
        },
        {
          id: "total", label: "Total bytes those sessions sent", format: "number", tolerance: 10000000,
          accept: ["2198813946"],
          coach: "Add the three sentbyte values.",
          traps: [{ value: "2240102059", say: "That total includes the OneDrive session, which is not part of this transfer." }],
        },
        {
          id: "left", label: "Did the archive leave?", format: "choice",
          options: ["All of it, very likely", "Only the first volume", "Less than half", "Cannot tell from these records"],
          accept: ["All of it, very likely"],
          coach: "Compare 2.17 GB on disk with what went up. Is the difference within overhead?",
          traps: [{ value: "Only the first volume", say: "The first volume alone is 1.99 GB. The three sessions sent about 2.2 GB, which covers both volumes plus about 1 percent overhead." }],
        },
      ],
      hint: "Upload sessions send much more than they receive. Sum only those, then compare with the folder's total, not with one file.",
      where: "app, sentbyte and rcvdbyte in the firewall export; the File(s) total in the listing.",
      worked: "Three MEGA sessions are upload-heavy: 48213377 (796,305,664), 48213490 (796,281,402) and 48213611 (606,226,880), together 2,198,813,946 bytes. The two volumes total 2,171,600,512 bytes. The upload exceeds the archive by about 1.25 percent, which fits TLS and protocol overhead: the whole archive very likely left, split across three connections.",
      debrief: "MEGA's client uploads a large file in several connections, so the first session was only about a third of it. Without this sum, the report would have said 796 MB when the evidence supports 2.2 GB.",
    },
    {
      kind: "report", id: "scope", xp: 30,
      prompt: "Write the exfiltration scope line for the incident record.",
      slots: [
        {
          id: "line", label: "Scope", maxWords: 70, placeholder: "Between 23:41 and 23:48 UTC ... sent ... to MEGA ... the archive ...",
          checks: [
            { label: "Total sent", anyOf: ["2,198,813,946", "2198813946", "2.2 GB", "2.19 GB", "2.20 GB"] },
            { label: "Archive size", anyOf: ["2,171,600,512", "2171600512", "2.17 GB"] },
            { label: "The three sessions", anyOf: ["three sessions", "3 sessions", "48213611"] },
            { label: "Destination", anyOf: ["MEGA"] },
            { label: "A strength word", anyOf: ["very likely", "likely", "supported"] },
          ],
          forbidden: [{ pattern: "re:\\bconfirmed\\b", say: "The bytes fit the archive one way, but no record shows the file content arriving. Say very likely or supported, not confirmed." }],
        },
      ],
      solution: {
        slots: {
          line: "Between 23:41 and 23:48 UTC on 22 July, WKS-LAW-214 sent 2,198,813,946 bytes to MEGA in three sessions (48213377, 48213490, 48213611). The staged archive ClientMatters.part1 and part2 totals 2,171,600,512 bytes, so the whole archive very likely left.",
        },
      },
      hint: "When, from where, how much, to where, in how many sessions, compared with what, and how sure.",
      where: "Your three answers.",
      worked: "23:41 to 23:48 UTC, WKS-LAW-214 sent 2,198,813,946 bytes to MEGA in three sessions; the archive is 2,171,600,512 bytes; the whole archive very likely left.",
      debrief: "This line is what the impact assessment and counsel build on. It carries its own proof, its comparison and its strength word, so nobody has to redo the sum.",
    },
  ],
};

export const DSX_MX2: MissionTask = {
  type: "mission",
  id: "dsx-mx2",
  heading: "Which Change Covers It?",
  mentor: MENTOR,
  story: "23 July, 02:45 UTC. The 500 MB rule fires again: BKP-VEEAM-01 (10.50.12.60), user svc-veeam-backup, sent 12,483,920,640 bytes over HTTPS, app MS-Azure-Storage, session start 02:00. The firewall's FQDN object for the destination names the storage account meridianlawbackups. Helene: \"Big, nightly and boring is still a claim. Which change, for this server, this account and this destination, covers it?\"",
  objective: "Name the change that covers the nightly upload from BKP-VEEAM-01, or none.",
  artifacts: [
    {
      id: "chg",
      title: "Change register, backup and storage (extract; times UTC)",
      format: "mono",
      body: [
        "Change         | Description                                         | Server        | Account            | Destination                                   | Schedule     | State",
        "CHG-2026-1174  | Offsite copy of file server backups                 | BKP-VEEAM-02  | svc-veeam-backup   | Azure storage account meridianlawbackups      | daily 03:30  | Implemented",
        "CHG-2026-1187  | Nightly backup of FS-LAW01 to Azure Blob            | BKP-VEEAM-01  | svc-veeam-backup   | Azure storage account meridianlawbackups      | daily 02:00  | Implemented",
        "CHG-2026-1203  | Move nightly backup to a new storage account        | BKP-VEEAM-01  | svc-veeam-backup   | Azure storage account meridianlawarchive2     | daily 02:00  | Scheduled (from 1 Aug)",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Note the server, account, destination and time from the alert.\n2. Find the change whose server, account, destination, schedule and state all fit.\n3. Enter its number, or none.",
      artifactIds: ["chg"],
      fields: [
        {
          id: "chg", label: "Covering change (number, or none)", format: "text",
          accept: ["CHG-2026-1187"],
          coach: "Five columns must fit, not just the account.",
          traps: [
            { value: "CHG-2026-1174", say: "Same account and destination, but that is BKP-VEEAM-02 at 03:30." },
            { value: "CHG-2026-1203", say: "That move is not live until 1 August, and it goes to a different storage account." },
            { value: "none", say: "One change fits the server, account, destination and time." },
          ],
        },
      ],
      hint: "Read each row across every column, not just the account.",
      where: "Server, Account, Destination, Schedule and State.",
      worked: "CHG-2026-1187 covers BKP-VEEAM-01, svc-veeam-backup, the meridianlawbackups storage account, daily at 02:00, implemented. 1174 is the other backup server at 03:30; 1203 is a future move to another account.",
      debrief: "An attacker using the backup account would still have to send to the firm's own storage account from this server at this hour to fit the record. That is why the destination name is checked, not just the account.",
    },
  ],
};

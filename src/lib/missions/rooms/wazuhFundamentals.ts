/**
 * wazuh-fundamentals signature (variety audit P1): FIM Alert: What Changed in sudoers,
 * and Who. A Wazuh syscheck alert in who-data mode with report_changes (the diff), and
 * the change calendar with a near miss (a change that approved a narrower sudoers line).
 * Replaces wazuh-flag1 (rule-ID range recall), wazuh-q2 and wazuh-q3.
 */
import type { MissionTask } from "../types";

const ALERT = JSON.stringify({
  timestamp: "2026-02-11T03:17:42.118+0000",
  rule: { level: 7, description: "Integrity checksum changed.", id: "550", firedtimes: 1, mail: false, groups: ["ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"], pci_dss: ["11.5"], gdpr: ["II_5.1.f"] },
  agent: { id: "014", name: "lnx-app03", ip: "10.30.4.21" },
  manager: { name: "wazuh-manager" },
  id: "1770779862.5531044",
  full_log: "File '/etc/sudoers' modified\nMode: whodata\nChanged attributes: size,mtime,md5,sha1,sha256\nSize changed from '755' to '791'\n",
  syscheck: {
    path: "/etc/sudoers", mode: "whodata", event: "modified",
    size_before: "755", size_after: "791", perm_after: "r--r-----", uid_after: "0", gid_after: "0", uname_after: "root", gname_after: "root",
    mtime_before: "2025-11-03T09:12:40", mtime_after: "2026-02-11T03:17:41",
    sha256_before: "9f1c0b7e4a2d3c58e6f70a19b2d4c8e1f3a5b7c9d0e2f4a6b8c0d1e3f5a7b9c1",
    sha256_after: "2b4d6f8a0c1e3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1b3d5f7a9c1e2b4d6f8a0c",
    changed_attributes: ["size", "mtime", "md5", "sha1", "sha256"],
    diff: "24a25\n> sysmgr_svc ALL=(ALL) NOPASSWD: ALL\n",
    audit: {
      user: { id: "0", name: "root" },
      login_user: { id: "1004", name: "d.okoro" },
      effective_user: { id: "0", name: "root" },
      group: { id: "0", name: "root" },
      process: { id: "48211", name: "/usr/bin/tee", ppid: "48190", cwd: "/home/d.okoro", parent_name: "/usr/bin/sudo", parent_cwd: "/home/d.okoro" },
    },
  },
  decoder: { name: "syscheck_integrity_changed" },
  location: "syscheck",
}, null, 2);

const CAL = [
  "Change calendar export, Linux platform, February 2026 (ServiceNow change_request, UTC)",
  "",
  "number      short_description                                                                 cmdb_ci     state      start_date        end_date",
  "CHG-27702   Rotate TLS certificate for the app tier                                           lnx-app03   Closed     2026-02-09 22:00  2026-02-09 23:00",
  "CHG-27716   sudoers: allow sysmgr_svc to run ONLY '/usr/bin/systemctl restart appsvc' as root  lnx-app03   Scheduled  2026-02-11 03:00  2026-02-11 04:00",
  "            (approved line: sysmgr_svc ALL=(root) NOPASSWD: /usr/bin/systemctl restart appsvc; implementer: d.okoro)",
  "CHG-27731   Kernel patching                                                                   lnx-app04   Scheduled  2026-02-12 22:00  2026-02-13 01:00",
].join("\n");

export const WAZUH_FIM: MissionTask = {
  type: "mission",
  id: "wazuh-m1",
  heading: "FIM Alert: What Changed in sudoers, and Who Changed It",
  mentor: "Lucía Ferrer, SIEM Engineer",
  story: "Rule 550 fired on lnx-app03 at 03:17: /etc/sudoers changed. Level 7 does not page anyone, so it would sit in the dashboard until morning. Lucía opens it anyway: \"sudoers is the list of who can become root. Read exactly what was added, who really did it, and whether any change allowed it.\"",
  objective: "From the FIM alert: the line that was added, the person behind it and the program that wrote it; then check the change calendar and make the call.",
  artifacts: [
    { id: "alert", title: "Wazuh alert (syscheck, who-data mode, JSON)", format: "mono", body: ALERT },
    { id: "cal", title: "Change calendar", format: "mono", body: CAL },
  ],
  steps: [
    {
      kind: "fields", id: "read", xp: 30,
      prompt: "**Read the alert.**\n1. In syscheck.diff, find the line that was added (it starts with >).\n2. In syscheck.audit, find the person who logged in, not just the account the change ran as.\n3. Find the program that wrote the file.",
      artifactIds: ["alert"],
      fields: [
        { id: "line", label: "The line added to /etc/sudoers", format: "text", accept: ["sysmgr_svc ALL=(ALL) NOPASSWD: ALL", "re:^>?\\s*sysmgr_svc\\s+ALL\\s*=\\s*\\(ALL\\)\\s+NOPASSWD:\\s*ALL$"], coach: "The diff prints added lines with a leading >." },
        {
          id: "who", label: "The person who made the change (login user)", format: "account", accept: ["d.okoro"],
          coach: "audit.user and audit.effective_user show the account the change ran as. Which field keeps the original login?",
          traps: [{ value: "root", say: "root is the effective user: the change ran with root's rights, through sudo. audit.login_user keeps the person who logged in (the audit login UID survives sudo)." }],
        },
        {
          id: "proc", label: "The program that wrote the file", format: "text", accept: ["/usr/bin/tee", "tee"],
          coach: "audit.process.name is the program that wrote the file; parent_name is what started it.",
          traps: [{ value: "/usr/bin/sudo", say: "sudo is the parent: it started the program with root's rights. audit.process.name is the one that wrote the file." }],
        },
      ],
      hint: "who-data mode adds an audit block: the login user survives sudo, the process shows what wrote the file.",
      where: "Read syscheck.diff for the added line, audit.login_user.name for the person behind sudo, and audit.process.name for the program that wrote the file.",
      worked: "Added: **sysmgr_svc ALL=(ALL) NOPASSWD: ALL** (the service account can run anything as root with no password). Person: **d.okoro**, who ran `sudo tee` (the file was written by **/usr/bin/tee** with root's rights).",
      debrief: "A FIM alert in who-data mode answers what, who and how in one record: the diff shows the exact change (report_changes must be on for the file), the audit block keeps the human login behind sudo, and the process shows the tool. `echo ... | sudo tee -a /etc/sudoers` is a common way to append a line without visudo, which also skips visudo's syntax check.",
    },
    {
      kind: "fields", id: "decide", xp: 25,
      prompt: "**Check it against the change calendar, then decide.**\n1. Find any change for lnx-app03 in this window.\n2. Compare the line the change approved with the line that was added.",
      artifactIds: ["alert", "cal"],
      fields: [
        {
          id: "cover", label: "Does a change record cover this edit?", format: "choice",
          options: ["Yes: CHG-27716 covers it", "No: CHG-27716 approved a narrower line than the one added", "Yes: CHG-27702 covers it", "No change exists for this host"],
          accept: ["No: CHG-27716 approved a narrower line than the one added"],
          coach: "Right host, right window, right person. Now compare the approved line with the diff, word by word.",
          traps: [{ value: "Yes: CHG-27716 covers it", say: "Host, window and implementer match, but the record approves one command (systemctl restart appsvc) as root. The diff grants every command as any user, with no password." }],
        },
        {
          id: "call", label: "Your call", format: "choice",
          options: ["Close as authorized work", "Escalate: a service account got unrestricted root, beyond the approved change", "Close as a false positive of rule 550"],
          accept: ["Escalate: a service account got unrestricted root, beyond the approved change"],
          coach: "Did the rule fire on a real change? Is that change the one that was approved?",
        },
      ],
      hint: "A record covers an edit only when the edit is what the record approved.",
      where: "CHG-27716 approved `sysmgr_svc ALL=(root) NOPASSWD: /usr/bin/systemctl restart appsvc`. The diff added `NOPASSWD: ALL`.",
      worked: "**Not covered**: CHG-27716 approved one command as root; the edit grants **every** command as any user with no password. **Escalate**: whether it was a mistake or misuse of a change window, a service account now has unrestricted root on lnx-app03. Ask for the line to be replaced with the approved one and check what sysmgr_svc has run since 03:17.",
      debrief: "The near miss is the lesson: the right host, the right window and the right implementer make the edit look approved, until you compare content. Attackers and hurried admins both use real change windows. Rule 550 stays as it is: it fired correctly on a real change; the change itself is the problem.",
    },
  ],
};

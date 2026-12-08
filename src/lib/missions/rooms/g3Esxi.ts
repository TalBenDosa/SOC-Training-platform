/**
 * esxi-virtualization-security (room review wave 2).
 *  - ESXF_CC1: the change calendar check before the maintenance SSH verdict (esxf-ac1).
 *  - ESXF_MX1 (signature): rebuild the intrusion timeline from vCenter and host logs, with the
 *    numbers the report needs (when the rights came, who ran the shell, how many VMs, how much warning).
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const ESXF_CC1: MissionTask = changeCheck({
  id: "esxf-cc1",
  heading: "Before the Verdict: Which Change Covers SSH on sk-esx-01?",
  story: "Saturday 11 July. The SSH-enabled rule fired on sk-esx-01 at 02:10 UTC. vCenter's task list says j.marchetti started TSM-SSH. Before you close anything, check the change calendar: this weekend has more than one change that touches SSH on Skerryline's hosts.",
  alert: {
    title: "sk-esx-01: vobd.log line and the vCenter task behind it",
    body: [
      "2026-07-11T02:10:00.000Z: [UserLevelCorrelator] 3512094418us: [esx.audit.ssh.enabled] SSH access has been enabled.",
      "",
      "vCenter task: Start service | Target: sk-esx-01.skerryline.example (cluster FERRY-B) | Service: TSM-SSH",
      "  Initiator: SKERRYLINE\\j.marchetti | Queued 2026-07-11 02:09:58 UTC | Completed 02:10:00 UTC | Status: success",
      "vCenter task: Stop service  | Target: sk-esx-01.skerryline.example | Service: TSM-SSH",
      "  Initiator: SKERRYLINE\\j.marchetti | Completed 2026-07-11 02:50:12 UTC | Status: success",
    ].join("\n"),
  },
  calendar: {
    title: "Change calendar export, 10 to 12 July 2026 (times UTC)",
    body: [
      "Change     | Summary                                                    | Hosts / scope                    | Executor              | Window                      | State",
      "CHG-77388  | Replace failed PSU, sk-esx-07                              | sk-esx-07 (FERRY-A)              | dc.ops                | 10 Jul 09:00 to 11:00       | Closed",
      "CHG-77402  | Vendor diagnostics, SSH on for log bundle                   | sk-esx-01 (FERRY-B)              | SKERRYLINE\\a.olsen    | 11 Jul 01:00 to 03:00       | Approved",
      "CHG-77410  | Quarterly firmware update, SSH on per host for the script  | sk-esx-01 to sk-esx-04 (FERRY-B) | SKERRYLINE\\j.marchetti | 11 Jul 01:30 to 04:00     | Approved",
      "CHG-77415  | Quarterly firmware update, SSH on per host for the script  | sk-esx-05 to sk-esx-08 (FERRY-A) | SKERRYLINE\\j.marchetti | 18 Jul 01:30 to 04:00     | Approved",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG-77410", "CHG77410", "77410"],
  coachRecord: "Two changes put SSH on sk-esx-01 that night. Check who each one names as the executor against the vCenter task's initiator.",
  nearMiss: {
    id: "CHG-77402",
    reason: "Its executor is a different account",
    say: "CHG-77402 covers sk-esx-01 and 02:10 is inside its window, but it names a.olsen. The vCenter task was started by j.marchetti.",
  },
  otherTraps: [
    { value: "CHG-77415", say: "CHG-77415 is j.marchetti's firmware update for the FERRY-A hosts a week later; sk-esx-01 is in FERRY-B." },
    { value: "CHG-77388", say: "CHG-77388 is a power supply swap on sk-esx-07 the day before." },
  ],
  reasonOptions: ["Its executor is a different account", "Its window does not hold 02:10", "It covers other hosts", "Nothing, it covers the alert as well"],
  coachReason: "CHG-77402 has the right host and a window that holds 02:10. What is left to compare?",
  hint: "Host, window, executor: a change covers an alert only when all three match.",
  where: "The vCenter task's Target and Initiator lines; the Hosts, Executor and Window columns.",
  worked: "CHG-77410 covers it: sk-esx-01 is one of sk-esx-01 to sk-esx-04 in FERRY-B, 02:10 is inside 01:30 to 04:00 on 11 July, and the executor j.marchetti started the task. SSH was stopped again at 02:50, inside the window. CHG-77402 names the same host and window but a different executor, a.olsen.",
  debrief: "The near miss here is the dangerous kind: right host, right night. Had the initiator been a.olsen's account, you would ask whether the vendor session really happened; had it been svc-backup or an unknown account, the same alert would be the incident.",
});

const VPXD = [
  "/var/log/vmware/vpxd/vpxd.log on vcsa-sk.skerryline.example (event lines, UTC)",
  "2026-07-19T23:41:08.302Z info vpxd[08871] [Originator@6876 sub=Event] Event [5502117] [1-1] [2026-07-19T23:41:08.302Z] [vim.event.PermissionAddedEvent] [info] [VSPHERE.LOCAL\\Administrator] [Datacenters] [5502117] [Permission created for VSPHERE.LOCAL\\svc-backup on Datacenters, role Administrator, propagating]",
  "2026-07-19T23:44:49.880Z info vpxd[08871] [Originator@6876 sub=Event] Event [5502140] [1-1] [2026-07-19T23:44:49.880Z] [vim.event.TaskEvent] [info] [VSPHERE.LOCAL\\svc-backup] [FERRY-A] [5502140] [Task: Start service on sk-esx-05.skerryline.example]",
].join("\n");

const HOST = [
  "sk-esx-05.skerryline.example, host logs collected after containment (UTC)",
  "/var/log/vobd.log",
  "2026-07-19T23:44:52.611Z: [UserLevelCorrelator] 4187731552us: [esx.audit.ssh.enabled] SSH access has been enabled.",
  "/var/log/auth.log",
  "2026-07-19T23:46:03.402Z In(38) sshd[3310990]: Accepted keyboard-interactive/pam for root from 10.60.9.14 port 51522 ssh2",
  "/var/log/shell.log",
  "2026-07-19T23:46:30.118Z In(14) shell[3311045]: [root]: vim-cmd vmsvc/getallvms",
  "2026-07-19T23:49:02.551Z In(14) shell[3311045]: [root]: esxcli storage filesystem list",
  "2026-07-19T23:51:14.907Z In(14) shell[3311045]: [root]: for id in $(vim-cmd vmsvc/getallvms | awk 'NR>1 {print $1}'); do vim-cmd vmsvc/power.off $id; done",
  "2026-07-20T00:02:31.244Z In(14) shell[3311045]: [root]: /tmp/.u/upd -p /vmfs/volumes/ds-prod-05 -t 16",
].join("\n");

const POWEROFF = [
  "SIEM query result: vCenter events, eventTypeId == \"VmPoweredOffEvent\", host sk-esx-05, 19 to 20 Jul",
  "",
  "host                         events  first_event                last_event",
  "sk-esx-05.skerryline.example     38  2026-07-19T23:51:16.020Z   2026-07-19T23:58:40.733Z",
].join("\n");

export const ESXF_MX1: MissionTask = {
  type: "mission",
  id: "esxf-mx1",
  heading: "Rebuild the Chain From vCenter and the Host",
  story: "The intrusion on sk-esx-05 is contained. Skerryline's report needs the timeline with numbers, not adjectives: when the account got its rights, who ran the shell, how many VMs went down, and how much warning the power-off burst gave before encryption. You have vpxd.log, the host's own logs and a SIEM count of power-off events.",
  objective: "Read the timeline off the logs and type the facts the report needs.",
  artifacts: [
    { id: "vpxd", title: "vCenter: vpxd.log event lines", format: "mono", body: VPXD },
    { id: "host", title: "sk-esx-05: vobd, auth and shell logs", format: "mono", body: HOST },
    { id: "poweroff", title: "vCenter power-off events (SIEM count)", format: "mono", body: POWEROFF },
  ],
  steps: [
    {
      kind: "fields",
      id: "timeline",
      prompt: [
        "1. Put every line from the three artifacts on one time axis (all times are UTC).",
        "2. Find the event that gave the attacker the rights it used on the host.",
        "3. Find the address the SSH session came from, and the datastore the last shell command attacked.",
        "4. Count the VMs powered off and measure from the first power-off to the encryptor's start.",
      ].join("\n"),
      artifactIds: ["vpxd", "host", "poweroff"],
      fields: [
        { id: "rights", label: "When the acting account got its rights (UTC)", format: "utc", accept: ["2026-07-19T23:41:08Z"], tolerance: 1,
          coach: "Which vpxd line attaches a role to the account that later started the SSH service?" },
        { id: "datastore", label: "Datastore the encryptor was run against", format: "text", accept: ["ds-prod-05", "/vmfs/volumes/ds-prod-05"],
          coach: "Read the path argument of the last shell.log command." },
        { id: "src", label: "Address the SSH session came from", format: "ip", accept: ["10.60.9.14"], coach: "auth.log records the source of the accepted SSH login." },
        { id: "vms", label: "VMs powered off on sk-esx-05", format: "int", accept: ["38"], coach: "Read the events column of the SIEM count." },
        { id: "warning", label: "Minutes from the first power-off event to the encryptor's start", format: "int", accept: ["11"], tolerance: 1,
          coach: "First VmPoweredOffEvent, then the shell line that runs the binary against the datastore." },
      ],
      xp: 50,
      hint: "Two log sources, one story: vCenter shows what was authorized, the host shows what was done.",
      where: "The PermissionAddedEvent line in vpxd.log; auth.log's from address; the last shell.log command; first_event in the SIEM count; the last shell.log line.",
      worked: "23:41:08 PermissionAddedEvent gives VSPHERE.LOCAL\\svc-backup Administrator on Datacenters, propagating. 23:44:49 svc-backup starts the SSH service on sk-esx-05; 23:44:52 vobd logs esx.audit.ssh.enabled. 23:46:03 SSH login as root from 10.60.9.14; root lists the VMs, the datastores, then loops vim-cmd power.off at 23:51:14. 38 VmPoweredOffEvent from 23:51:16 to 23:58:40. 00:02:31 root runs /tmp/.u/upd against ds-prod-05: about 11 minutes after the first power-off.",
      debrief: "The chain splits across two logs that no EDR sees: vCenter recorded the grant and the service start under the SSO account, the host recorded the root shell. The power-off burst is the last warning: here it bought about eleven minutes, which is why an alert on a burst of VmPoweredOffEvent outside a maintenance window is worth building.",
    },
    {
      kind: "fields",
      id: "attack",
      prompt: [
        "1. Map the two impact steps to MITRE ATT&CK for the report's table, as the readings name them.",
      ].join("\n"),
      artifactIds: ["host"],
      fields: [
        { id: "stop", label: "The power-off loop", format: "text", accept: ["T1489", "re:^t1489\\b"], coach: "The step that stops running VMs so their disks can be encrypted has its own technique." },
        { id: "impact", label: "Running the encryptor against the datastore", format: "text", accept: ["T1486", "re:^t1486\\b"], coach: "Encryption of data for impact." },
      ],
      xp: 20,
      hint: "Two steps, two techniques: one stops a service, one encrypts.",
      where: "The readings on datastore encryption and why VMs are powered off first.",
      worked: "Power-off loop: T1489 Service Stop. Encryptor: T1486 Data Encrypted for Impact.",
      debrief: "Mapping them separately in the report tells the detection team there are two places to alert, and the earlier one is the one with time left.",
    },
  ],
};

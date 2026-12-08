/**
 * security-products-behaviour (room review wave 2).
 *  - SECPROD_CC1: the change calendar check before the scanner verdict (secprod-ac1).
 *  - SECPROD_MX1 (signature): "Where is the record?" map each step of a case to the
 *    product record that holds it in the SIEM today, find the blind step, and pick the fix.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const SECPROD_CC1: MissionTask = changeCheck({
  id: "secprod-cc1",
  heading: "Before the Verdict: Which Change Covers the 02:03 Scan?",
  story: "Tuesday morning, Meridian. SENSOR-CORE-02 raised an ET SCAN alert overnight, one of 217 from the same source in two minutes. Before anyone calls it the scanner, you check that an approved change really covers this source, this target range and this time. The change calendar has two scan changes for the portal subnet.",
  alert: {
    title: "SENSOR-CORE-02 alert (Suricata EVE, trimmed)",
    body: [
      `{"timestamp":"2026-05-12T02:03:11.421+0000","event_type":"alert","src_ip":"10.44.8.15","src_port":51422,`,
      ` "dest_ip":"10.44.20.30","dest_port":80,"proto":"TCP",`,
      ` "http":{"hostname":"portal-internal.meridian.local","url":"/admin/config.php","http_user_agent":"Mozilla/4.75 [en] (X11, U; Nessus)","status":404},`,
      ` "alert":{"action":"allowed","signature":"ET SCAN Nessus User Agent","category":"Attempted Information Leak"}}`,
    ].join("\n"),
  },
  calendar: {
    title: "Change calendar export, 11 to 13 May 2026 (times UTC)",
    body: [
      "Change     | Summary                                         | Source / executor          | Target                 | Window                         | State",
      "CHG-90987  | Patch internal portal web tier                  | ops.rhale                  | 10.44.20.30            | 2026-05-13 22:00 to 23:00      | Approved",
      "CHG-91004  | Weekly credentialed Nessus scan, portal subnet  | 10.44.8.15 (VM-SCAN-01)    | 10.44.20.0/24          | Every Tuesday 02:00 to 03:00   | Approved, recurring",
      "CHG-91011  | Weekly Nessus scan, portal subnet (second scanner) | 10.44.8.16 (VM-SCAN-02) | 10.44.20.0/24          | Every Tuesday 02:00 to 03:00   | Approved, recurring",
      "CHG-91020  | Quarterly firewall rule review                  | netsec.pkovacs             | FW-CORE-01             | 2026-05-12 09:00 to 11:00      | Approved",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG-91004", "CHG91004", "91004"],
  coachRecord: "Two changes scan the portal subnet in the same window. Only one of them names the address that sent this request as its scan source.",
  nearMiss: {
    id: "CHG-91011",
    reason: "Its scan source is a different host",
    say: "CHG-91011 covers the right subnet and the right window, but its scanner is 10.44.8.16. The alert's src_ip is 10.44.8.15.",
  },
  otherTraps: [
    { value: "CHG-90987", say: "CHG-90987 is portal patching on 13 May by an operator, not a scan, and its window is the next evening." },
    { value: "CHG-91020", say: "CHG-91020 is a firewall rule review on FW-CORE-01 later that morning." },
  ],
  reasonOptions: ["Its scan source is a different host", "Its window does not hold 02:03", "It targets a different subnet", "Nothing, it covers the alert as well"],
  coachReason: "Compare CHG-91011 with the alert field by field: target range, window, then the scan source.",
  hint: "A scan change names three things: who scans (the source address), what it scans (the target range) and when.",
  where: "The alert's src_ip and timestamp; the Source and Window columns of the two scan changes.",
  worked: "CHG-91004 covers it: source 10.44.8.15 (VM-SCAN-01), target 10.44.20.0/24 (10.44.20.30 is inside), every Tuesday 02:00 to 03:00 (12 May 2026 is a Tuesday, 02:03 is inside). CHG-91011 has the same range and window but its scanner is 10.44.8.16, so it cannot cover a request from 10.44.8.15.",
  debrief: "A change record clears an alert only when it matches the alert on source, target and time. A look-alike change for the same subnet is common (here a second scanner), and an attacker who knows the scan night can hide in it. If no record had named 10.44.8.15, this would be an unexplained scan and an escalation.",
});

const CASE = [
  "MER-IR-2026-077, Meridian, reconstructed by the incident lead (times UTC, 19 March 2026)",
  "",
  "S1  08:12  A phishing email with a link reaches a finance analyst's mailbox.",
  "S2  08:19  The analyst clicks the link; the browser fetches a page and a ZIP from files-share-review.example.",
  "S3  08:21  The ZIP's script runs on the analyst's Windows laptop FIN-LT-0442 and starts a remote access tool.",
  "S4  22:40  The intruder signs in to vCenter (vcsa-01) with a stolen administrator account.",
  "S5  22:52  The intruder signs in to the ESXi Host Client of esx-prod-07 directly, enables SSH and runs vim-cmd in the shell.",
  "S6  23:05  Forty VMs on esx-prod-07 power off one after another; their datastore is then encrypted.",
].join("\n");

const STACK = [
  "Meridian security stack: deployment notes (from the SOC wiki, March 2026)",
  "",
  "Email security gateway   Microsoft Defender for Office 365. Inbound and outbound mail; message trace and URL click data in the SIEM.",
  "Secure web gateway       Explicit proxy for all office and VPN user web traffic. Full URL, user and verdict per request in the SIEM.",
  "EDR                      Microsoft Defender for Endpoint on every Windows laptop and Windows server, including the guest VMs.",
  "                         Not on ESXi hosts (ESXi 8 does not support an EDR agent on the host).",
  "vCenter (vcsa-01)        vCenter events forwarded to the SIEM: logons, permission changes, VM power operations, host connections.",
  "ESXi hosts               Host syslog (hostd, vobd, shell, auth) is written on each host but NOT forwarded. Ticket NET-3318 open.",
  "Suricata IDS             SPAN copy of the core switch. Sees internal traffic; external web traffic only as TLS metadata.",
  "SIEM                     Microsoft Sentinel. Holds only the sources above that are forwarded.",
].join("\n");

const WHERE_OPTIONS = [
  "Email security gateway",
  "Secure web gateway",
  "EDR on the laptop",
  "vCenter events",
  "Suricata IDS",
  "No source in the SIEM today",
];

export const SECPROD_MX1: MissionTask = {
  type: "mission",
  id: "secprod-mx1",
  heading: "Where Is the Record? Map the Case to the Products That Saw It",
  story: "The incident lead of MER-IR-2026-077 wants the evidence plan before the review: for each step of the attack, which product's record in the SIEM proves it, and where Meridian was blind. You have the reconstructed steps and the SOC wiki's deployment notes.",
  objective: "For each step, name the source in the SIEM that holds its record; name the blind step and the fix.",
  artifacts: [
    { id: "case", title: "The attack, step by step", format: "mono", body: CASE },
    { id: "stack", title: "Deployment notes for each product", format: "mono", body: STACK },
  ],
  steps: [
    {
      kind: "fields",
      id: "map",
      prompt: [
        "1. Read each step S1 to S6 and ask where it physically happened: in mail, on the web path, on a laptop, in vCenter, on the hypervisor.",
        "2. Find the product in the deployment notes that sits there AND is forwarded to the SIEM.",
        "3. Pick, for each step, the source whose record you would quote. A product that sits there but is not forwarded does not count.",
      ].join("\n"),
      artifactIds: ["case", "stack"],
      fields: [
        { id: "s1", label: "S1 phishing email delivered", format: "choice", options: WHERE_OPTIONS, accept: ["Email security gateway"], coach: "Where does a message's delivery get recorded before anyone opens it?" },
        { id: "s2", label: "S2 link clicked, page and ZIP fetched", format: "choice", options: WHERE_OPTIONS, accept: ["Secure web gateway"], coach: "Which product holds the full URL of a user's web request? The IDS sees external web traffic only as TLS metadata.",
          traps: [{ value: "Suricata IDS", say: "The IDS sees this HTTPS fetch only as TLS metadata, not the URL or the user. The proxy logs the full URL per user." }] },
        { id: "s3", label: "S3 script runs on FIN-LT-0442", format: "choice", options: WHERE_OPTIONS, accept: ["EDR on the laptop"], coach: "A process starting on a Windows laptop is seen by the agent on that laptop." },
        { id: "s4", label: "S4 administrator sign-in to vCenter", format: "choice", options: WHERE_OPTIONS, accept: ["vCenter events"], coach: "vCenter writes its own logon events, and the notes say they are forwarded." },
        { id: "s5", label: "S5 Host Client sign-in, SSH enabled, shell on esx-prod-07", format: "choice", options: WHERE_OPTIONS, accept: ["No source in the SIEM today"], coach: "This step happened on the host directly, not through vCenter. Which log would hold it, and is it forwarded?",
          traps: [
            { value: "vCenter events", say: "The intruder went to the ESXi Host Client directly, not through vCenter, so vCenter has no task for it. The host's own logs hold it, and the notes say they are not forwarded." },
            { value: "EDR on the laptop", say: "No EDR agent runs on ESXi 8, and the laptop's agent cannot see the hypervisor." },
          ] },
        { id: "s6", label: "S6 forty VMs power off", format: "choice", options: WHERE_OPTIONS, accept: ["vCenter events"], coach: "Power state changes on a managed host are reported to vCenter even when the command ran on the host.",
          traps: [{ value: "No source in the SIEM today", say: "The commands ran on the host, but each VM's power state change is reported to vCenter, which writes a power-off event per VM. That burst is forwarded." }] },
      ],
      xp: 50,
      hint: "Place first, product second: a product can only record what passes through the place it sits.",
      where: "The deployment notes line for each product: where it sits, and whether it is forwarded.",
      worked: "S1 email security gateway (message trace). S2 secure web gateway (the proxy holds the full URL and user; the IDS sees only TLS metadata). S3 EDR on FIN-LT-0442. S4 vCenter events (logon). S5 no source in the SIEM today: the Host Client sign-in, the SSH enable and the shell are in hostd, vobd and shell logs on esx-prod-07, which are not forwarded. S6 vCenter events: the host reports each VM's power state change to vCenter, which logs a power-off per VM.",
      debrief: "This is the evidence map an incident lead asks for first: each step's proof and its owner. The one blind step is the most dangerous one, the hypervisor shell, because no EDR runs there and its own logs stay on the host. The power-off burst in vCenter is the last warning before encryption.",
    },
    {
      kind: "fields",
      id: "gap",
      prompt: [
        "1. Look again at the blind step: which log on the host would have recorded it?",
        "2. Pick the change that gives the SOC that record next time.",
      ].join("\n"),
      artifactIds: ["stack"],
      fields: [
        { id: "fix", label: "The fix that closes the blind spot", format: "choice",
          options: ["Install the EDR agent on the ESXi hosts", "Forward each ESXi host's syslog to the SIEM", "Add a Suricata signature for SSH to the hosts", "Rely on the vCenter events alone"],
          accept: ["Forward each ESXi host's syslog to the SIEM"],
          coach: "The record exists on the host already. What stops the SOC from seeing it?",
          traps: [
            { value: "Install the EDR agent on the ESXi hosts", say: "ESXi 8 does not support an EDR agent on the host; the notes say so. The host's own logs are the compensating source." },
            { value: "Rely on the vCenter events alone", say: "vCenter never saw S5: the intruder used the Host Client directly." },
            { value: "Add a Suricata signature for SSH to the hosts", say: "The IDS would see a connection on port 22 at best, not the SSH enable, the user or the shell commands." },
          ] },
      ],
      xp: 20,
      hint: "The record is already written somewhere. The question is whether it reaches the SIEM.",
      where: "The ESXi hosts line of the deployment notes, and the reading on vCenter and ESXi logs.",
      worked: "Forward each ESXi host's syslog (hostd, vobd, shell, auth) to the SIEM, closing ticket NET-3318. Then esx.audit.ssh.enabled and the shell commands of S5 reach the SOC.",
      debrief: "When a product cannot see a layer, ask what that layer logs on its own and whether the SOC ingests it. Here the answer was a forwarding ticket left open.",
    },
  ],
};

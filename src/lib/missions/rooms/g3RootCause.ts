/**
 * root-cause-analysis (room review wave 2).
 *  - IRRCA_CC1: the change ticket check before the watch-rule verdict (irrca-ac1).
 *  - IRRCA_MX1 (signature): write the cause statement. From the evidence register, pick the triggering
 *    record, the link value, the records behind each root cause and the status of the open question,
 *    then write the RCA's cause section and its open item to the evidence bar.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRRCA_CC1: MissionTask = changeCheck({
  id: "irrca-cc1",
  heading: "Before the Verdict: Which Change Ticket Covers the 18 September Session?",
  story: "20 November. The new watch rule VPN session by an account named in AMB-IR-2026-014 fires on a September record for rdalgety. Gascoyne logged every remote session for Ambermoor against a change ticket, and Ranulph had more than one that week. Before Wystan gives a verdict, he matches the session to the ticket that covers this account, this day and this hour.",
  alert: {
    title: "AMB-FGT01: FortiGate event, log ID 0101039947 (trimmed)",
    body: [
      "date=2026-09-18 time=16:42:09 tz=\"+0000\" logid=\"0101039947\" type=\"event\" subtype=\"vpn\" level=\"information\"",
      "logdesc=\"SSL VPN tunnel up\" action=\"tunnel-up\" tunneltype=\"ssl-tunnel\" remip=198.51.100.61 tunnelip=10.212.134.201",
      "user=\"rdalgety\" group=\"VPN-Vendors\" reason=\"tunnel established\"",
    ].join("\n"),
  },
  calendar: {
    title: "Change tickets with vendor remote access, September (ServiceNow export, times UTC)",
    body: [
      "Number      | Short description                              | Vendor account | Access from              | Planned window",
      "CHG0040198  | Switch upgrade phase 1, AMB-CORE-SW01           | rdalgety       | Gascoyne office address  | 2026-09-16 13:00 to 17:00",
      "CHG0040213  | Switch upgrade phase 2, school edge switches    | rdalgety       | Gascoyne office address  | 2026-09-18 14:00 to 18:00",
      "CHG0040216  | Edge switch configuration backup check          | rdalgety       | Gascoyne office address  | 2026-09-18 08:00 to 12:00",
      "CHG0040219  | Edge switch monitoring agent update             | mcadogan       | Gascoyne office address  | 2026-09-18 15:00 to 17:00",
      "",
      "Contract schedule: Gascoyne Network Services office internet address 198.51.100.61. R. Dalgety contract end 2026-09-19.",
    ].join("\n"),
  },
  recordNoun: "change ticket",
  record: ["CHG0040213"],
  coachRecord: "Three tickets name rdalgety. Which one holds 18 September at 16:42?",
  nearMiss: {
    id: "CHG0040216",
    reason: "Its window does not hold 16:42",
    say: "CHG0040216 is the same account on the same day, but its window ended at 12:00. The session came up at 16:42.",
  },
  otherTraps: [
    { value: "CHG0040198", say: "CHG0040198 is phase 1, on 16 September. The session is on the 18th." },
    { value: "CHG0040219", say: "CHG0040219 covers the hour, but it is mcadogan's ticket. The session is rdalgety's." },
  ],
  reasonOptions: ["Its window does not hold 16:42", "It names a different account", "It is on a different day", "Nothing, it covers the session as well"],
  coachReason: "Same account, same day. Compare the hours.",
  hint: "Account, day, hour, address: the ticket must match all four.",
  where: "user, date, time and remip in the record; every column of the change tickets and the contract schedule.",
  worked: "CHG0040213 covers it: rdalgety, 18 September, 16:42 inside 14:00 to 18:00, from 198.51.100.61, Gascoyne's contracted address, the day before the contract ended. CHG0040216 is the same account and day, but it closed at 12:00.",
  debrief: "A matching ticket makes this session authorized, and it also dates the last authorized use of rdalgety. A session at 19:30 that evening would have matched no ticket, and the RCA would have had to ask whether misuse started in September.",
});

const REGISTER = [
  "Evidence register AMB-IR-2026-014 (extract for the RCA)",
  "ID    Source and record                                                             What it shows",
  "E-01  EDR alert, AMB-SIS01, 2026-11-11 08:12 UTC                                    Detection: archive tool launched in an RDP session",
  "E-02  ServiceNow INC0031055, 2026-10-30                                              Isolde Kittredge reports a phishing click; password reset 14:20.",
  "                                                                                     Her account appears in no intruder record.",
  "E-03  AMB-FGT01 logid 0101039947, 2026-11-02 01:17:44 UTC                           Tunnel up: user rdalgety, group VPN-Vendors,",
  "                                                                                     remip 203.0.113.141, tunnelip 10.212.134.203",
  "E-04  AMB-FGT01 search, logid 0101039426 user=rdalgety, retained 90 days             0 results",
  "E-05  AD object rdalgety (enabled until 2026-11-11) + service desk shared mailbox    Gascoyne end-of-contract notice received 2026-09-12, never actioned",
  "E-06  AMB-FGT01 config: config user group / authentication settings                  VPN-Staff: FortiToken required. VPN-Vendors: password only",
  "E-07  AMB-SIS01 Security 4624, 2026-11-02 01:24:10 UTC                               LogonType 10, rdalgety, IpAddress 10.212.134.203",
  "E-08  GPO School Servers Local Admins                                                Vendor-Support (rdalgety a member) in Administrators on 23 servers",
  "E-09  AMB-FGT01 log settings                                                         Traffic logs forwarded to the SIEM; VPN event logs not forwarded",
  "E-10  Email from Gascoyne, 2026-11-14                                                Statement: Ranulph reused that password on other services",
].join("\n");

export const IRRCA_MX1: MissionTask = {
  type: "mission",
  id: "irrca-mx1",
  heading: "Write the Cause Statement Elspeth Signs",
  story: "21 November. Elspeth will sign the RCA only if every causal line points to a record in the evidence register and the open question is stated as open. Wystan's draft 0.1 blamed a phishing click. Draft 0.2 is yours: pick the records, then write the cause section.",
  objective: "Tie the triggering event, the link and both root causes to their records, state the status of the open question, then write the cause section and the open item.",
  artifacts: [{ id: "register", title: "Evidence register (RCA extract)", format: "mono", body: REGISTER }],
  steps: [
    {
      kind: "fields",
      id: "records",
      prompt: [
        "1. Find the record of the first intruder action. Type its evidence ID.",
        "2. Type the value that joins the Remote Desktop logon on AMB-SIS01 to that session.",
        "3. Type the evidence IDs that prove the two root causes (one each). Leave out contributing factors.",
        "4. Pick the status of how the intruder obtained the password.",
      ].join("\n"),
      artifactIds: ["register"],
      fields: [
        { id: "trigger", label: "Triggering event (evidence ID)", format: "text", accept: ["E-03", "E03"],
          coach: "The first intruder action a record proves, not the first thing anyone noticed.",
          traps: [
            { value: "E-01", say: "E-01 is the detection, nine days after the intruder came in. The triggering event is the first intruder action a record proves." },
            { value: "E-02", say: "E-02 links to no intruder record. A click three days earlier is timing, not evidence." },
          ] },
        { id: "link", label: "Value joining E-07 to that session", format: "ip", accept: ["10.212.134.203"],
          coach: "Which address does the firewall hand to the VPN client inside the network?",
          traps: [{ value: "203.0.113.141", say: "203.0.113.141 is the outside address. Inside logs see the tunnelip the firewall assigned." }] },
        { id: "roots", label: "Records proving the two root causes", format: "set", item: "text", accept: ["E-05", "E-06"],
          coach: "For each candidate ask: had this been different, would the 2 November session have failed?",
          traps: [
            { value: "E-08", item: true, say: "E-08 let the intruder spread to the servers. Removing it would not have stopped the VPN session: contributing factor." },
            { value: "E-09", item: true, say: "E-09 kept the intrusion unseen for nine days. It would not have stopped the entry: contributing factor." },
            { value: "E-02", item: true, say: "E-02 is linked to no intruder record, so it cannot carry a cause." },
            { value: "E-04", item: true, say: "E-04 rules out guessing at the VPN. It supports the open item, not a root cause." },
          ] },
        { id: "status", label: "Status: how the password was obtained", format: "choice",
          options: ["Proven", "Inferred", "Undetermined", "Leave it out of the RCA"],
          accept: ["Undetermined"],
          coach: "Is E-10 a record or a statement?",
          traps: [
            { value: "Inferred", say: "E-10 is a statement by the vendor, not a record. Calling reuse inferred upgrades a hypothesis." },
            { value: "Leave it out of the RCA", say: "Leaving it out hides a known gap instead of reporting it." },
          ] },
      ],
      xp: 30,
      hint: "Root causes pass the counterfactual test; contributing factors made it wider or longer.",
      where: "Every row of the register; the counterfactual question in the first reading.",
      worked: "Triggering event E-03, the tunnel-up for rdalgety at 01:17:44 on 2 November. E-07 joins through IpAddress 10.212.134.203, the tunnelip. Root causes: E-05 (the contractor notice was never actioned, so the account stayed enabled) and E-06 (VPN-Vendors signs in with a password alone). E-08 and E-09 are contributing factors. The password source is undetermined: E-04 rules out guessing at the VPN, and E-10 is only a statement.",
      debrief: "Every line of the cause section now has a record behind it. The two the draft lacked are the ones that pass the counterfactual: an account disabled on 19 September, or a second factor, and the 2 November session fails.",
    },
    {
      kind: "report",
      id: "statement",
      prompt: "Write the cause section of RCA draft 0.2 in three parts. Name records, not people. The checklist reads for facts, not length.",
      slots: [
        {
          id: "cause", label: "Entry point and root causes", maxWords: 110, placeholder: "How the intruder got in (record and technique), and the two weaknesses that let it work.",
          checks: [
            { label: "the entry: a VPN session (external remote service) as rdalgety", anyOf: ["vpn", "t1133", "external remote service", "tunnel"] },
            { label: "the account", anyOf: ["rdalgety"] },
            { label: "root cause 1: the contractor account was never disabled (notice not actioned, no owner)", anyOf: ["not disabled", "never disabled", "still enabled", "remained enabled", "stayed enabled", "notice", "contractor account", "lifecycle", "shared mailbox"] },
            { label: "root cause 2: VPN-Vendors signs in with a password alone", anyOf: ["second factor", "mfa", "multi-factor", "multifactor", "password alone", "password only", "fortitoken", "2fa"] },
          ],
          forbidden: [
            { pattern: "re:root cause\\s*(is|was|:)?\\s*(the\\s+)?(phish|isolde|kittredge|ranulph|the service desk)", say: "A root cause is a weakness in a process or system with a record behind it, not a person and not the phishing click, which no record links to the intrusion." },
            { pattern: "re:\\b(was|were|got|been) phished\\b", say: "No record shows the password was phished. Stated as fact, it fails the evidence bar." },
          ],
        },
        {
          id: "contrib", label: "Contributing factors", maxWords: 70, placeholder: "What made it wider, and what kept it unseen.",
          checks: [
            { label: "spread: Vendor-Support had local administrator rights on the school servers", anyOf: ["local admin", "administrator", "vendor-support", "least privilege", "admin rights"] },
            { label: "unseen: the VPN event logs never reached the SIEM", anyOf: ["siem", "not forwarded", "event logs", "vpn logs", "logging", "forwarded"] },
          ],
        },
        {
          id: "open", label: "Open item: how the password was obtained", maxWords: 70, placeholder: "Status, what was ruled out and how, what would settle it.",
          checks: [
            { label: "the status is undetermined", anyOf: ["undetermined", "not determined", "unknown", "cannot be determined", "open"] },
            { label: "what was ruled out: no failed VPN sign-ins (39426) in the 90 days retained", anyOf: ["39426", "no failed", "not guessed", "no failures", "no failed sign", "e-04"] },
            { label: "what would settle it: the vendor's or Ranulph's own records", anyOf: ["gascoyne", "vendor", "ranulph", "device", "his own"] },
          ],
          forbidden: [
            { pattern: "re:\\b(was|were|got|been) phished\\b", say: "No record shows the password was phished." },
          ],
        },
      ],
      hint: "Each root cause is a condition you can fix, with the record that proves it. The open item says what is not known, how far you got, and who holds the rest.",
      where: "Your record picks in the step before; the evidence bar and the undetermined wording in the third reading.",
      worked: "- **Entry and root causes:** On 2 November at 01:17:44 UTC the intruder opened an SSL VPN session as rdalgety (E-03; T1133 with T1078.002). Root cause 1, process: the contractor's end-of-contract notice went to an unowned shared mailbox and was never actioned, so rdalgety stayed enabled 44 days after the contract ended (E-05). Root cause 2, system: VPN-Vendors signs in with a password alone, no second factor (E-06).\n- **Contributing factors:** Spread: Vendor-Support is local administrator on all 23 school servers (E-08). Unseen: the firewall's VPN event logs were not forwarded to the SIEM (E-09).\n- **Open item:** Undetermined. Not guessed at our VPN: no 39426 records in the 90 days retained (E-04). Gascoyne's statement of reuse (E-10) is not a record; settling it needs Gascoyne's and Ranulph's own device and account records. Both actions stop a stolen password however it was obtained.",
      debrief: "Elspeth can sign this because each causal line names its record, no person is the cause, and the gap is reported as a gap. The corrective actions that follow fix conditions, which is why they hold whatever the answer to the open item turns out to be.",
      solution: { slots: {
        cause: "On 2 November the intruder opened a VPN session as rdalgety (E-03, T1133). Root cause 1: the contractor notice was never actioned, so the account stayed enabled after the contract ended (E-05). Root cause 2: VPN-Vendors signs in with a password alone, no second factor (E-06).",
        contrib: "Vendor-Support had local administrator rights on all school servers (E-08). The VPN event logs were not forwarded to the SIEM (E-09).",
        open: "Undetermined. No 39426 failed VPN sign-ins in the 90 days retained, so it was not guessed at our VPN. Settling it needs Gascoyne's and Ranulph's own records.",
      } },
      xp: 35,
    },
  ],
};

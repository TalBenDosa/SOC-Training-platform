/**
 * Room "mitre-attack", signature exercise (room review wave 2): coverage, not
 * labeling. A CTI brief lists the techniques a group used against companies like
 * ours; the SOC's analytic rule export and data-connector status say what would fire.
 * The learner names the techniques with no working detection (a rule with no data,
 * a disabled rule, no rule at all) and what closes each gap. Mapping single cases to
 * ATT&CK stays in the case rooms.
 */
import type { MissionTask } from "../types";

const BRIEF = [
  "CTI brief CB-2026-07 (TLP:GREEN): 'Copper Fox' intrusions at regional logistics firms, Jan to Mar 2026",
  "",
  "Observed procedures, in order:",
  "  1. ISO attachments with a shortcut file, sent to dispatch staff               T1566.001 Spearphishing Attachment",
  "  2. The shortcut runs rundll32 on a DLL inside the ISO                           T1218.011 Rundll32",
  "  3. A scheduled task named like a Teams updater relaunches the DLL at logon      T1053.005 Scheduled Task",
  "  4. DCSync from a stolen helpdesk account to pull every password hash           T1003.006 DCSync",
  "  5. RDP from the first workstation to file and ERP servers with dumped accounts  T1021.001 Remote Desktop Protocol",
  "  6. HTTPS beacons to newly registered domains every 45 to 90 seconds             T1071.001 Web Protocols",
  "  7. rclone copies of file-server shares over SFTP to a rented server            T1048.002 Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
  "  8. Encryption of file servers on the ninth day                                  T1486 Data Encrypted for Impact",
].join("\n");

const RULES = [
  "Microsoft Sentinel analytic rules (export, filtered to the brief's techniques)",
  "",
  "Rule                                                        Technique   Table                Status",
  "ISO or LNK attachment from an external sender                 T1566.001   EmailAttachmentInfo  Enabled",
  "Rundll32 loads a DLL from a user-writable or mounted path     T1218.011   DeviceProcessEvents  Enabled",
  "Scheduled task created outside the software deployment tool   T1053.005   SecurityEvent (4698) Enabled",
  "Replication rights used by a non-DC account (DCSync)          T1003.006   SecurityEvent (4662) Disabled (2026-01-14, 'too noisy: Entra Connect sync account', no owner)",
  "RDP logon from a workstation to a server                      T1021.001   SecurityEvent (4624) Enabled",
  "Beacon-like HTTPS to a newly registered domain                T1071.001   CommonSecurityLog    Enabled",
  "Mass file rename with a new extension                         T1486       DeviceFileEvents     Enabled",
  "",
  "Data connectors and collection",
  "  Microsoft Defender XDR (EmailAttachmentInfo, DeviceProcessEvents, DeviceFileEvents)   Connected",
  "  Windows Security Events via AMA, collection set 'Common'                             Connected; 4624 and 4662 collected, 4698 not in the 'Common' set",
  "  Palo Alto Networks (CommonSecurityLog)                                               Connected",
  "  Web proxy (Zscaler NSS)                                                              Not connected",
].join("\n");

export const MITRE_COVERAGE_GAP: MissionTask = {
  type: "mission",
  id: "mitre-coverage",
  heading: "Coverage Gap: What Would We Miss?",
  mentor: "Jonah Whitfield, Detection Engineering Lead",
  story: "A partner shares a brief on 'Copper Fox', a group hitting logistics firms like yours. Jonah does not want a list of technique names back. \"For each technique in the brief, would anything here fire? A rule only counts if it is enabled AND its table actually receives the events it reads. Tell me which techniques we are blind to, and what closes each gap: turn something on, or build something new.\"",
  objective: "Name the brief's techniques with no working detection, and what closes each gap.",
  artifacts: [
    { id: "brief", title: "CTI brief: Copper Fox procedures", format: "mono", body: BRIEF },
    { id: "rules", title: "Analytic rules and data connectors", format: "mono", body: RULES },
  ],
  steps: [
    {
      kind: "fields", id: "gaps", xp: 35,
      prompt: "1. For each technique in the brief, find a rule that maps to it.\n2. Check the rule is **enabled**, and that its **table** is connected and **collects the event** the rule reads.\n3. List the techniques with **no working detection**, one ID per line, at the sub-technique level the brief uses.\n4. Say what closes each of the three gaps.",
      artifactIds: ["brief", "rules"],
      fields: [
        {
          id: "gaps", label: "Techniques with no working detection", format: "set", item: "text",
          accept: ["T1053.005", "T1003.006", "T1048.002"],
          coach: "Three kinds of gap hide in the export: a technique with no rule at all, a rule that is switched off, and an enabled rule whose event is never collected.",
          traps: [
            { value: "T1003.006, T1048.002", say: "Two of three. One more rule looks fine (Enabled), but read the collection line for the event it needs." },
            { value: "T1053", item: true, say: "T1053 is the parent technique. The brief and the rule both use the sub-technique T1053.005." },
            { value: "T1021.001", item: true, say: "The RDP rule is enabled and reads 4624, which the 'Common' set collects. It would fire." },
            { value: "T1071.001", item: true, say: "The beacon rule is enabled on CommonSecurityLog, and the Palo Alto connector is connected." },
            { value: "T1486", item: true, say: "The mass-rename rule is enabled on DeviceFileEvents, which Defender XDR supplies." },
          ],
        },
      ],
      hint: "Three questions per technique: is there a rule, is it on, and does its table get the event?",
      where: "Read each rule's Status, then the collection line for its table. One technique in the brief has no rule row at all.",
      worked: "Gaps: **T1053.005** (rule enabled, but 4698 is not in the 'Common' collection set, so it never fires), **T1003.006** (rule disabled since January because the Entra Connect sync account set it off, no owner) and **T1048.002** (no rule at all).",
      debrief: "This is what the Navigator layer is for: the brief's eight techniques colored by whether something would really fire. A rule list alone looked like seven of eight covered; checked against status and collection it is five of eight, and the three gaps sit at persistence, credential access and exfiltration, the steps before the encryption.",
    },
    {
      kind: "fields", id: "fixes", xp: 25,
      prompt: "Now plan the fixes. For each gap, pick what closes it: turn something on, or build something new.",
      artifactIds: ["rules"],
      fields: [
        {
          id: "task", label: "What closes the T1053.005 gap", format: "choice",
          options: ["Collect event 4698 (add it to the Windows Security collection set)", "Write a new scheduled-task rule", "Re-enable the rule", "Connect the web proxy"],
          accept: ["Collect event 4698 (add it to the Windows Security collection set)"],
          coach: "The rule exists and is enabled. What does its table not receive?",
        },
        {
          id: "lsass", label: "What closes the T1003.006 gap", format: "choice",
          options: ["Exclude the sync account narrowly, then re-enable the rule with an owner", "Collect more Windows events", "Connect the web proxy", "Nothing: credential dumping cannot be detected"],
          accept: ["Exclude the sync account narrowly, then re-enable the rule with an owner"],
          coach: "The data is there (4662 is collected). What happened to the rule, and why?",
        },
        {
          id: "exfil", label: "What closes the T1048.002 gap", format: "choice",
          options: ["Build a rule on large outbound SSH or SFTP transfers from servers, on the firewall data already connected", "Connect the web proxy first", "Re-enable a disabled rule", "Map the technique in the Navigator"],
          accept: ["Build a rule on large outbound SSH or SFTP transfers from servers, on the firewall data already connected"],
          coach: "No rule maps to it. Which connected source already sees a server sending data out over SFTP? A web proxy does not carry SSH.",
          traps: [{ value: "Connect the web proxy first", say: "SFTP runs over SSH, not through the web proxy. The Palo Alto firewall logs (CommonSecurityLog) already see it; what is missing is the rule." }],
        },
      ],
      hint: "Ask of each gap: is the rule missing, switched off, or starved of data?",
      where: "The Status column and the collection lines under 'Data connectors and collection'.",
      worked: "Scheduled task: **collect 4698**, the rule is already there. DCSync: **exclude the sync account narrowly and re-enable** the rule with an owner. Exfiltration: **build a rule on outbound SFTP from servers** on the firewall data you already have.",
      debrief: "None of the three needs a new data source: a collection setting, a rule someone switched off instead of tuning, and a rule nobody wrote on data that was already there. Coverage reviews find these cheap wins first; the web proxy was the tempting wrong answer.",
    },
  ],
};

/**
 * Room "cyber-kill-chain", signature exercise (room review wave 2): place real evidence
 * on the chain, then find where it stopped. Seven records from one intrusion at
 * Halvorsen Freight's accounts-payable team, in the order a SIEM search returned them
 * (by source, not by time). The learner gives each record its stage, names the stage
 * where a control finally acted, and the stage no log of ours can show.
 */
import type { MissionTask, MissionField } from "../types";

const STAGES = [
  "1 Reconnaissance",
  "2 Weaponization",
  "3 Delivery",
  "4 Exploitation",
  "5 Installation",
  "6 Command and Control",
  "7 Actions on Objectives",
];

const RECORDS = [
  "SIEM search: host HF-AP-WS04 or user l.berg, plus the company website, 10-17 Feb 2026 (sorted by source)",
  "",
  "R1  Microsoft Purview DLP (Endpoint DLP), 2026-02-17 09:47:03 UTC",
  "    Device HF-AP-WS04  User l.berg  Activity: File uploaded to cloud  Process: rundll32.exe",
  "    File: C:\\Users\\l.berg\\Documents\\Vendors\\vendor-bank-details.xlsx  Target: files.paste-drop.example",
  "    Policy: Finance - Bank details  Rule action: Block  Enforcement: Blocked",
  "",
  "R2  Exchange Online message trace, 2026-02-17 08:02:11 UTC",
  "    Sender: billing@halvorsen-freight-invoices.example  Recipient: l.berg@halvorsen.example",
  "    Subject: Overdue freight invoice 4471  Status: Delivered  Attachment: Invoice_4471.docm",
  "",
  "R3  IIS W3C log, www.halvorsen.example (public website), 2026-02-10",
  "    14:22:05 GET /about/leadership - 443 - 203.0.113.88 python-requests/2.31.0 200",
  "    14:22:06 GET /contact/accounts-payable - 443 - 203.0.113.88 python-requests/2.31.0 200",
  "    14:22:08 GET /careers/finance-team - 443 - 203.0.113.88 python-requests/2.31.0 200",
  "",
  "R4  PAN-OS TRAFFIC log (PA-HF-EDGE01), 2026-02-17 08:19:40 to 09:46:40 UTC",
  "    src 10.40.8.24 (HF-AP-WS04)  dst 198.51.100.40  dport 443  app ssl  action allow",
  "    88 sessions, one every 60 seconds, 412 to 470 bytes each",
  "",
  "R5  Sysmon Event ID 1 (Process Create), HF-AP-WS04, 2026-02-17 08:14:52 UTC",
  "    ParentImage: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "    Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "    CommandLine: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...",
  "    User: HALVORSEN\\l.berg",
  "",
  "R6  Windows Security Event ID 4698 (A scheduled task was created), HF-AP-WS04, 2026-02-17 08:16:30 UTC",
  "    Subject: HALVORSEN\\l.berg  Task Name: \\AdobeCEFUpdate",
  "    Action: rundll32.exe C:\\Users\\l.berg\\AppData\\Roaming\\Adobe\\acrocef.dll,Start  Trigger: At log on",
  "",
  "R7  Sysmon Event ID 11 (FileCreate), HF-AP-WS04, 2026-02-17 08:15:07 UTC",
  "    Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "    TargetFilename: C:\\Users\\l.berg\\AppData\\Roaming\\Adobe\\acrocef.dll",
].join("\n");

function stage(id: string, label: string, accept: string, coach: string, traps: { value: string; say: string }[] = []): MissionField {
  return { id, label, format: "choice", options: STAGES, accept: [accept], coach, traps };
}

export const CKC_EVIDENCE: MissionTask = {
  type: "mission",
  id: "ckc-evidence",
  heading: "Place the Evidence on the Chain",
  mentor: "Ingrid Haug, Incident Lead, Halvorsen Freight",
  story: "Halvorsen Freight's DLP blocked an upload of the vendor bank details this morning. Ingrid pulls every record the SIEM holds for the workstation and the user, plus a week of the public website's log. \"The board wants the story in kill chain terms: how far did they get, where did we stop them, and where were we blind? Put each record on its stage. Use what each record shows happened, not what product wrote it.\"",
  objective: "Give each record its kill chain stage, then name where a control acted and which stage left no record.",
  artifacts: [{ id: "records", title: "Seven records from one intrusion", format: "mono", body: RECORDS }],
  steps: [
    {
      kind: "fields", id: "place", xp: 45,
      prompt: "1. Read each record and decide **what happened** in it.\n2. Give each record its stage. Two records can share a stage.\n3. Use the times to check your story runs in order.",
      artifactIds: ["records"],
      fields: [
        stage("r1", "R1 DLP block", "7 Actions on Objectives", "What was the attacker trying to do with the bank-details file?", [
          { value: "6 Command and Control", say: "C2 is the channel the attacker uses to steer the implant. R1 is the attacker going for the goal itself: taking the vendor bank details." },
        ]),
        stage("r2", "R2 Message trace", "3 Delivery", "This record is the weapon reaching the victim.", [
          { value: "2 Weaponization", say: "The document was built before it was sent; that is weaponization, and it happened on the attacker's side. R2 shows it arriving in the inbox." },
        ]),
        stage("r3", "R3 Website requests", "1 Reconnaissance", "Who works in accounts payable, and who leads them? Someone wanted to know a week before the email.", [
          { value: "3 Delivery", say: "Nothing was sent to Halvorsen here. A script read the leadership, accounts-payable and finance-careers pages: research on the target." },
        ]),
        stage("r4", "R4 Firewall sessions", "6 Command and Control", "A small session to the same address every 60 seconds, from just after the implant was set up until the upload.", [
          { value: "7 Actions on Objectives", say: "Four hundred bytes a minute is a check-in, not a data theft. The theft attempt is the DLP record." },
        ]),
        stage("r5", "R5 Word starts PowerShell", "4 Exploitation", "This is the first moment the attacker's code runs on the victim's machine.", [
          { value: "5 Installation", say: "Running the code is exploitation. Installation is what the code then sets up to stay: the dropped DLL and the logon task." },
          { value: "3 Delivery", say: "Delivery ended when the email arrived. Here the macro has already started PowerShell." },
        ]),
        stage("r6", "R6 Scheduled task created", "5 Installation", "A task that starts the DLL at every logon: what is it for?", [
          { value: "6 Command and Control", say: "The task's job is to survive a reboot (persistence). The traffic it later enables is C2." },
        ]),
        stage("r7", "R7 DLL written to disk", "5 Installation", "The implant lands on disk, in a folder named to look like Adobe's, so the task can start it later.", [
          { value: "4 Exploitation", say: "Exploitation was the macro starting PowerShell, 15 seconds earlier. Writing the implant to disk to keep it is installation." },
        ]),
      ],
      hint: "Ask of each record: is the attacker learning, sending, running, staying, talking or taking?",
      where: "Sort by time first: R3 (10 Feb), R2 08:02, R5 08:14, R7 08:15, R6 08:16, R4 08:19 onward, R1 09:47.",
      worked: "R3 **Reconnaissance**, R2 **Delivery**, R5 **Exploitation**, R7 and R6 **Installation**, R4 **Command and Control**, R1 **Actions on Objectives**. In time order: 10 Feb research, 08:02 delivery, 08:14 the macro runs, 08:15 to 08:16 the implant and its task, 08:19 the beacon starts, 09:47 the upload is blocked.",
      debrief: "Mapping is about what the record shows happened, not about the product: a firewall can show C2, and a DLP tool shows the objective. Read in time order, the seven records tell one story an executive can follow.",
    },
    {
      kind: "fields", id: "gaps", xp: 30,
      prompt: "Now read the chain for the board:\n1. At which stage did a control **finally stop** the attacker?\n2. Which stage has **no record** in Halvorsen's logs at all, and could not have one?\n3. Of the stages that **did** leave a record before the stop, which one had a control that **saw and let it through**?",
      artifactIds: ["records"],
      fields: [
        stage("stopped", "Stage where a control stopped it", "7 Actions on Objectives", "Look for the one record whose action is Block.", [
          { value: "3 Delivery", say: "The message trace says Delivered: the mail filter let it through." },
          { value: "6 Command and Control", say: "Every firewall session says action allow. The C2 channel ran for an hour and a half." },
        ]),
        stage("blind", "Stage with no record, by nature", "2 Weaponization", "One stage happens entirely on the attacker's own machines, before anything touches Halvorsen.", [
          { value: "1 Reconnaissance", say: "Reconnaissance left a trace here: R3, the scripted reads of the website a week earlier." },
        ]),
        stage("passed", "Stage a control saw but let through", "3 Delivery", "One record comes from a filter that inspected the item and passed it on.", [
          { value: "6 Command and Control", say: "The firewall allowed the sessions, but nothing in R4 shows it inspected them as a threat: the rule simply allowed web traffic out. The mail filter did inspect the message and delivered it." },
        ]),
      ],
      hint: "Read the action words: Delivered, allow, Block.",
      where: "R1 Enforcement: Blocked. R2 Status: Delivered. Weaponization is building the document; no log of the victim's can show it.",
      worked: "Stopped at **Actions on Objectives** (R1, Blocked). **Weaponization** has no record: the document was built on the attacker's side. **Delivery** was seen and passed: the message trace says Delivered.",
      debrief: "The chain broke at the last stage, which counts as a win, but only just: six stages ran first. The fixes write themselves: block .docm attachments from outside or open them in a sandbox (Delivery), disable macros from the internet (Exploitation), and alert on new 60-second beacons (C2). Weaponization is fought with threat intelligence about the lures, not with logs.",
    },
  ],
};

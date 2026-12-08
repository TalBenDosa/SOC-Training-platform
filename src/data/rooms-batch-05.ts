import type { TelemetryEvent } from "@/lib/sim/types";

// ─── Room 1: Detection Rules & Tuning ────────────────────────────────────────

const detectionRulesTuningRoom = {
  id: "detection-rules-tuning",
  title: "Writing Detection Rules & Tuning",
  description:
    "Learn how to write effective detection rules, understand Sigma rule format, and tune alerts to eliminate false positives without missing real threats.",
  difficulty: "intermediate" as const,
  category: "SIEM",
  estimatedMinutes: 50,
  xp: 280,
  icon: "⚙️",
  prerequisites: ["siem-fundamentals"],
  tasks: [
    // ── Reading 1: Rule Anatomy & Detection Types ──────────────────────────
    {
      type: "reading" as const,
      id: "det-rules-r1",
      heading: "Detection Engineering: Rule Anatomy & Logic Types",
      content: `## What Problem Are We Solving?

A SOC without detection rules is like a bank with no alarm system. You have cameras (logs), but nothing tells you when something suspicious happens. **Detection engineering** is the discipline of writing rules that automatically flag suspicious activity so analysts can investigate.

The goal is simple but hard to achieve: **detect real attacker behavior while ignoring normal business activity**. Write a rule too broadly and you drown in false alarms. Write it too narrowly and real attacks slip through.

---

## Anatomy of a Detection Rule

Every detection rule, regardless of what SIEM you use, has these core components:

- **Name**: a short, descriptive label: "Password Spray via Entra ID Sign-in Failures"
- **Description**: what the rule detects and why it matters
- **Severity**: Critical / High / Medium / Low (drives how urgently analysts respond)
- **Data Source**: which log type feeds this rule (Microsoft Entra ID sign-in logs, Windows Security Events, firewall logs, etc.)
- **Detection Logic**: the actual filter or query that identifies suspicious events
- **Time Window**: the period over which the logic is evaluated (last 5 minutes, last 1 hour)
- **Grouping / Entity**: what to group results by (e.g., group by source IP address)
- **Threshold**: how many matches trigger an alert (>10 failures = alert)

Think of a rule as a recipe: the ingredients are your log fields, the cooking time is your time window, and the finished dish is the alert.

---

## Detection Logic Types

**1. Threshold Detection**
The simplest type. Count events and alert when a number is exceeded.

*Example:* More than 10 failed logins from the same IP address within 5 minutes → possible brute force attack.

*Strength:* Easy to write and understand.
*Weakness:* Attackers can slow down ("low and slow") to stay below the threshold.

---

**2. Sequence Detection (also called "chained" detection)**
Detects event A followed by event B within a time window. The sequence matters.

*Example:* Multiple failed logins (event A) followed by a successful login (event B) from the same IP within 30 minutes → possible successful password guessing (attacker eventually found a valid password).

*Strength:* Reduces false positives: the failed logins alone are not an alert, but success after failures is very suspicious.
*Weakness:* More complex to write; requires correlation across multiple events.

---

**3. Correlation Detection**
Links events from multiple, different data sources together to see the bigger picture.

*Example:* Phishing email received (email security log) + user clicks malicious link (email security log) + PowerShell executed on that user's machine 5 minutes later (EDR log) + new admin account created (Active Directory log) → this is a complete attack chain.

*Strength:* High-confidence alerts. When multiple sources agree, it's almost certainly real.
*Weakness:* Requires all data sources to be integrated into the SIEM.

---

**4. Anomaly Detection**
Compares current behavior to a learned **baseline** and alerts when there is a significant **deviation**.

*Example:* A user normally downloads 50 MB of files per day. Today they downloaded 15 GB at 2 AM. The rule doesn't look for a specific action. It flags the unusual volume.

*Strength:* Can catch novel attacks that don't match known signatures.
*Weakness:* Requires time to build a baseline (weeks/months). Generates benign alerts during unusual-but-legitimate events (end of quarter data exports, IT migrations): the deviation is real, so these are benign true positives that need business context to close, not misfires.

---

## Writing a Detection Rule Step by Step

The professional workflow for creating a new detection rule:

1. **Hypothesis**: Start with an attacker behavior: "An attacker trying to guess passwords will generate many failed logins."
2. **Data Source**: Find the log that captures this: Microsoft Entra ID sign-in logs, Windows Event ID 4625.
3. **Logic**: Write a query: filter for failed logins, group by source IP.
4. **Threshold**: Decide the number: alert on >10 failures in 5 minutes.
5. **Test**: Run the query against historical data. Are results reasonable?
6. **Deploy**: Enable the rule in the SIEM.
7. **Monitor**: Watch the first alerts. Are they real threats or noise?
8. **Tune**: Adjust the threshold, add exceptions for known-good sources.`,
      checkpoint: {
        question: "According to the reading, which detection logic type looks for a specific event A followed by event B within a time window (e.g., failed logins followed by a success)?",
        options: [
          "Threshold Detection",
          "Sequence Detection",
          "Correlation Detection",
          "Anomaly Detection",
        ],
        answer: 1,
        explanation: "Sequence (chained) detection watches for one event followed by another within a time window, like failed logins followed by a successful one, suggesting a guessed password that finally worked.",
      },
    },

    // ── Question 2 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "det-rules-q2",
      question:
        "A SOC detection rule fires when, in the Windows authentication logs, the same source IP produces 5 failed logins (event A) and is then followed by a successful login (event B) within 30 minutes. Which detection logic type does this represent?",
      options: [
        "Threshold detection",
        "Anomaly detection",
        "Sequence detection",
        "Correlation detection",
      ],
      answer: 2,
      explanation:
        "This is sequence detection (also called chained detection). It requires event A (failed logins) to be followed by event B (a successful login) within a time window, and the ORDER matters. Failed logins alone, or a success alone, are not an alert, but success after failures is a strong sign of a guessed password. It is not plain threshold detection (a count alone, with no ordered second event), not anomaly detection (no learned baseline is involved), and not correlation detection, which links events from several DIFFERENT data sources (for example an email gateway log plus an EDR log plus an AD log). Here everything comes from one authentication log.",
      xp: 30,
    },

    // ── Reading 2: Sigma Rules ─────────────────────────────────────────────
    {
      type: "reading" as const,
      id: "det-rules-r2",
      heading: "Sigma Rules: Vendor-Neutral Detection Format",
      content: `## The Problem Sigma Solves

Imagine you write a brilliant detection rule for password spray attacks in Splunk's query language (SPL). Your colleague uses Microsoft Sentinel (KQL). Another team uses Elastic SIEM (EQL). Three different languages, three rewrites of the same rule. That's wasted work, and detection coverage gaps when someone forgets to port a rule.

**Sigma** is a vendor-neutral, open-source detection rule format. You write a rule once in YAML format, then use converters to translate it into Splunk SPL, Microsoft Sentinel KQL, Elastic EQL, IBM QRadar AQL, and more. Think of it like a universal recipe card that any chef (SIEM platform) can follow.

Sigma is maintained by the open-source community and thousands of free rules are available at github.com/SigmaHQ/sigma, covering virtually every known attack technique in the MITRE ATT&CK framework.

---

## Sigma Rule Structure

A Sigma rule is a YAML file with these key sections:

\`\`\`yaml
title: Password Spray via Entra ID Sign-in Failures
id: 8f8a9d4e-1b2c-4d4e-8f6a-7b8c9d0e1f2a
status: stable
description: Matches Microsoft Entra ID invalid-credential sign-ins (ResultType 50126);
  the per-IP threshold is applied in the SIEM rule.
references:
  - https://attack.mitre.org/techniques/T1110/003/
author: SOC Team
date: 2024-01-15
tags:
  - attack.credential-access
  - attack.t1110.003
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    ResultType: 50126              # Entra ID error code for invalid credentials
  filter:
    UserPrincipalName: 'svc-sync@corp.com'  # documented sync account with a known stale password, owner: IT
  condition: selection and not filter
falsepositives:
  - Users legitimately forgetting their passwords
  - Automated scripts with hardcoded old credentials
level: medium
\`\`\`

---

## Breaking Down the Key Sections

**\`logsource\`**: tells the converter which log type this rule applies to. "product: azure, service: signinlogs" means Microsoft Entra ID sign-in logs (Sigma still uses the product name azure for them). The converter knows how to find this data in each SIEM.

**\`detection\`**: the heart of the rule, with three parts:
- \`selection\`: what to match (ResultType 50126 = invalid credentials in Entra ID)
- \`filter\`: what to exclude (one documented, owned sync account, never a whole domain)
- \`condition\`: the logic combining selection + filter

**\`condition\` syntax examples:**
- \`selection\`: match any event matching "selection"
- \`selection and not filter\`: match selection but exclude filter
- Counting thresholds (for example more than 10 failures in 5 minutes) are not part of a plain condition: you set them in the SIEM rule that the converted query feeds, or write a separate Sigma correlation rule

**\`level\`**: the rule's severity: informational / low / medium / high / critical.

**\`tags\`**: ATT&CK technique tags, used to track ATT&CK framework coverage.

---

## Sigma Rule for Password Spray: What It Detects

The rule above detects the **T1110.003, Password Spraying** technique:
- An attacker tries one common password (like "Summer2024!") against many accounts
- Each account shows a ResultType 50126 (invalid credentials) in Entra ID
- The attacker uses the same IP address, hoping to stay below per-account lockout thresholds
- Our detection groups failures by IP: if one IP causes >10 failures in 5 minutes → alert

The threshold is set in the SIEM rule built from the converted query, which counts distinct usernames per IP, because spray attacks target many users from one IP (unlike brute force, which targets one user with many passwords).

---

## Converting Sigma to Your SIEM

Once you have a Sigma rule, tools like \`sigma-cli\` can convert it:

\`sigma convert -t splunk sigma_rule.yml\`  → Splunk SPL query
\`sigma convert -t kusto -p azure_monitor sigma_rule.yml\` → Microsoft Sentinel KQL query

This means you can download hundreds of community Sigma rules and deploy them to your SIEM in minutes, instead of rewriting them from scratch.`,
      checkpoint: {
        question: "The rule above has the condition `selection and not filter`. A sign-in failure with ResultType 50126 arrives for svc-sync@corp.com. Does the rule match it?",
        options: [
          "Yes: ResultType 50126 matches the selection, and that is enough",
          "No: the event matches the selection, but it also matches the filter, and the condition excludes the filter",
          "No: Sigma rules only match after the per-IP threshold is reached",
          "Yes: filters only apply to the falsepositives list, not to the condition",
        ],
        answer: 1,
        explanation: "The selection matches (ResultType 50126), but svc-sync@corp.com is exactly the account the filter names, and 'and not filter' throws out anything the filter matches. Thresholds are not part of a plain condition (they live in the SIEM rule), and falsepositives is documentation for the analyst, not logic.",
      },
    },

    // ── Question 3 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "det-rules-q3",
      question:
        "What is the main advantage of writing detection rules in Sigma format instead of directly in your SIEM's native query language?",
      options: [
        "Sigma rules execute faster than native queries on large datasets",
        "Sigma rules ship with built-in threat intelligence feeds for enrichment",
        "Sigma rules are vendor-neutral and convert to any SIEM's query language",
        "Sigma rules embed a response playbook that auto-contains matching hosts",
      ],
      answer: 2,
      explanation:
        "Sigma's key benefit is vendor neutrality. A rule written in Sigma YAML can be converted to Splunk SPL, Microsoft Sentinel KQL, Elastic EQL, IBM QRadar AQL, and many other formats using conversion tools. This means you can share detection logic across teams with different SIEMs, use community rules from SigmaHQ without rewriting them, and migrate SIEM platforms without losing your detection library.",
      xp: 30,
    },

    // ── Reading 3: Tuning Methodology ─────────────────────────────────────
    {
      type: "reading" as const,
      id: "det-rules-r3",
      heading: "Alert Tuning: Reducing Noise Without Losing Coverage",
      content: `## The Alert Fatigue Problem

Picture a smoke detector so sensitive it goes off every time you make toast. You start ignoring it, and then when there's a real fire, you ignore that too. This is **alert fatigue**: when a SOC receives too many false alarms, analysts stop trusting the alerts, and real threats get missed.

Many SOCs receive thousands of alerts a day, and a large share of them turn out to be benign. Tuning is the practice of making your detection rules smarter, reducing noise while keeping real threat detection intact.

---

## Why Benign Alerts Happen (False Positives and Benign True Positives)

Two different things hide under "benign alert". A **benign true positive** is a rule catching exactly the behavior it describes, on real activity that is authorized: the fix is context (a narrow, owned exception), not a weaker rule. A **false positive** is a rule misfiring on something it was never meant to catch: the fix is correcting the rule's logic. The first three causes below produce benign true positives; the last one is a false positive.

**Rule too broad:** "Alert on any PowerShell execution", but IT admins use PowerShell legitimately hundreds of times per day.

**Missing context:** "Alert on any file downloaded by PowerShell", but the patch server's documented nightly patch-sync script (a scheduled task running as the svc-wsus service account) uses PowerShell to download patches from microsoft.com every night.

**No asset context:** "Alert on any admin login outside business hours", but your on-call engineer legitimately logs in at 2 AM during an incident.

**Threshold too low:** "Alert if >3 failed logins", but users forget passwords constantly, especially on Mondays. A user retrying a forgotten password is not the brute force the rule exists to catch, so this one is a true false positive: the logic itself needs fixing.

---

## Tuning Methodology: Step by Step

**Step 1: Identify the benign pattern (false positive or benign true positive)**
When an alert fires that's clearly benign, ask: What makes this different from a real threat? Is it the user? The source hostname? The destination URL? The time of day?

**Step 2: Add an exception list (allow list)**
Most SIEMs let you attach exclusions to a rule, kept together in that rule's exception list:
- *User exception:* Exclude user "svc-wsus" from PowerShell download rule
- *IP exception:* Exclude the IT admin's IP range from outside-hours login rule
- *Hostname exception:* Exclude "WSUS-SERVER-01" from patch management alerts
- *URL exception:* Exclude microsoft.com/windows.com from suspicious download rules

**Step 3: Increase the threshold (carefully)**
If >3 failures is too sensitive, try >10 failures. But document why, you don't want to miss a slow attacker who tries exactly 9 times.

**Step 4: Add context to the condition**
Instead of "PowerShell downloaded a file" → try "PowerShell downloaded a file AND the file extension is .exe or .ps1 AND the source URL is not in the approved list."

---

## Risk-Based Alerting

Not all alerts need the same urgency. **Risk-based alerting** multiplies threat indicators together:

**Alert Priority = Severity × Asset Criticality × Confidence**

Example:
- Low confidence PowerShell alert on a developer's laptop = LOW priority
- Same alert on the Domain Controller = HIGH priority (critical asset)
- Same alert, but with known-malicious IP = CRITICAL (high confidence)

This means the same detection rule can generate different priority alerts depending on who it fires for.

---

## Measuring Rule Quality

Good detection rules have measurable quality metrics:

**True Positive Rate (TPR) / Recall:** Of all real attacks, what % did the rule catch? (Higher = better coverage)

**False-alarm share of alerts (1 − Precision):** Of all alerts, what % were false alarms? (Lower = less noise.) Note: this is NOT the statistical False Positive Rate. FPR = FP / (FP + TN): of all BENIGN events, what % did the rule wrongly alert on. Because benign events vastly outnumber attacks, a rule can have a tiny FPR and still bury analysts in false alarms.

**Precision:** Of all alerts, what % were real threats? (Higher = more trustworthy alerts)

The goal is **high precision AND high recall**, but these naturally conflict. Making a rule more sensitive catches more attacks (high recall) but also generates more false positives (low precision). Tuning is the art of finding the right balance.

---

## The Use Case Lifecycle

Detection rules are not "set and forget." They follow a lifecycle:

1. **Design**: Identify the attacker behavior (hypothesis)
2. **Build**: Write the rule
3. **Test**: Validate against historical data
4. **Deploy**: Enable in production
5. **Monitor**: Watch early alerts for noise
6. **Tune**: Add exceptions, adjust thresholds
7. **Retire**: Remove rules for retired data sources or superseded by better rules

Microsoft Sentinel provides built-in tuning recommendations. It uses machine learning to analyze your historical incidents and suggests specific entities (users, IPs, hostnames) to exclude from rules that repeatedly generate false positives.

---

## ATT&CK Coverage Mapping

A mature SOC tracks which ATT&CK techniques they have detection rules for. This is called **ATT&CK coverage mapping**. If your rules cover 150 of 600+ ATT&CK techniques, you have about 25% coverage, and you know exactly which techniques attackers could use undetected. This drives your detection engineering roadmap.`,
    },

    // ── Question 1 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "det-rules-q1",
      question:
        "An analyst notices that a password spray detection rule fires 200 times per day, mostly for individual users who forgot their passwords on Monday mornings. Which change is the BEST way to tune the rule and reduce these false positives without losing coverage of real spray attacks?",
      options: [
        "Suppress the rule on Monday mornings, when forgotten-password failures naturally peak after the weekend",
        "Count distinct accounts failing per source IP (e.g. 10+ users in 5 minutes) instead of failures per account",
        "Exclude every account that has already triggered this alert, so repeat alerts on those accounts stop firing",
        "Lower the per-account failure threshold from 10 down to 5 so the rule reacts sooner to each account",
      ],
      answer: 1,
      explanation:
        "A password spray is one password tried against MANY accounts from the same source, so the rule should count distinct accounts per source IP. A single user mistyping their password on Monday morning is not spraying, requiring many distinct accounts removes that noise while still catching the real attack. Suppressing the rule on Monday mornings blinds the SOC exactly when a Monday-morning spray would land, so that option trades noise for a coverage gap. Excluding every account that has already triggered the alert removes precisely the victims an attacker is targeting, so repeat attempts against them would go unseen. Lowering the per-account threshold from 10 to 5 makes the rule fire on even more forgetful users, increasing noise rather than reducing it.",
      xp: 30,
    },

    // ── Log Analysis: EDR Alert — Tuning Scenario ─────────────────────────
    {
      type: "log_analysis" as const,
      id: "det-rules-la1",
      heading: "Analyze This EDR Alert: Real Threat or Benign Activity?",
      context:
        "Your EDR (Endpoint Detection & Response, here Microsoft Defender for Endpoint) fired the custom detection 'Suspicious PowerShell Download' (severity High). The rule triggers whenever PowerShell runs a download command against an internet URL. Below is the process event the alert was raised on, as Advanced Hunting shows it. Examine it and determine whether this is a real threat or benign activity that needs a narrow, owned exception.",
      event: {
        id: "evt-det-rules-001",
        ts: "2025-06-24T02:14:33Z",
        source: "edr" as const,
        event_type: "edr_alert" as const,
        severity: "high" as const,
        hostname: "WSUS-SERVER-01",
        user_email: "svc-wsus@corp.com",
        description: "PowerShell downloading file from internet",
        mitre_technique: "T1059.001",
        vendor: "Microsoft Defender for Endpoint",
        // DeviceProcessEvents row behind the custom detection. The rule name and severity are
        // the alert's, given in the context; the row itself carries only what the sensor saw.
        raw: {
          Timestamp: "2025-06-24T02:14:33.0000000Z",
          DeviceId: "c41a7e02f9b85d3316e0a7d2b98f4c51e6a03d27",
          DeviceName: "wsus-server-01.corp.com",
          ActionType: "ProcessCreated",
          FileName: "powershell.exe",
          FolderPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
          ProcessId: 9124,
          ProcessCommandLine:
            "powershell.exe -NoProfile -Command Invoke-WebRequest -Uri https://download.windowsupdate.com/c/msdownload/update/software/updt/2025/06/kb5002700.msp -OutFile C:\\Windows\\Temp\\kb5002700.msp",
          ProcessIntegrityLevel: "High",
          AccountDomain: "corp",
          AccountName: "svc-wsus",
          InitiatingProcessFileName: "svchost.exe",
          InitiatingProcessCommandLine: "svchost.exe -k netsvcs -p -s Schedule",
          InitiatingProcessId: 1388,
          InitiatingProcessAccountName: "system",
          ReportId: 40417,
        },
      } as TelemetryEvent,
      questions: [
        {
          question:
            "Looking at the user ('svc-wsus'), hostname ('WSUS-SERVER-01'), destination domain in the URL ('download.windowsupdate.com'), parent process and time (02:14 UTC), what is your assessment of this alert?",
          options: [
            "Critical threat: PowerShell downloading .msp files from the internet is malicious",
            "Benign true positive: the patch server's service account downloading a legitimate Microsoft patch",
            "Needs escalation: the .msp file type is rarely used by legitimate patching",
            "Suspicious: a service account running PowerShell at 02:14 UTC is anomalous on its own",
          ],
          answer: 1,
          explanation:
            "The telemetry fields themselves point to legitimate activity, with no prose verdict needed: the actor is a service account (svc-wsus), not a human; the host is named as a patch-management server (WSUS-SERVER-01); the destination is Microsoft's own update download domain (download.windowsupdate.com); the parent is svchost.exe running the Task Scheduler service (-s Schedule), which is how a scheduled patch job starts; and the 02:14 timing fits an overnight patch window. Note too that hashing powershell.exe in VirusTotal would return zero detections (it is a signed Microsoft binary) so the command line and destination, not the hash, are the evidence here. The rule correctly flags 'PowerShell download' generically but lacks the context to tell this benign pattern apart. That makes it a benign true positive: the rule did its job on a real download, and the documented patch window is the justification; it is not a false positive, because nothing misfired.",
          xp: 40,
        },
        {
          question:
            "What specific change should you make to this detection rule to stop this benign true positive from recurring, while still catching real malicious PowerShell downloads?",
          options: [
            "Exclude the whole server OU from the rule, since patch servers cause most of the noise",
            "Lower the rule's severity from High to Low so these alerts stop paging analysts",
            "Exclude user 'svc-wsus' AND host 'WSUS-SERVER-01' AND destination 'download.windowsupdate.com'",
            "Raise the detection threshold so it only alerts after 100 download attempts",
          ],
          answer: 2,
          explanation:
            "The correct tuning approach is a specific exception that excludes this exact legitimate combination: service account 'svc-wsus' on host 'WSUS-SERVER-01' downloading from 'download.windowsupdate.com'. All three conditions together keep the exception tight: an attacker would need that machine, that account, and Microsoft's domain all at once to slip through. Excluding the whole server OU is far too broad: it blinds the rule across every server in the OU, not just this one benign case. Lowering the severity from High to Low only hides the alert without addressing the benign pattern, so analysts still wade through it. Raising the threshold to 100 download attempts would let a real dropper run 99 times before alerting, destroying coverage.",
          xp: 40,
        },
      ],
    },

    // ── Question 4 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "det-rules-q4",
      question:
        "In the context of detection rule quality, what does 'True Positive Rate' (also called Recall) measure?",
      options: [
        "The percentage of the alerts it fired that turned out to be real threats",
        "The percentage of real attacks that the rule successfully detected",
        "The percentage of benign events the rule correctly leaves unalerted",
        "The average time between the start of an attack and the alert firing",
      ],
      answer: 1,
      explanation:
        "True Positive Rate (Recall) = of all real attacks that actually occurred, what percentage did the rule catch? A 100% TPR means no attacks went undetected. Note this is different from Precision, which measures 'of all alerts fired, what percentage were real threats?'. A good rule has high precision (few false alarms among its alerts) AND high recall (low miss rate), but tuning for one often trades off against the other.",
      xp: 30,
    },

    // ── Question 5 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "det-rules-q5",
      question:
        "A rule flags one source IP that tried a single common password against 60 different user accounts in ten minutes, hitting each account only once. Which MITRE ATT&CK sub-technique best matches this, and what sets it apart from its neighbors?",
      options: [
        "T1110.001, Password Guessing: depth on a single target, trying password after password",
        "T1110.004, Credential Stuffing: known pairs from earlier breaches replayed at the login",
        "T1110.003, Password Spraying: breadth over depth, so no one account reaches its lockout",
        "T1078, Valid Accounts: sign-ins with working credentials the attacker already holds",
      ],
      answer: 2,
      explanation:
        "One password against many accounts, each hit only once, is the defining shape of Password Spraying (T1110.003), spreading a single guess thinly avoids the per-account lockout threshold. Password Guessing (.001) is the inverse: many passwords against one account, which would trip lockout fast and does not match 60 accounts hit once each. Credential Stuffing (.004) replays full username:password pairs harvested from breaches rather than one shared password, so it would not show the same password reused everywhere. Valid Accounts (T1078) is logging in with already-obtained working credentials, which produces successes, not a wave of single failures across many accounts.",
      xp: 30,
    },

    // ── Flag Task ─────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "det-rules-flag1",
      prompt:
        "You are tuning the 'Suspicious PowerShell Download' rule from the alert above: it keeps firing on the patch server's known-good nightly job. You will add a tight exclusion for svc-wsus on WSUS-SERVER-01 downloading from download.windowsupdate.com, documented and owned, instead of loosening the rule. Most SIEMs keep a rule's user, IP, hostname and URL exclusions together in one named place attached to that rule. What is that place called? Enter the two-word term.",
      answer: "exception list",
      hint: "The tuning methodology names it in the heading of its second step. Two words.",
      xp: 50,
    },
  ],
};

// ─── Room 2: Log Sources & SIEM Integration ───────────────────────────────────

const logSourcesIntegrationRoom = {
  id: "log-sources-integration",
  title: "Log Sources & SIEM Integration",
  description:
    "Understand where security logs come from, how they travel to your SIEM, and what happens when they arrive, parsing, normalization, and integration challenges.",
  difficulty: "intermediate" as const,
  category: "SIEM",
  estimatedMinutes: 45,
  xp: 250,
  icon: "🔌",
  prerequisites: ["log-management"],
  tasks: [
    // ── Reading 1: Log Sources & Transport Formats ─────────────────────────
    {
      type: "reading" as const,
      id: "log-src-r1",
      heading: "Log Sources & Transport Protocols: Where Logs Come From",
      content: `## The Security Data Universe

Your SIEM is only as good as what feeds it. Before you can detect threats, you need to collect logs from every relevant corner of your organization's environment. Security logs come from six major categories of sources:

**Endpoint logs**: workstations, laptops, servers. Windows Event Logs (Security, System, Application), PowerShell logs, process execution logs from EDR tools like CrowdStrike or Microsoft Defender.

**Network logs**: firewalls, routers, switches, proxies, IDS/IPS systems. These record traffic flows, blocked connections, and detected signatures.

**Identity logs**: Active Directory, Microsoft Entra ID, Okta, LDAP. Who authenticated, when, from where, and whether it succeeded.

**Cloud logs**: AWS CloudTrail, Azure Activity Log, GCP Audit Logs. API calls, resource creation/deletion, configuration changes in cloud environments.

**Application logs**: web servers (Apache/Nginx access logs), databases (SQL audit logs), business applications (ERP, CRM). Custom application events.

**Security tool logs**: your EDR, AV, DLP, WAF, email security, and vulnerability scanner all generate their own alerts and events.

---

## Log Transport Protocols

Once a log exists, it needs to travel to your SIEM. The three classic protocols are:

**Syslog (UDP/TCP port 514)**
The original Unix logging standard, born in 1980. Syslog is the most universal protocol: virtually every network device (firewalls, switches, routers) and Unix/Linux system supports it. A Syslog message has three parts:
- **PRI** (Priority): a number encoding Facility (what type of system generated this) and Severity (how urgent)
- **Header**: timestamp and hostname
- **MSG**: the actual log content

The PRI is not a random number. It sits in angle brackets at the very start of every Syslog message and is computed with a fixed formula from RFC 5424: **PRI = (Facility number x 8) + Severity number**. For example, a PRI of 34 decodes to Facility 4 (security/authorization messages) and Severity 2 (Critical), because 4 x 8 + 2 = 34. Knowing this lets you read the urgency of a message at a glance.

**The 8 Syslog severity levels (0 = most urgent, 7 = least):**

| Severity | Name | Meaning |
| --- | --- | --- |
| 0 | Emergency | System is unusable |
| 1 | Alert | Action must be taken immediately |
| 2 | Critical | Critical condition |
| 3 | Error | Error condition |
| 4 | Warning | Warning condition |
| 5 | Notice | Normal but significant event |
| 6 | Informational | Routine informational message |
| 7 | Debug | Debug-level detail for developers |

There are 24 facility codes (0-23): codes 0-15 are reserved for standard system components (for example 0 = kernel, 1 = user-level, 2 = mail, 3 = system daemons, 4 = security/authorization, 9 = clock/cron daemon, 10 = authpriv), and codes 16-23 are the free-to-use local0 through local7 slots that appliance vendors assign to their own traffic. That gives 24 facilities x 8 severities = 192 possible PRI values. In day-to-day triage you care most about severity: narrowing a noisy firewall feed to severity 0-3 is a fast way to surface the events that actually matter.

RFC 3164 (older "BSD Syslog") and RFC 5424 (modern structured Syslog) are the two standards. Many vendors implement their own flavor of Syslog, making parsing challenging.

*Syslog weakness:* UDP Syslog has no delivery guarantee, if your SIEM is overloaded, log messages are simply dropped. TCP Syslog is more reliable.

---

**CEF: Common Event Format**
Developed by ArcSight (HP), now the dominant standard for security appliances. CEF messages are usually sent over Syslog (the format is the same when written to a file), with a standardized structure inside the message body:

\`CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension\`

Real example from a Palo Alto firewall (a TRAFFIC log, shortened):
\`CEF:0|Palo Alto Networks|PAN-OS|10.1.6|deny|TRAFFIC|1|rt=Jun 24 2025 14:32:11 GMT deviceExternalId=013201004487 src=203.0.113.45 dst=10.0.1.50 cs1Label=Rule cs1=block-ssh-brute app=not-applicable cn1Label=SessionID cn1=88412093 spt=54321 dpt=22 proto=tcp act=deny\`

Breaking it down:
- \`CEF:0\`: CEF format version 0
- \`Palo Alto Networks\`: vendor
- \`PAN-OS\`: product
- \`10.1.6\`: product version
- \`deny\`: Device Event Class ID; PAN-OS puts the log subtype here (for a threat log, the threat name and ID)
- \`TRAFFIC\`: Name; PAN-OS puts the log type here
- \`1\`: severity (CEF allows 0-10; each vendor maps its own levels onto it)
- Extension fields: \`rt\` (receive time), \`src\` (source IP), \`dst\` (destination IP), \`spt\` (source port), \`dpt\` (destination port), \`proto\` (protocol), \`act\` (action), \`cs1\` (custom string 1, here the rule name), \`app\` (the application the firewall identified)

On a session the firewall denied at the first packet, \`app\` reads \`not-applicable\`, because the firewall's application identification never saw any application data. The destination port is then your best clue to the service.

CEF has a fixed set of standard fields plus custom extension fields (cs1-cs6, cn1-cn3, etc.). The \`cs1Label\` field tells you what \`cs1\` means.

The \`dpt\` field names the destination port, and well-known ports reveal the service being targeted: 22 is SSH, 25 is SMTP, 53 is DNS, 80 is HTTP, 443 is HTTPS and 3389 is RDP (Remote Desktop).

---

**LEEF: Log Event Extended Format**
IBM QRadar's equivalent to CEF. Same idea, structured format over Syslog, but different syntax. LEEF uses tabs as field separators and has slightly different field naming.

---

**JSON over HTTPS**
Modern cloud services (Azure, AWS, Okta, Office 365) deliver logs via REST APIs in JSON format. Instead of Syslog, your SIEM polls an API endpoint or receives a webhook, and the log arrives as a JSON object. This is increasingly the dominant format for cloud-native security logs.`,
      checkpoint: {
        question: "According to the reading, which log format is IBM QRadar's equivalent of CEF, using tabs as field separators?",
        options: [
          "Syslog RFC 5424, which is tab-delimited",
          "LEEF: Log Event Extended Format",
          "JSON over HTTPS, an ArcSight-only format",
          "NXLog format, IBM's licensed CEF rename",
        ],
        answer: 1,
        explanation: "LEEF (Log Event Extended Format) is IBM QRadar's structured logging format, conceptually similar to CEF but with tab-separated fields and different field naming.",
      },
    },

    // ── Reading 2: Collection Agents & Pipelines ───────────────────────────
    {
      type: "reading" as const,
      id: "log-src-r2",
      heading: "Log Collection Agents & Processing Pipelines",
      content: `## Why You Need a Collection Agent

Raw logs sit on the machine that generated them. To get them to your centralized SIEM, you need something to pick them up and send them over the network. Enter **log collection agents**, lightweight software installed on source systems or on dedicated log aggregator servers.

Think of agents like postal workers: the log is the letter, the agent picks it up from the mailbox (log file or event channel) and delivers it to the central sorting office (SIEM).

---

## Major Log Collection Agents

**Winlogbeat (Elastic)**
Specifically designed to ship Windows Event Logs to Elasticsearch or OpenSearch (the Elastic SIEM stack). It reads from Windows Event Log channels (Security, System, Application, PowerShell, Sysmon) and forwards them over HTTPS. Configuration is simple: specify which channels to monitor and where to send them.

*Use case:* Collecting Windows Security Event logs (Event ID 4624 logins, 4625 failures, 4688 process creation) for a SOC.

---

**Filebeat (Elastic)**
A more general-purpose agent from the same Elastic family. Instead of reading Windows Event channels, it tails log files: any text file written by any application. It can parse Apache access logs, Nginx logs, application logs, syslogs, and hundreds more via pre-built modules.

*Use case:* Shipping web server access logs or Linux auth logs (/var/log/auth.log) to Elastic SIEM.

---

**NXLog**
A universal log shipper for both Windows and Linux. More feature-rich than Winlogbeat/Filebeat, it can receive Syslog, read Windows Event Logs, parse custom log formats, convert between formats (e.g., Windows events → CEF), and forward to multiple destinations simultaneously.

*Use case:* Organizations with mixed Windows/Linux/network device environments. Often used to receive Syslog from network devices and forward to a SIEM.

---

**Fluentd and Logstash**
These are **log pipeline** tools rather than simple shippers: they collect, parse, filter, enrich, and route logs.

- **Logstash** (part of the Elastic Stack) reads logs, applies grok patterns to parse unstructured text into structured fields, enriches with GeoIP data, and outputs to Elasticsearch.
- **Fluentd** is a CNCF open-source alternative, popular in Kubernetes environments.

*Use case:* When you need to transform logs: normalize timestamps, extract fields from log messages, add geographic information to IP addresses, route different log types to different destinations.

---

**Wazuh Agent**
A multi-purpose security agent that does more than just collect logs. It performs:
- Log collection (Windows, Linux, macOS)
- File Integrity Monitoring (FIM): alerts when files are modified
- Security Configuration Assessment (SCA): checks system security settings
- Active Response: can automatically block IPs or terminate processes

*Use case:* Open-source SOC environments that want an integrated log collection + lightweight EDR capability.

---

## Microsoft Sentinel Data Connectors

Microsoft Sentinel has 200+ built-in data connectors that simplify integration:
- **Native connectors**: Microsoft Entra ID, Microsoft 365, Microsoft Defender, one click to enable, no agent required
- **CEF / Syslog via AMA connectors**: Install the Azure Monitor Agent (AMA) on a Linux server that acts as a Syslog/CEF collector, configured by a Data Collection Rule (DCR), the older Log Analytics agent (MMA/OMS) was retired in August 2024; network devices send to this server, which forwards to Sentinel
- **API-based connectors**: Pull logs from cloud services (AWS CloudTrail, Okta, Salesforce) via scheduled API polling
- **Custom connectors**: Send any data in JSON format via the DCR-based Logs Ingestion API (which replaces the legacy HTTP Data Collector API)

---

## The Log Pipeline Flow

End-to-end, a log's journey looks like this:

1. **Event occurs** on source system (login attempt, file downloaded, network connection)
2. **Log written** to local log file or Windows Event Log channel
3. **Agent reads** the log and forwards it (Syslog, CEF, JSON, or proprietary protocol)
4. **Collector/aggregator** receives the log (optional intermediate step for high-volume environments)
5. **Parser** processes the raw log message and extracts structured fields
6. **Enrichment** adds context: GeoIP lookup on the source IP, asset inventory lookup for the hostname
7. **SIEM indexes** the structured, enriched log event for searching and rule evaluation
8. **Detection rules** run against the indexed data and generate alerts`,
      checkpoint: {
        question: "According to the reading, which log collection agent is specifically designed to ship Windows Event Logs to Elasticsearch/OpenSearch?",
        options: [
          "Filebeat",
          "Winlogbeat",
          "Fluentd",
          "Wazuh Agent",
        ],
        answer: 1,
        explanation: "Winlogbeat reads directly from Windows Event Log channels (Security, System, PowerShell, Sysmon) and forwards them to Elasticsearch/OpenSearch. Filebeat is the more general-purpose file-tailing agent.",
      },
    },

    // ── Question 3 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "log-src-q3",
      question:
        "A Windows endpoint that normally ships Security events to your Elastic SIEM via Winlogbeat has sent nothing for 12 hours, yet the host is online and users are working on it. What is the best first step to diagnose the silent source?",
      options: [
        "Assume the host is just quiet and take no action until a user reports a problem, since an ingestion gap under a day is well within normal variation",
        "Confirm the Winlogbeat service is running on the host and can reach the SIEM, since a stopped agent or blocked outbound port is the usual cause of a silent source",
        "Re-point the host to Filebeat, since Filebeat reads the Security event channel more reliably than Winlogbeat does over long collection periods",
        "Rebuild the SIEM index for that host, since a corrupt destination index is the most common reason a single source stops sending events",
      ],
      answer: 1,
      explanation:
        "A source that was reliably sending and then went silent while the host stays online points first to the collection path on the endpoint: check that the Winlogbeat service is up and its outbound connection to the SIEM is not blocked. Treating a 12-hour gap on a monitored host as normal is exactly the complacency that lets a disabled agent hide an attack, so taking no action is wrong. Filebeat reads files on disk, not the Windows Event Log channels, so it is not a more reliable replacement for this source. A corrupt destination index would affect ingestion broadly and is diagnosed at the SIEM, not the likeliest cause of one host going quiet, so rebuilding the index is the wrong first move.",
      xp: 30,
    },

    // ── Reading 3: Parsing, Normalization & Integration ────────────────────
    {
      type: "reading" as const,
      id: "log-src-r3",
      heading: "Parsing, Normalization & Integration Challenges",
      content: `## The Normalization Problem

Here's a real-world headache for every SOC engineer: you have three security products all logging the same concept: "source IP address." But they each call it something different:

- Palo Alto firewall: \`src\`
- Cisco ASA: no named field at all; the address sits inside free text such as \`for outside:203.0.113.45/54321\`, so a parser has to cut it out
- Fortinet FortiGate: \`srcip\` or \`src_ip\`
- Windows Security Event: \`IpAddress\`
- Elastic Common Schema (ECS): \`source.ip\`
- AWS CloudTrail: \`sourceIPAddress\`

If you want to search across all these sources at once (e.g., "find all events from IP 203.0.113.45"), you'd need to remember every vendor's field name. That's impossibly complex.

**Normalization** solves this by mapping all these vendor-specific field names to a common schema. Popular schemas include:
- **Elastic Common Schema (ECS)**: used in Elasticsearch/Kibana
- **Open Cybersecurity Schema Framework (OCSF)**: industry consortium standard
- **Sentinel ASIM (Advanced Security Information Model)**: Microsoft's normalization layer

After normalization, every log from every vendor has \`source.ip\`, \`destination.ip\`, \`user.name\`, \`event.action\`, etc.: the same field names regardless of source.

---

## Common Parsing Challenges

**Multi-line events**: Some logs span multiple lines (Java stack traces, Windows EVTX XML format). The parser must know where one event ends and the next begins.

**Timestamps without timezone**: "2025-06-24 14:32:11", is that UTC? EST? Local server time? If you ingest logs from servers in different time zones without normalizing to UTC, your timeline analysis will be wrong. Always standardize to UTC at ingestion time.

**Character encoding issues**: Logs may contain non-ASCII characters (special characters in usernames, file paths with spaces). Encoding mismatches cause corrupt log entries.

**Escaped characters in strings**: A log message containing quotes, backslashes, or commas can break simple parsers. The CEF format, for example, requires escaping \`|\`, \`=\`, and \`\\\` characters.

**Vendor-specific severity scales**: Palo Alto uses 1-5 (informational/low/medium/high/critical). CEF uses 0-10. Windows uses 0-5 in the Level field (1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose; 0 = LogAlways, also shown as Information). Syslog uses 0-7 (Emergency through Debug). Your SIEM must map all of these to a common severity scale.

---

## Integration Testing: Verifying Logs Flow Correctly

After setting up a new log source integration, you must verify it works:

1. **Check the log count**: In your SIEM, query for events from the new source. Do you see the expected volume?

2. **Check field parsing**: Pick a sample event and verify the key fields (source IP, destination IP, user, action) are extracted correctly, not buried in the raw message.

3. **Check timestamps**: Verify the event timestamp in the SIEM matches the original event time. Timezone issues are a common problem.

4. **Check coverage**: Simulate or find a known event type and verify it appears in the SIEM. For example, generate a failed login and confirm it appears within 5 minutes.

5. **Check gaps**: Look for "dead hours", periods with zero events from the source when you'd expect activity. This may indicate connectivity issues, agent crashes, or buffer overflows.

---

## Integration Verification: The Test Event Method

For firewall integrations, many SOC engineers use a "canary" technique:
1. Create a firewall rule that blocks a specific test IP
2. Attempt a connection from that IP
3. Verify the block event appears in the SIEM within 60 seconds

If the test event appears: integration is working. If not: check the agent status, network connectivity between the device and the collector, firewall rules on the Syslog port (514 UDP/TCP), and SIEM parsing rules.`,
    },

    // ── Question 1 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "log-src-q1",
      question:
        "A PAN-OS firewall is sending CEF over Syslog UDP 514, and the events arrive in your SIEM, but every field is crammed into one 'message' blob instead of being broken out into src, dst, dpt, and so on. Where does the problem most likely sit, and what distinguishes transport from format here?",
      options: [
        "Transport: Syslog UDP 514 encrypts the payload, so the collector cannot separate the fields until a TLS session terminates the encryption first",
        "Format parsing: Syslog (the transport) delivered the bytes fine, but no CEF parser is applied, so the CEF header and key=value extension are never split into fields",
        "Normalization: the CEF fields were parsed correctly but not yet mapped to the common schema, which is why they still show as a single blob",
        "Transport: the source is actually emitting LEEF, and Syslog is unable to carry LEEF, so the whole record collapses into one field",
      ],
      answer: 1,
      explanation:
        "Transport and format are different layers: Syslog is how the bytes travel, CEF is how those bytes are structured. The events arrived, so transport worked; a single unparsed blob means no CEF parser broke out the pipe-delimited header and key=value extension, which is the format layer. Syslog UDP 514 is plain text, not encrypted, so the TLS explanation is wrong. A normalization gap would show parsed-but-oddly-named fields, not one undifferentiated blob, so that option misreads the symptom. Syslog carries CEF and LEEF alike, and the source here is sending CEF, so the LEEF explanation is wrong on both counts.",
      xp: 30,
    },

    // ── Question 2 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "log-src-q2",
      question:
        "Why is log normalization important in a SIEM that receives logs from multiple vendors?",
      options: [
        "It encrypts sensitive fields in transit so analysts never see raw credentials",
        "It compresses logs so more events fit within the licensed storage quota",
        "It maps vendor-specific field names to one schema so logs can be searched and correlated across sources",
        "It filters out low-severity events at ingestion so only alert-worthy logs reach the SIEM",
      ],
      answer: 2,
      explanation:
        "Normalization solves the field naming inconsistency problem. Palo Alto calls the source IP 'src', FortiGate calls it 'srcip', Windows calls it 'IpAddress', and ECS calls it 'source.ip'. Without normalization, you'd need to write queries with every vendor's field name. With normalization, all sources use 'source.ip' and you can search across all vendors at once. This is essential for correlation rules that span multiple log sources.",
      xp: 30,
    },

    // ── Question 4 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "log-src-q4",
      question:
        "Your SIEM receives Syslog events from a Linux server in Tokyo. The log timestamps show '14:30:00' but the analyst in London (UTC) needs accurate timeline analysis. What is the best practice for handling timestamps in log ingestion?",
      options: [
        "Leave timestamps as logged: analysts add the offset when comparing sources",
        "Replace the log's own timestamp with the time the SIEM received it",
        "Normalize to UTC at ingestion and keep the original timezone in a separate field",
        "Convert to the SOC's local time at ingestion and discard the original value",
      ],
      answer: 2,
      explanation:
        "Normalizing all timestamps to UTC at ingestion is the industry best practice. Security analysis, especially for correlation across sources, requires a single consistent time reference. If server A in Tokyo is UTC+9 and server B in London is UTC+0, events need to be on the same timeline to detect that A's suspicious login happened 5 minutes before B's privilege escalation. Deleting timestamps loses forensic data. Manual adjustment is error-prone. Many SIEMs store the original timestamp in a raw field while normalizing the indexed timestamp to UTC.",
      xp: 30,
    },
    // ── Log Analysis: CEF Firewall Log ─────────────────────────────────────
    {
      type: "log_analysis" as const,
      id: "log-src-la1",
      heading: "Parse This CEF Log: Palo Alto Firewall",
      context:
        "A Palo Alto Networks firewall is configured to send its traffic logs to your SIEM via Syslog in CEF format (PAN-OS fills the CEF header and extension from its own log fields; the csN fields carry a label that names them). The following raw log arrived at your Syslog collector. Your task is to parse the CEF fields and answer questions about the event.",
      event: {
        id: "evt-log-src-001",
        ts: "2025-06-24T14:32:11Z",
        source: "firewall" as const,
        event_type: "net_blocked" as const,
        severity: "high" as const,
        hostname: "palo-alto-01",
        src_ip: "203.0.113.45",
        dst_ip: "10.0.1.50",
        description: "Inbound SSH connection denied by firewall: CEF format log",
        // PAN-OS TRAFFIC log in its CEF syslog format (header: version|vendor|product|version|
        // subtype|type|severity), plus the header fields as the SIEM's CEF parser splits them.
        raw: {
          message:
            "CEF:0|Palo Alto Networks|PAN-OS|10.1.6|deny|TRAFFIC|1|rt=Jun 24 2025 14:32:11 GMT deviceExternalId=013201004487 src=203.0.113.45 dst=10.0.1.50 cs1Label=Rule cs1=block-ssh-brute app=not-applicable cs4Label=Source Zone cs4=untrust cs5Label=Destination Zone cs5=dmz cn1Label=SessionID cn1=88412093 cnt=1 spt=54321 dpt=22 proto=tcp act=deny in=74 out=0 reason=policy-deny",
          "log.syslog.hostname": "palo-alto-01",
          "cef.version": "0",
          "cef.device.vendor": "Palo Alto Networks",
          "cef.device.product": "PAN-OS",
          "cef.device.version": "10.1.6",
          "cef.device.event_class_id": "deny",
          "cef.name": "TRAFFIC",
          "cef.severity": "1",
        },
      } as TelemetryEvent,
      questions: [
        {
          question:
            "Reading the direction, action and ports in this single CEF record, what can you correctly conclude (and what would it be a mistake to conclude) from this one event?",
          options: [
            "The attacker successfully authenticated over SSH, because act=deny only means the event was written to the log, not that the connection was stopped",
            "The firewall blocked one inbound SSH attempt (external src to dpt=22 on 10.0.1.50); to call it a brute force you would corroborate the volume of similar blocked attempts from that source over time",
            "The internal host 10.0.1.50 is compromised, because a connection reached it on destination port 22 from an external address",
            "This is outbound command-and-control from 10.0.1.50 to 203.0.113.45 over port 22, because the internal host initiated the session",
          ],
          answer: 1,
          explanation:
            "The fields show an external source (203.0.113.45) reaching dpt=22 on internal 10.0.1.50, with act=deny, so one inbound SSH attempt was stopped: a single blocked packet is evidence of an attempt, not yet a confirmed brute force despite the rule name, which many identical attempts over time would establish. act=deny means the firewall refused the connection (out=0: nothing came back), so the claim that it only logged and the attacker got in is wrong. Receiving one blocked attempt does not make the target compromised, so that conclusion overreaches. The source IP is the external address and the destination is internal, so reading it as outbound C2 reverses the direction.",
          xp: 40,
        },
        {
          question:
            "In the CEF format, what does the 'cs1' field represent, and how do you know what it means?",
          options: [
            "cs1 is a fixed, reserved CEF field that always holds the two-letter source country code derived from the src IP address",
            "cs1 is a custom string field: the 'cs1Label=Rule' field tells you that in this log, cs1 contains the firewall rule name",
            "cs1 is a duplicate of the CEF header's own severity field, just repeated inside the extension for convenience when parsing",
            "cs1 is a fixed, reserved CEF field that always holds the authenticated username of whoever triggered the logged event",
          ],
          answer: 1,
          explanation:
            "CEF supports up to 6 custom string fields (cs1 through cs6) whose meaning varies by vendor and event type. The corresponding 'cs1Label' field exists specifically to tell the reader what cs1 contains in this particular log. Here, cs1Label=Rule means cs1 contains the firewall rule name, which is 'block-ssh-brute'. This pattern (csN + csNLabel) is a core part of CEF design. You always check the Label field to understand what the numbered custom field means.",
          xp: 40,
        },
      ],
    },

    // ── Flag Task ─────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "log-src-flag1",
      event: null,
      prompt:
        "Parse the CEF message below, a later record from the same firewall. It blocked a connection to a destination port on the internal server. Name the application-layer service that listens on that destination port by default: the service the external source was trying to reach.\n\n`CEF:0|Palo Alto Networks|PAN-OS|10.1.6|deny|TRAFFIC|1|rt=Jun 24 2025 14:41:52 GMT deviceExternalId=013201004487 src=203.0.113.45 dst=10.0.1.50 cs1Label=Rule cs1=inbound-default-deny app=not-applicable cs4Label=Source Zone cs4=untrust cs5Label=Destination Zone cs5=dmz cn1Label=SessionID cn1=88415726 cnt=1 spt=54388 dpt=22 proto=tcp act=deny in=74 out=0 reason=policy-deny`\n\nEnter the service name.",
      answer: "SSH",
      hint: "First locate the destination port in the extension, then recall which well-known service listens on that port by default. The answer is a protocol, not a number.",
      xp: 50,
    },

  ],
};

// ─── Room 3: Microsoft 365 Security ──────────────────────────────────────────

const microsoft365SecurityRoom = {
  id: "microsoft-365-security",
  title: "Microsoft 365 Security",
  description:
    "Master the Microsoft 365 security ecosystem: Defender for Office 365, email security, audit logs, and the key SOC monitoring activities for M365 environments.",
  difficulty: "intermediate" as const,
  category: "Cloud Security",
  estimatedMinutes: 50,
  xp: 280,
  icon: "🏢",
  prerequisites: ["siem-fundamentals"],
  tasks: [
    // ── Reading 1: M365 Ecosystem & Secure Score ───────────────────────────
    {
      type: "reading" as const,
      id: "m365-sec-r1",
      heading: "Microsoft 365 Security Ecosystem & Secure Score",
      content: `## Why Microsoft 365 Security Matters to SOC Analysts

Microsoft 365 (M365) is the world's most widely used business productivity suite. Hundreds of millions of people use Outlook email, SharePoint, Teams, OneDrive, and Word every day. For attackers, this makes M365 a high-value target. For SOC analysts, M365 is one of the most important environments to monitor because:

- Business Email Compromise (BEC) attacks cost billions annually and operate entirely through email
- Phishing and stolen credentials are among the most common ways in
- Data exfiltration often happens through SharePoint/OneDrive external sharing
- OAuth consent phishing exploits the M365 app permission model
- Admin account compromise gives attackers access to the entire organization

---

## The Microsoft Security Stack

Microsoft has built a comprehensive security ecosystem that integrates tightly with M365. As a SOC analyst, you'll encounter these products:

**Microsoft Defender for Office 365 (MDO)**: protects email (Outlook/Exchange) from phishing, malware, and business email compromise. Has two plans with different feature sets.

**Microsoft Defender for Endpoint (MDE)**: endpoint detection and response (EDR) for Windows, Mac, Linux, Android, iOS. Formerly "Microsoft Defender ATP."

**Microsoft Defender for Identity (MDI)**: monitors Active Directory Domain Controllers for identity-based attacks (Kerberoasting, Pass-the-Hash, DCSync).

**Microsoft Defender for Cloud Apps (MDCA)**: formerly Microsoft Cloud App Security (MCAS). Cloud Access Security Broker (CASB) that monitors SaaS app usage and data in the cloud.

**Microsoft Sentinel**: Microsoft's cloud-native SIEM/SOAR. Collects logs from all the above plus hundreds of third-party sources.

**Microsoft Entra ID (formerly Azure AD)**: identity platform, authentication, Conditional Access.

**Microsoft Purview**: compliance, data governance, information protection (DLP, sensitivity labels, audit logs).

The unified portal at **security.microsoft.com** (Microsoft Defender portal) brings incidents, alerts, and investigation tools for all these products together in one interface.

---

## Microsoft Secure Score

**Microsoft Secure Score** is a measurement of your organization's security posture, displayed as a number (e.g., 342/800). Think of it like a credit score for security: higher is better.

Secure Score works by evaluating your M365 configuration against best practices and awarding points for each recommendation you've implemented. Examples of Secure Score improvements:
- Enable MFA for all admin accounts
- Enable Safe Links in Defender for Office 365
- Block legacy authentication protocols
- Enable Microsoft Defender for Endpoint on all devices

Each recommendation shows: current status, how many points it is worth in your tenant, and step-by-step implementation instructions.

**Why it matters for SOC:** Secure Score gives you a prioritized list of security improvements. If your score is 30% and MFA is not enabled for admins, that's your highest-priority action, not because Microsoft said so, but because unprotected admin accounts are the most common path to total organizational compromise.

---

## The Microsoft Defender Portal (security.microsoft.com)

Your primary SOC workspace for M365. Key sections:

**Incidents**: correlated alerts across all Defender products. An incident might combine: phishing email detected + user clicked the link + malware executed on endpoint + lateral movement detected. One incident, full attack story.

**Alerts**: individual alerts from each Defender product before they're correlated into incidents.

**Hunting**: advanced threat hunting with KQL queries across email, endpoint, identity, and cloud app data.

**Email & Collaboration**: email flow, quarantine management, attack simulation training.

**Threat Intelligence**: threat actor profiles, campaign information, vulnerability data.`,
      checkpoint: {
        question: "According to the reading, what does Microsoft Secure Score measure?",
        options: [
          "The number of active alerts open in the Defender portal, weighted by their severity",
          "The organization's security posture, based on points awarded for implemented best-practice configurations",
          "The tenant's Purview Compliance Manager score for regulatory controls such as GDPR and ISO 27001",
          "The Defender Vulnerability Management exposure score for unpatched CVEs on enrolled endpoints",
        ],
        answer: 1,
        explanation: "Secure Score evaluates your M365 configuration against best practices and awards points for each recommendation implemented (like enabling MFA for admins): a numeric measure of security posture.",
      },
    },

    // ── Reading 2: Defender for Office 365 & Email Security ───────────────
    {
      type: "reading" as const,
      id: "m365-sec-r2",
      heading: "Defender for Office 365: Email Security Deep Dive",
      content: `## Email: The #1 Attack Vector

Phishing email is one of the most common ways attacks begin. Email security is therefore one of the most critical controls in any organization's security stack. Microsoft Defender for Office 365 (MDO) is Microsoft's answer: a set of email security capabilities built directly into Exchange Online (M365's email service).

---

## MDO Plan 1 vs Plan 2

MDO comes in two licensing tiers:

**Plan 1 (included in M365 Business Premium):**
- Anti-phishing policies (impersonation protection)
- Anti-spam and anti-malware filtering
- Safe Attachments (attachment sandboxing)
- Safe Links (URL rewriting)
- Spoof intelligence

**Plan 2 (enterprise add-on or included in M365 E5):**
Everything in Plan 1, plus:
- Attack Simulator: lets you run phishing simulation campaigns against your own users to measure awareness
- Threat Trackers: track emerging threats specific to your organization
- Campaign Views: see the full picture of phishing campaigns targeting your organization
- Automated Investigation and Response (AIR)

---

## Safe Attachments: Sandboxing Email Attachments

When a user receives an email with an attachment, Safe Attachments checks it by:

1. **Routing the attachment to a cloud sandbox**: an isolated virtual machine
2. **Opening and executing the file** in the sandbox environment
3. **Observing behavior**: does it try to phone home? Download additional malware? Modify system files?
4. **Making a verdict**: clean / blocked / replaced

This process takes a few seconds to minutes. During that time, the email is held in the "detonation" queue. If clean, it's delivered normally. If malicious, the message is quarantined; whether the user is told depends on the quarantine policy (by default, no).

*Key insight:* Traditional antivirus checks file signatures (known patterns). Safe Attachments checks behavior, it can detect brand-new "zero-day" malware that has never been seen before because it watches what the file actually does.

---

## Safe Links: Time-of-Click URL Protection

Phishing emails often include links to malicious websites. Safe Links protects users in two ways:

1. **URL rewriting at delivery time**: The original URL (https://malicious.site/harvest) is replaced with an MDO-wrapped URL (https://safelinks.protection.outlook.com/?url=https://malicious.site/harvest...). The original URL is now hidden inside the wrapper.

2. **Time-of-click checking**: When the user clicks the link, the wrapper URL resolves to MDO's servers. MDO re-checks the destination URL at that moment, because sometimes URLs are legitimate when the email arrives but switch to malicious content later (this is called a "delayed detonation" attack). If the URL is now malicious, the user sees a warning page instead of the malicious site.

*Key log event:* Safe Links clicks are recorded in Defender XDR's **UrlClickEvents** table (ActionType "ClickBlocked", "ClickAllowed", or "ClickBlockedByTenantPolicy") and as **TIUrlClickData** records in the unified audit log, critical for SOC investigation when a user reports they "clicked something suspicious."

---

## Anti-Phishing Policies: Impersonation Protection

MDO's anti-phishing policies specifically protect against:

**User impersonation**: mail whose display name or address imitates a protected user, e.g. "Dana Levi (CEO)" <dana.levi.ceo@outlook.com> instead of the real CEO's corp.com address. MDO compares display names and domains against your configured protected users list.

**Domain impersonation**: Protecting against typosquatted domains (corp-company.com, c0rp.com). MDO checks if the sender domain closely resembles your organization's domains.

**Spoof intelligence**: Legitimate emails often come from third-party services (payroll, marketing) on behalf of your domain. Spoof intelligence learns which external senders are legitimate and blocks impersonators.

---

## Email Quarantine

Emails that MDO determines are malicious or suspicious are placed in **quarantine** rather than delivered to the user's inbox. As a SOC analyst, you'll use quarantine to:
- Review quarantined emails to verify they're truly malicious
- Release false positives (legitimate emails incorrectly quarantined)
- Export message headers for forensic analysis
- Track who released what from quarantine (audit trail)

The quarantine is accessible at security.microsoft.com → Email & Collaboration → Review → Quarantine.`,
      checkpoint: {
        question: "According to the reading, which MDO feature detonates email attachments in an isolated cloud sandbox to catch zero-day malware by observing its behavior?",
        options: [
          "Safe Links",
          "Safe Attachments",
          "Spoof intelligence",
          "Email Quarantine",
        ],
        answer: 1,
        explanation: "Safe Attachments routes attachments to a cloud sandbox, executes them, and observes behavior: unlike traditional signature-based antivirus, it can catch brand-new malware it has never seen before.",
      },
    },

    // ── Question 2 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "m365-sec-q2",
      question:
        "On Monday, Defender for Office 365 delivered a mail whose only link pointed to a harmless page. On Wednesday the same link starts serving a credential-harvesting page, and a user clicks it. Which control can still stop that click, and where would you confirm whether it did?",
      options: [
        "Safe Attachments, which detonates the mail in a sandbox; confirm it in the quarantine view",
        "Safe Links time-of-click checking, which re-checks the destination when the user clicks; confirm it in the UrlClickEvents table (ActionType ClickBlocked)",
        "Spoof intelligence, which re-checks the sender domain on every click; confirm it in the sign-in logs",
        "The anti-malware scan at delivery, which re-runs on Wednesday; confirm it in the delivery report",
      ],
      answer: 1,
      explanation:
        "Only a check that runs at the moment of the click can catch a link that turned bad after delivery. Safe Links rewrites the URL at delivery, so the click goes through Microsoft first and the destination is re-checked then; the UrlClickEvents table in Defender XDR records the result (ClickBlocked, ClickAllowed or ClickBlockedByTenantPolicy). Safe Attachments sandboxes files, not links, and its verdict was reached before delivery. Spoof intelligence judges who sent the mail, not where a link leads, and the sign-in logs record authentication, not clicks. The anti-malware scan runs once at delivery; it does not run again on Wednesday.",
      xp: 30,
    },

    // ── Reading 3: M365 Audit Logs & SOC Monitoring ────────────────────────
    {
      type: "reading" as const,
      id: "m365-sec-r3",
      heading: "M365 Audit Logs & Key Operations to Monitor",
      content: `## The Unified Audit Log (UAL)

Microsoft 365 records security-relevant user and admin activities in the **Unified Audit Log (UAL)**, a single log stream that covers:

- Exchange Online (email): who sent, received, forwarded, deleted what
- SharePoint and OneDrive: file access, sharing, download
- Azure Active Directory / Entra ID: user creation, role assignments, sign-ins
- Microsoft Teams: chat messages, file sharing
- Microsoft Purview / Compliance: DLP policy matches, sensitivity label changes
- Admin activities: configuration changes, policy modifications

**Where to find it:** Microsoft Purview portal (purview.microsoft.com) → Audit → Audit search. Or via the Microsoft Graph API for programmatic access. You may still see the older compliance.microsoft.com address in documentation and older runbooks; it redirects.

**Retention:** Microsoft raised the defaults in late 2023. Audit records are now retained **180 days on E3/Business Premium-class licensing and 365 days on E5**, with add-on options extending to 10 years. Two things follow from this, and both matter more than memorizing the numbers.

First, **verify the retention in the tenant you are actually working in** rather than assuming. Licensing mix, add-ons, and per-user audit-retention policies all change the answer, and older tenants may still behave as they were configured under the previous 90-day default.

Second, retention sets a hard floor on what any investigation can ever recover. If an intrusion began seven months ago and your audit retention is 180 days, the earliest activity (initial access, the first sign-in from the attacker, the original consent grant) is simply gone, and no amount of investigative skill brings it back. This is why "what is our audit retention?" is a question to answer *before* an incident, not during one.

---

## Key M365 Operations SOC Analysts Monitor

**1. New-InboxRule: Email Forwarding Rules**
Operation name in the audit log: \`New-InboxRule\` or \`Set-InboxRule\`

This is one of the most critical signals for **Business Email Compromise (BEC)**. After compromising an email account, attackers create inbox rules to:
- Forward all incoming email to an external address (attacker-controlled)
- Delete forwarded emails so the victim doesn't notice
- Filter for emails containing "invoice," "payment," "wire transfer": the attacker only forwards financially relevant emails

An inbox forwarding rule to an external email domain (ProtonMail, Gmail) should be treated as a high-priority alert.

---

**2. Add member to role: Admin Role Assignment**
Operation name: \`Add member to role\`

If an attacker compromises a regular user account and then adds that account (or a backdoor account they created) to the Global Administrator role, they have full control of the entire tenant. This operation should generate an immediate alert.

---

**3. MailItemsAccessed: Mass Email Read**
Operation name: \`MailItemsAccessed\`

Records every time mail items are accessed by a client. Useful for detecting attacker reconnaissance, if a compromised account suddenly accesses thousands of emails in an hour (far more than a human could read), that's a red flag.

Note: MailItemsAccessed used to require E5 (Audit Premium). Since Microsoft's 2023 logging expansion it is part of Audit (Standard) and enabled by default for users with an Office 365 / Microsoft 365 E3 or E5 license: still, verify per tenant (mailbox auditing can be bypassed or disabled per mailbox).

---

**4. FileDownloaded: Bulk Data Download**
Operation name: \`FileDownloaded\`

Records SharePoint and OneDrive file downloads. A user downloading 500 files in 10 minutes is a data exfiltration indicator. Correlate with DLP alerts for sensitive files.

---

**5. Consent to application: OAuth App Consent**
Operation name: \`Consent to application\`

OAuth consent phishing is a sophisticated attack: the attacker sends a phishing email with a link to a legitimate-looking Microsoft app registration. When the victim clicks "Accept" to grant permissions, the attacker's malicious app gets access to the victim's email, contacts, and files, without needing the victim's password.

Alert on any OAuth app consent that grants high-permission scopes (Mail.Read, Files.ReadWrite.All, Mail.ReadWrite), especially from external applications and non-admin users.

---

**6. Set-Mailbox (ForwardingSmtpAddress): Server-Side Forwarding**
Mailbox-level forwarding (Set-Mailbox ForwardingSmtpAddress). A user sets it from Outlook on the web, an admin from PowerShell; either way it does not show in the user's inbox rules, and it silently copies mail to an external address. Check who ran it, and check the outbound spam policy: by default Microsoft 365 blocks automatic forwarding to outside addresses, so the record shows intent even when mail did not leave.

---

## M365 + Microsoft Sentinel Integration

Microsoft Sentinel's native Office 365 connector ingests audit log events automatically. Built-in analytics rules in Sentinel detect:
- Forwarding rules to external domains
- Mass file downloads
- Suspicious inbox rules (keyword filters like "invoice")
- Admin consent grants
- User account creation outside business hours

The Sentinel rule fires → creates an incident → analyst investigates → works the incident in the M365 Defender portal for remediation (disable account, remove forwarding rule, revoke app consent).`,
    },

    // ── Question 1 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "m365-sec-q1",
      question:
        "An attacker compromises a Finance Manager's M365 account. The first thing they do is create an inbox rule. What is the most likely purpose of this inbox rule in a Business Email Compromise (BEC) attack?",
      options: [
        "To set an out-of-office reply so colleagues delay contacting the victim",
        "To forward invoice and payment emails to an attacker-controlled address and delete the copies",
        "To add the attacker's bank details to the Finance Manager's signature on outgoing mail",
        "To label all external mail as safe so the gateway skips scanning it",
      ],
      answer: 1,
      explanation:
        "In BEC attacks, attackers create inbox forwarding rules for two purposes: (1) to silently monitor the victim's email for financial conversations involving invoices, wire transfers, or payment requests, and (2) to delete forwarded copies so the victim doesn't see extra copies of emails and doesn't notice the compromise. The 'DeleteMessage: true' parameter in New-InboxRule events is a major red flag. This gives attackers the information they need to send realistic impersonation emails at exactly the right moment in a financial transaction.",
      xp: 30,
    },

    // ── Question 3 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "m365-sec-q3",
      question:
        "A SOC analyst is investigating a suspected account compromise. Which M365 audit log operation would help them determine if the attacker read through thousands of emails to gather intelligence after the compromise?",
      options: [
        "New-InboxRule: shows the rules a mailbox uses to filter and forward its mail",
        "MailItemsAccessed: shows a client reaching mail, so an unusual volume stands out",
        "Set-Mailbox: shows forwarding set at the mailbox level, copying mail outside",
        "FileDownloaded: shows items pulled down from SharePoint and OneDrive",
      ],
      answer: 1,
      explanation:
        "MailItemsAccessed records every access to mail items, including by REST API clients (which attackers often use to programmatically read email). Normally, a human reads maybe 50-100 emails per day. If MailItemsAccessed shows thousands of emails accessed within an hour by an API client from an unusual IP address, that's a strong indicator that an attacker is programmatically dumping the mailbox for intelligence. Note that since Microsoft's 2023 logging expansion, MailItemsAccessed is part of Audit (Standard) and is on by default for users with an E3/E5 license, but verify it per tenant before relying on it. New-InboxRule and Set-Mailbox record how mail is redirected, not what was read, and FileDownloaded covers SharePoint and OneDrive files, not mail.",
      xp: 30,
    },

    // ── Log Analysis: M365 Inbox Rule Creation ─────────────────────────────
    {
      type: "log_analysis" as const,
      id: "m365-sec-la1",
      heading: "Analyze This M365 Audit Log: Suspicious Inbox Rule",
      context:
        "Your SIEM fired an alert: 'Inbox Forwarding Rule Created to External Domain'. The alert was triggered by a New-InboxRule operation in the Microsoft 365 Unified Audit Log. The record below is that audit entry as the SIEM ingested it (the audit log's own fields, under the collector's data.office365 prefix). The SIEM's geolocation enrichment places the client IP 203.0.113.45 in Moscow, Russia. Examine the event below to understand what happened.",
      event: {
        id: "evt-m365-001",
        ts: "2025-06-24T03:47:22Z",
        source: "o365" as const,
        event_type: "account_modify" as const,
        severity: "high" as const,
        user_email: "j.chen@corp.com",
        src_ip: "203.0.113.45",
        description:
          "New inbox rule created on this mailbox",
        mitre_technique: "T1114.003",
        vendor: "Microsoft 365 Unified Audit Log",
        raw: {
          "data.office365.CreationTime": "2025-06-24T03:47:22",
          "data.office365.Id": "3e7b1c84-52d9-4a6f-b0c3-9d41e8a27f65",
          "data.office365.Operation": "New-InboxRule",
          "data.office365.OrganizationId": "7a1d4c92-3b58-4e06-8f2a-c6d95e10b374",
          "data.office365.RecordType": "1",
          "data.office365.ResultStatus": "True",
          "data.office365.UserType": "0",
          "data.office365.Version": "1",
          "data.office365.Workload": "Exchange",
          "data.office365.ClientIP": "203.0.113.45",
          "data.office365.ObjectId": "corp.com/Users/j.chen\\Archive",
          "data.office365.UserId": "j.chen@corp.com",
          "data.office365.OrganizationName": "corp.com",
          "data.office365.Parameters[0].Name": "AlwaysDeleteOutlookRulesBlob",
          "data.office365.Parameters[0].Value": "False",
          "data.office365.Parameters[1].Name": "Force",
          "data.office365.Parameters[1].Value": "False",
          "data.office365.Parameters[2].Name": "Name",
          "data.office365.Parameters[2].Value": "Archive",
          "data.office365.Parameters[3].Name": "ForwardTo",
          "data.office365.Parameters[3].Value": "d.morrison1988@protonmail.com",
          "data.office365.Parameters[4].Name": "DeleteMessage",
          "data.office365.Parameters[4].Value": "True",
        },
      } as TelemetryEvent,
      questions: [
        {
          question:
            "This audit log shows a New-InboxRule was created by j.chen@corp.com. What two parameters make this rule particularly dangerous from a BEC perspective?",
          options: [
            "ForwardTo an outside ProtonMail address, and Force set to False",
            "ForwardTo an outside ProtonMail address, and DeleteMessage set to True",
            "DeleteMessage set to True, and the plain rule Name 'Archive'",
            "AlwaysDeleteOutlookRulesBlob set to False, and Force set to False",
          ],
          answer: 1,
          explanation:
            "The two most dangerous parameters are (1) ForwardTo: d.morrison1988@protonmail.com, a ProtonMail address (anonymous, external) suggests attacker control rather than legitimate business forwarding, and (2) DeleteMessage: True, the rule deletes the original email after forwarding, meaning the account owner won't see duplicates in their inbox and may not notice the compromise. Together, these create a silent interception of all incoming email. Force and AlwaysDeleteOutlookRulesBlob only hide warning messages, and here both are False, so neither adds risk. A bland Name such as 'Archive' helps a rule go unnoticed, but it moves no mail. The unusual IP and timing are additional suspicious indicators but are secondary to the rule parameters themselves.",
          xp: 40,
        },
        {
          question:
            "The source IP 203.0.113.45 is from Moscow, Russia. The user j.chen@corp.com is a Finance Manager who works in New York. What should the SOC analyst do FIRST?",
          options: [
            "Wait 24 hours and watch for a wire-transfer attempt before any containment",
            "Email j.chen at the corp.com address to ask whether they created the rule, and wait for a reply",
            "Disable the account, revoke sessions, remove the forwarding rule and start incident response",
            "Delete the forwarding rule only, leave the account enabled and close the alert as resolved",
          ],
          answer: 2,
          explanation:
            "This is a confirmed Business Email Compromise indicator requiring immediate response. The combination of: external login from Russia (impossible travel for a NYC employee), creation of a forwarding rule to a ProtonMail address with message deletion. This is the textbook BEC pattern. Immediate actions: (1) Disable the user account to lock out the attacker, (2) Revoke all active sessions (sign out all devices), (3) Remove the malicious inbox rule, (4) Reset the password, (5) Investigate what emails were forwarded. Emailing the compromised account risks alerting the attacker who is reading those emails. Waiting allows continued damage.",
          xp: 40,
        },
      ],
    },

    // ── Flag Task ─────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "m365-sec-flag1",
      prompt:
        "Examine the M365 audit log event above. An attacker set up email forwarding so that all of j.chen@corp.com's incoming email is secretly sent to the attacker. What is the external email address that mail is being forwarded to? (Enter the exact email address from the log)",
      answer: "d.morrison1988@protonmail.com",
      hint: "The rule parameters are listed as numbered pairs (data.office365.Parameters[N].Name and data.office365.Parameters[N].Value). Find the pair whose Name is 'ForwardTo' and read the matching Value (reveal more fields if the list is collapsed).",
      xp: 50,
    },

    // ── Question 4 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "m365-sec-q4",
      question:
        "What is 'OAuth consent phishing' in the context of Microsoft 365 attacks?",
      options: [
        "A phishing email that steals the victim's password through a fake OAuth login page",
        "Tricking a user into granting a malicious OAuth app permissions, so it reads M365 data without the password",
        "Intercepting OAuth tokens in transit with a man-in-the-middle attack",
        "Abusing an OAuth client secret that a developer leaked in a public repository",
      ],
      answer: 1,
      explanation:
        "OAuth consent phishing is particularly dangerous because it bypasses password theft entirely. The attacker registers a malicious application (legitimate-looking name like 'Microsoft Teams File Sync') in Azure AD, then sends a phishing link. When the victim clicks 'Accept' to grant app permissions, the app gains long-term API access to the victim's mailbox, files, and contacts, using the legitimate OAuth standard. The victim never enters their password. MFA does not prevent this attack. Detection requires monitoring 'Consent to application' operations in the audit log, especially for high-privilege scopes like Mail.ReadWrite or Files.ReadWrite.All.",
      xp: 30,
    },

    // ── Question 5 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "m365-sec-q5",
      question:
        "Microsoft Secure Score shows your organization at 35/100. Which of the following recommendations would be the HIGHEST security priority to implement first?",
      options: [
        "Enable the Microsoft Teams meeting lobby feature",
        "Require multi-factor authentication (MFA) for all administrator accounts",
        "Configure custom sensitivity labels for internal documents",
        "Enable the 'Do Not Forward' email option for all users",
      ],
      answer: 1,
      explanation:
        "Requiring MFA for administrator accounts is universally recognized as the single highest-impact security control. Administrator accounts have the power to modify security policies, create accounts, and access all data. A compromised admin account without MFA can lead to total tenant takeover. Microsoft's own research indicates that MFA blocks over 99.9% of automated credential-stuffing attacks. Secure Score heavily weights MFA for admins because the risk of unprotected admin accounts is so severe. Teams lobby features, sensitivity labels, and email options are all valuable but are lower priority than protecting the accounts with the most power.",
      xp: 30,
    },
  ],
};

// ─── Room 4: Entra ID (Azure AD) Security ────────────────────────────────────

const entraIdRoom = {
  id: "entra-id",
  title: "Entra ID (Azure AD) Security",
  description:
    "Master identity security monitoring with Microsoft Entra ID: understand Conditional Access, sign-in log analysis, Identity Protection, and common identity-based attack patterns.",
  difficulty: "intermediate" as const,
  category: "Identity",
  estimatedMinutes: 55,
  xp: 280,
  icon: "🆔",
  prerequisites: ["active-directory", "microsoft-365-security"],
  tasks: [
    // ── Reading 1: Entra ID Fundamentals ───────────────────────────────────
    {
      type: "reading" as const,
      id: "entra-r1",
      heading: "Entra ID Fundamentals: Cloud Identity vs On-Premises AD",
      content: `## What is Entra ID?

**Microsoft Entra ID** (formerly Azure Active Directory, Azure AD) is Microsoft's cloud-based identity and access management service. Think of it as the "cloud version" of the traditional Windows Active Directory that organizations have used for decades to manage who can log into what.

Every Microsoft 365 tenant has an Entra ID tenant behind it. When a user logs into Outlook on the web, Teams, SharePoint, or Azure: they're authenticating against Entra ID, not traditional on-premises Active Directory.

As of 2023, Microsoft rebranded "Azure Active Directory" to "Microsoft Entra ID." You'll see both names in documentation, security tools, and job descriptions. They refer to the same product.

---

## Entra ID vs On-Premises Active Directory: Key Differences

Understanding the differences helps you understand what threats apply to each environment:

| Feature | On-Premises Active Directory | Entra ID (Cloud) |
|---|---|---|
| **Primary protocol** | Kerberos + NTLM | SAML 2.0 / OpenID Connect (OIDC) / OAuth 2.0 |
| **Authentication flow** | Users authenticate to Domain Controllers | Users authenticate to Microsoft's cloud |
| **Attack surface** | Domain Controllers (DCSync, Pass-the-Hash, Kerberoasting) | Cloud endpoints (password spray, token theft, OAuth abuse) |
| **Management** | Group Policy (GPO), AD Users and Computers | Azure Portal, Microsoft Entra admin center |
| **Location** | Your own servers in your data center | Microsoft's global cloud infrastructure |
| **Join model** | Domain-joined machines | Microsoft Entra joined / Microsoft Entra hybrid joined / Microsoft Entra registered |

**Hybrid environments** (the most common real-world setup) use both: on-premises AD for legacy systems and Entra ID for cloud services. Azure AD Connect (now "Microsoft Entra Connect") synchronizes user accounts between the two systems.

---

## Key Entra ID Concepts

**Tenant**: Your organization's dedicated Entra ID instance. It has a unique ID (GUID) and a primary domain (e.g., corp.onmicrosoft.com or corp.com). Everything in your Entra ID (users, groups, apps, policies) belongs to your tenant.

**Application Registration**: When you build or configure an application to use Entra ID for authentication, you create an App Registration. This gives the app a client ID, and you configure what permissions it needs to access M365 APIs.

**Service Principal**: The "instance" of an App Registration in a specific tenant. When you grant an enterprise app access to your tenant, a Service Principal is created. Service principals are used by automation, scripts, and background services to authenticate without a human user.

**Managed Identity**: A special type of Service Principal used by Azure resources (VMs, Functions, Logic Apps). The Azure platform manages the credential automatically: no password to steal, no secret to rotate. This is the modern secure way for Azure services to authenticate.

---

## Authentication Methods in Entra ID

Users can authenticate to Entra ID using multiple methods, ranging from least secure to most secure:

**Password only**: Basic username + password. Vulnerable to phishing, credential stuffing, brute force. Should not be used alone for sensitive access.

**Password + SMS OTP**: Adds a one-time code sent via text message. Better than password alone, but SMS can be intercepted or SIM-swapped.

**Microsoft Authenticator App (TOTP or Push)**: A dedicated authentication app on the user's phone. TOTP (Time-based One-Time Password) generates a 6-digit code that changes every 30 seconds. Push sends a push notification: "Approve this sign-in?" The push method is vulnerable to MFA fatigue attacks (see threats section).

**FIDO2 Security Keys**: Physical hardware keys (YubiKey, Titan Key). The highest security, requires physical possession of the key and is fully phishing-resistant. Cannot be stolen via a remote attack.

**Windows Hello for Business**: Biometric authentication (fingerprint, face recognition) tied to the specific device. Phishing-resistant because authentication is device-bound.

**Passwordless Phone Sign-In**: Open the Authenticator app, tap your account, use fingerprint or PIN. No password ever entered = nothing to phish.

For SOC analysts, the authentication method matters when investigating an incident. A sign-in protected by FIDO2 is almost certainly legitimate (attacker would need the physical key). A sign-in with just a password is much easier to fake.`,
      checkpoint: {
        question: "According to the reading, which authentication method is described as fully phishing-resistant because it requires physical possession of a hardware key?",
        options: [
          "Password + SMS OTP",
          "Microsoft Authenticator App push notification",
          "FIDO2 Security Keys",
          "Password only",
        ],
        answer: 2,
        explanation: "FIDO2 Security Keys (like a YubiKey) require physical possession of the hardware key and are fully phishing-resistant: an attacker cannot remotely steal or replay them, unlike SMS codes or push notifications.",
      },
    },

    // ── Question 5 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "entra-q5",
      question:
        "In Entra ID's tenant model, what is a 'Service Principal'?",
      options: [
        "A break-glass emergency-access administrator account, excluded from Conditional Access, kept for use only if every other admin is locked out",
        "The instance of an application registration within a specific tenant, used by applications and automation to authenticate with Entra ID without a human user",
        "A built-in system account Microsoft provisions in every tenant that cannot be deleted, renamed, or have its permissions modified by an admin",
        "A Conditional Access policy component that allow-lists which registered applications are permitted to authenticate against the tenant",
      ],
      answer: 1,
      explanation:
        "A Service Principal is the 'local identity' of an application within a tenant. When you register an application in Entra ID (create an App Registration), it creates a Service Principal in your tenant representing that app. The Service Principal is what the application uses to authenticate. It has its own credentials (client secret or certificate) separate from any user. In a multi-tenant scenario, the same application registration can have Service Principals in multiple tenants. SOC relevance: attackers who compromise a Service Principal credential can make API calls as that application, bypassing per-user MFA and Conditional Access policies that apply to human users.",
      xp: 30,
    },
    // ── Reading 2: Conditional Access & Sign-in Logs ───────────────────────
    {
      type: "reading" as const,
      id: "entra-r2",
      heading: "Conditional Access Policies & Authentication Flow",
      content: `## What is Conditional Access?

Imagine your office building has a security checkpoint. A regular employee just shows their badge and walks in. But if someone arrives at 3 AM, or arrives from an unfamiliar country, or is trying to access the server room. They might need to show additional ID or get approval.

**Conditional Access (CA)** is Entra ID's equivalent: smart, context-aware authentication policies that decide how much proof of identity someone must provide based on the circumstances of their sign-in attempt.

Traditional access control says: "If you have a password, you're in." Conditional Access says: "If you have a password AND your device is compliant AND you're signing in from the US AND it's business hours → you're in. Otherwise → require MFA OR block the sign-in."

---

## Conditional Access: Conditions and Controls

A Conditional Access policy has two parts: **Conditions** (when it applies) and **Grant Controls** (what it requires).

**Conditions (triggers):**
- **User or group**: Apply to all users, specific users, or specific groups (e.g., all Finance users)
- **Application**: Apply when accessing specific apps (e.g., only when signing into Salesforce)
- **Location**: IP address ranges or named locations (e.g., corporate offices). Block sign-ins from high-risk countries.
- **Device platform**: Windows, iOS, Android, macOS
- **Device compliance**: Require Intune-managed and compliant devices
- **Sign-in risk**: Integration with Entra ID Protection. Apply stricter controls when risk is Medium or High
- **User risk**: If Entra ID Protection flags a user as a risky user

**Grant Controls (what to require):**
- **Require MFA**: force multi-factor authentication
- **Require compliant device**: require the device to be enrolled in Intune and meet security policies
- **Require Microsoft Entra hybrid joined device**: require the device to be joined to both on-prem AD and Entra ID
- **Block access**: deny access entirely (used for high-risk locations or non-compliant states)
- **Require terms of use**: force acknowledgment of acceptable use policy

**Session Controls:**
- Sign-in frequency (require re-authentication every X hours)
- Persistent browser session (allow/deny staying signed in)

---

## Real-World Conditional Access Policy Examples

**Policy 1: "Require MFA for all external sign-ins"**
- Condition: All users, all apps, location = NOT corporate IP ranges
- Grant: Require MFA

*Effect:* Employees in the office can sign in with password only (trusted network). Working from home or a coffee shop requires MFA.

**Policy 2: "Block legacy authentication"**
- Condition: All users, all apps, client apps = Exchange ActiveSync / Other clients (legacy)
- Grant: Block

*Effect:* Old email clients (Outlook 2010, some IMAP clients) that don't support MFA are blocked. This closes a huge attack surface. Attackers love legacy authentication because MFA can't be enforced on it.

**Policy 3: "Require compliant device for high-value data access"**
- Condition: Finance group, SharePoint + OneDrive apps
- Grant: Require compliant device

*Effect:* Finance users can only access financial data from company-managed, compliant devices. Personal phones or unmanaged laptops are blocked.

---

## Entra ID Sign-In Logs: What They Capture

The sign-in logs at Entra admin center → Monitoring → Sign-in logs are one of the most important data sources for SOC analysts investigating identity threats. Each sign-in record captures:

**Identity fields:**
- \`UserPrincipalName\`: who signed in (email@corp.com)
- \`UserId\`: GUID of the user
- \`AppDisplayName\`: what application they were signing into (Office 365, Azure Portal, Salesforce)
- \`ClientAppUsed\`: browser / Mobile App / Exchange ActiveSync / Other client

**Location and device fields:**
- \`IPAddress\`: source IP of the sign-in attempt
- \`Location\`: city, state, country derived from IP
- \`DeviceDetail\`: device ID, OS, browser

**Authentication fields:**
- \`AuthenticationRequirement\`: Single factor or Multi factor
- \`Status\`: Success or Failure
- \`Status\` error code (\`status.errorCode\`, shown as \`ResultType\` in Sentinel's SigninLogs table, where 0 means success): numeric code explaining failures

**Key error codes every SOC analyst must know:**
- **50126**: Invalid username or password (credential is wrong)
- **50076**: MFA required but not performed (Conditional Access kicked in)
- **50053**: Account is locked out (too many failed attempts triggered lockout)
- **50057**: Account is disabled
- **70044**: Session expired (token lifetime exceeded)
- **65001**: User hasn't consented to the application

**Risk fields (from Identity Protection):**
- \`RiskLevelAggregated\`: None / Low / Medium / High
- \`RiskState\`: atRisk / remediated / dismissed / confirmedSafe / confirmedCompromised`,
      checkpoint: {
        question: "According to the reading, which Entra ID sign-in error code indicates that MFA was required by Conditional Access but was not performed?",
        options: [
          "50126",
          "50076",
          "50053",
          "50057",
        ],
        answer: 1,
        explanation: "Error code 50076 means MFA was required but not performed: the sign-in was blocked pending the additional factor. 50126 is an invalid password, and 50053 is an account lockout.",
      },
    },

    // ── Question 2 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "entra-q2",
      question:
        "An Entra ID sign-in log shows error code 50126 (ResultType 50126 in Sentinel) for an account. What does this mean?",
      options: [
        "MFA was required but the user did not complete it",
        "The user's account has been disabled by an administrator",
        "The username or password is incorrect: authentication credentials failed",
        "The user's session has expired and they need to re-authenticate",
      ],
      answer: 2,
      explanation:
        "Error code 50126 in Azure AD / Entra ID means 'Invalid username or password, or invalid on-premises username or password.' This is the standard credential failure code. When you see many 50126 errors in sign-in logs targeting many different accounts from the same IP address, this is the signature pattern for a password spray attack. Important to distinguish: 50053 is account locked, 50076 is MFA required (this appears when a sign-in succeeds but Conditional Access demands MFA), 50057 is account disabled.",
      xp: 30,
    },

    // ── Question 4 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "entra-q4",
      question:
        "A Conditional Access policy is configured: Conditions = All users + All cloud apps + Location = Include any network or location, Exclude all trusted networks and locations. Grant control = 'Require MFA'. An employee tries to sign in from a hotel in Paris (not a corporate office). What happens?",
      options: [
        "The sign-in is blocked outright, because untrusted locations are denied access",
        "The sign-in succeeds with the password alone, because the policy applies only to administrators",
        "The user must complete MFA on top of the password; without it, access is denied",
        "Only legacy-auth clients are challenged; modern browsers sign in with the password alone",
      ],
      answer: 2,
      explanation:
        "With this Conditional Access policy, the hotel network is not one of the trusted networks and locations, so it is included by 'any network or location' and not excluded, and the policy applies. The grant control 'Require MFA' means access is granted only after the user proves their identity with a second factor. The sign-in flow: user enters username and password → Entra ID evaluates CA policies → location is untrusted → MFA is required → user gets an MFA prompt → if completed successfully, access is granted. If MFA is not completed (user lacks their phone, refuses), the sign-in is denied. The policy applies to ALL users, not just admins, and location conditions are time-independent.",
      xp: 30,
    },

    // ── Reading 3: Identity Protection, Attacks & Monitoring ──────────────
    {
      type: "reading" as const,
      id: "entra-r3",
      heading:
        "Entra ID Protection, PIM, and Identity Attack Patterns",
      content: `## Microsoft Entra ID Protection

**Entra ID Protection** (formerly Azure AD Identity Protection) is a risk-based identity security service. It uses machine learning and Microsoft's global threat intelligence to detect suspicious sign-in behavior and automatically apply remediation.

**Two kinds of risk:**
- **Sign-in risk** describes one sign-in (unfamiliar properties, anonymous IP, atypical travel). Risk levels: Low, Medium, High.
- **User risk** describes the account over time (leaked credentials, repeated risky activity).

**Risk-based Conditional Access:**
You act on both through Conditional Access policies that use the Sign-in risk or User risk condition (the older risk policies configured inside ID Protection itself retired in October 2026). A typical setup:
- **Sign-in risk Medium or High**: require MFA, which remediates the sign-in risk when it succeeds
- **User risk High**: Require risk remediation (a secure password change after MFA, or session revocation for passwordless users), because the credentials may be compromised
- **Block**: for organizations that prefer to stop risky access until IT investigates

**Common risk detections:**

*Sign-in risk:*
- **Atypical travel**: two sign-ins from places too far apart for the time between them (e.g., New York at 9:00 AM, London at 10:00 AM). Defender for Cloud Apps reports a similar detection called **Impossible travel**, which ID Protection also shows.
- **Unfamiliar sign-in properties**: Signing in from a new country, new device, or new IP range for the first time
- **Anonymous IP address**: Sign-in from Tor exit nodes or anonymizing VPN/proxy services
- **Malicious IP address**: Sign-in from an address with a bad reputation or a high rate of failed sign-ins
- **Password spray**: raised only once a sprayed password was validated against an account

*User risk:*
- **Leaked credentials**: the user's valid username and password found in a breach or on a paste site

---

## Privileged Identity Management (PIM)

**PIM** addresses one of the biggest security problems in organizations: **standing privilege**. Many organizations give admin accounts their elevated permissions permanently. If that account is compromised, the attacker immediately has admin access.

PIM implements **just-in-time (JIT) access**: privileged roles are not assigned permanently. Instead, eligible users must *activate* the role when they need it, for a limited time, with optional approval and MFA requirements.

**How it works:**
1. User is made "eligible" for Global Administrator (not assigned)
2. When they need to do admin work, they go to PIM and click "Activate"
3. They enter a justification ("Applying emergency patch to tenant security policy")
4. Optionally, their manager approves the request
5. The role is active for the duration the policy allows (8 hours by default, up to 24), then automatically expires
6. An audit log records exactly when, why, and what they did

**SOC monitoring for PIM:**
- Alert on PIM role activations outside business hours
- Alert on multiple PIM activations in a short window (attacker trying to quickly gather privileges)
- Alert on PIM role activation approvals being bypassed

---

## Key Identity Attack Patterns

**1. Password Spray (T1110.003)**
Attacker tries one common password across many accounts to avoid lockouts. In Azure AD context, attackers target the cloud authentication endpoint (/common/oauth2/token). Detectable in sign-in logs as many 50126 errors across different UserPrincipalNames from the same IP.

**2. MFA Fatigue (Push Bombing)**
Attacker already has the victim's username and password (from a breach or phishing). They repeatedly trigger MFA push notifications to the victim's phone. The victim, annoyed by constant notifications, eventually taps "Approve" to make them stop. Detection: many MFA push notifications within a short period, especially at odd hours.

**3. OAuth Consent Phishing (T1528: Steal Application Access Token)**
Described in detail in the M365 Security room. Specifically in Entra ID, look for consent events in the audit log with high-permission scopes.

**4. Token Theft (Pass-the-Token / T1550.001, Use Alternate Authentication Material: Application Access Token)**
Rather than stealing passwords, sophisticated attackers steal the OAuth access tokens that are issued after successful authentication. If they steal a valid token, they can make API calls as the victim without needing MFA (since MFA already happened when the token was issued). Detectable via unusual API calls from different IP addresses than the original sign-in.

**5. Impossible Travel (Indicator, not attack)**
When sign-in logs show authentication from two locations too far apart to travel between in the time elapsed. Strong indicator of account compromise, or legitimate VPN use (false positive).

A failed sign-in from a suspicious location does not close the case. Entra reports an unknown account with a different code (50034), so error 50126 means someone outside is trying a real username. Look for successful sign-ins by that account in other services, and reset the password as a precaution.

---

## Key Audit Log Operations in Entra ID

**User management events:**
- \`Add user\`: new user account created
- \`Delete user\`: account deleted
- \`Reset user password\`: password was reset (by admin or via self-service)
- \`Update user\`: account properties modified

**Role and privilege events:**
- \`Add member to role\`: user added to privileged role (Global Admin, Security Admin, etc.)
- \`Remove member from role\`: privileges revoked
- \`Add eligible member to role in PIM completed (permanent)\` or \`(timebound)\`: PIM eligibility granted
- \`Add member to role completed (PIM activation)\`: an eligible user activated the role

**Application events:**
- \`Add application\`: new app registration created
- \`Consent to application\`: user or admin consented to an app
- \`Update application\`: app permissions modified

**Policy events:**
- \`Update conditional access policy\`: Conditional Access was modified
- \`Add conditional access policy\`: new policy created
- \`Delete conditional access policy\`: policy removed (potential security reduction)`,
    },

    // ── Question 1 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "entra-q1",
      question:
        "What is the main security advantage of Microsoft Entra ID Privileged Identity Management (PIM)?",
      options: [
        "It encrypts every privileged account's password at rest with a hardware-backed key, so a compromise of the Entra ID database alone cannot recover the credential",
        "It replaces standing privilege with just-in-time access. Admin roles are only active for a limited time when explicitly needed, reducing the window of exposure",
        "It blocks admin sign-ins entirely outside a configured business-hours window, regardless of whether the role is currently activated or not",
        "It automatically enables MFA for every privileged account the moment it is created, without requiring a Conditional Access policy to enforce it",
      ],
      answer: 1,
      explanation:
        "PIM's key benefit is eliminating 'standing privilege': the dangerous situation where admin accounts have elevated permissions 24/7, meaning a compromise at any moment gives instant admin access. With PIM, even if an admin account is compromised, the attacker only gets whatever role the account currently has (which may be none, if PIM hasn't been activated). Admins activate their roles on-demand with justification and time limits. This dramatically reduces the attack surface. PIM also provides a complete audit trail of every privileged action.",
      xp: 30,
    },

    // ── Question 3 ────────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "entra-q3",
      question:
        "What is 'MFA Fatigue' (also called Push Bombing) and why does it work?",
      options: [
        "An attack where the attacker triggers repeated password-reset emails until the victim clicks the reset link to make them stop",
        "An attack where the attacker already has the victim's password and repeatedly sends MFA push notifications until the frustrated victim taps 'Approve'",
        "An attack where the attacker captures a valid MFA code in transit and resubmits that exact same code again before it expires",
        "An attack where the attacker social-engineers the mobile carrier into porting the victim's phone number onto a SIM card the attacker controls",
      ],
      answer: 1,
      explanation:
        "MFA Fatigue exploits human psychology, not technology. The attacker already knows the victim's username and password (perhaps from a data breach). They begin the login process repeatedly, triggering MFA push notifications to the victim's phone. The victim receives alerts saying 'Approve sign-in?', sometimes at 2 AM, many times in a row. Eventually, the victim taps Approve to stop the notifications, believing it may be a glitch. The attacker immediately has access. Microsoft has introduced 'number matching' in the Authenticator app to combat this: the user must type the number shown on screen, making accidental approvals harder. Conditional Access with 'block access if sign-in risk is high' can also prevent this.",
      xp: 30,
    },

    // ── Log Analysis: Entra ID Risky Sign-In ──────────────────────────────
    {
      type: "log_analysis" as const,
      id: "entra-la1",
      heading: "Analyze This Entra ID Sign-In Log: A Suspicious Failed Sign-In",
      context:
        "Your identity analytics raised this failed sign-in for ceo@corp.com because the same account had a routine, successful sign-in from New York, NY at 07:55 UTC, about 38 minutes before the event below. This is the failed sign-in record as the Microsoft 365 audit log keeps it. Examine the record and answer the investigation questions.",
      event: {
        id: "evt-entra-001",
        ts: "2025-06-24T08:33:17Z",
        source: "cloud_azure" as const,
        event_type: "auth_failure" as const,
        severity: "high" as const,
        user_email: "ceo@corp.com",
        src_ip: "198.51.100.88",
        description:
          "Failed sign-in for ceo@corp.com (UserLoginFailed, error 50126)",
        mitre_technique: "T1078",
        vendor: "Microsoft 365 Unified Audit Log",
        raw: {
          "data.office365.Operation": "UserLoginFailed",
          "data.office365.UserId": "ceo@corp.com",
          "data.office365.ActorIpAddress": "198.51.100.88",
          "data.office365.ClientIP": "198.51.100.88",
          "data.office365.CreationTime": "2025-06-24T08:33:17",
          "data.office365.RecordType": "15",
          "data.office365.LogonError": "InvalidUserNameOrPassword",
          "data.office365.ErrorNumber": "50126",
          "data.office365.Workload": "AzureActiveDirectory",
          "data.office365.AzureActiveDirectoryEventType": 1,
          "GeoLocation.country_name": "China",
          "GeoLocation.city_name": "Shanghai",
          "GeoLocation.latitude": 31.2304,
          "GeoLocation.longitude": 121.4737,
          "data.office365.ExtendedProperties": [
            { Name: "UserAgent", Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" },
            { Name: "RequestType", Value: "Login:login" },
            { Name: "ResultStatusDetail", Value: "InvalidUserNameOrPassword" },
          ],
          "rule.description": "UserLoginFailed operation detected",
          "rule.level": "5",
          "rule.groups": ["identity", "azuread"],
        },
      } as TelemetryEvent,
      questions: [
        {
          question:
            "Read this sign-in alongside the earlier one noted in the context. Which Entra ID Protection risk detection type do those two events, taken together, most directly indicate?",
          options: [
            "Leaked credentials: Microsoft matched this username and password to a known breach",
            "Anonymous IP: the source is a known Tor exit node or a public anonymizing proxy",
            "Impossible travel (Entra ID Protection's own version is Atypical travel): the gap between the two sign-ins rules out one person making both",
            "Malicious IP address: the source address has a bad reputation or a high rate of failed sign-ins",
          ],
          answer: 2,
          explanation:
            "The two events together are the tell: a routine New York sign-in at 07:55, then a Shanghai attempt 38 minutes later, is a distance no person could cover in that time, the definition of impossible travel, which usually means the second sign-in is a different person using the account. Leaked credentials would require a breach match, which nothing here shows. Anonymous IP would require evidence the source is a Tor or proxy node, which this record does not provide. Malicious IP address would require the address to show a bad reputation or a high failure rate, again not shown, so impossible travel is the only type the two events actually support.",
          xp: 40,
        },
        {
          question:
            "The ErrorNumber in this log is 50126. The sign-in FAILED. Does this mean the CEO's account is safe and no further investigation is needed?",
          options: [
            "Yes: a 50126 failure means the credential offered was wrong, so nothing about the account was exposed",
            "No: the attacker evidently has the CEO's username; check other services for matching successful logins and reset the password",
            "Yes: Entra ID blocks any source IP behind a failed sign-in tenant-wide after a single attempt",
            "No, but only because the CEO is high-value; a regular employee's single failed login from an unusual country is safe to close",
          ],
          answer: 1,
          explanation:
            "A failed login (50126 = invalid credentials) from China does NOT mean all is well. The attacker at minimum knows the CEO's username (email address). The failure could mean: (1) the attacker has an old password that recently changed, or (2) the attacker is spraying or guessing common passwords. (If they had the correct password and MFA stopped them, you would see 50074/50076 instead, 50126 specifically means the password itself was wrong.) Required actions: (1) Alert the CEO, (2) Verify the CEO has not traveled to China (confirm impossible travel), (3) Force password reset as a precaution, (4) Check if any OTHER services the CEO uses with the same credentials show successful logins, (5) Enable Conditional Access to block sign-ins from high-risk countries.",
          xp: 40,
        },
      ],
    },

    // ── Flag Task ─────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "entra-flag1",
      prompt:
        "This sign-in failed with ErrorNumber 50126 (invalid credentials). Per this room's reading, which five-digit Entra error code would instead have appeared if the password were correct but a Conditional Access MFA requirement blocked the sign-in? Enter the code.",
      answer: "50076",
      hint: "Reading the error-code distinction: 50126 is a wrong-credential failure, while a different 500xx code means the credential was accepted but MFA was then demanded. Enter that MFA-required code.",
      xp: 50,
    },

  ],
};

// ─── Export ───────────────────────────────────────────────────────────────────

const rooms = [
  detectionRulesTuningRoom,
  logSourcesIntegrationRoom,
  microsoft365SecurityRoom,
  entraIdRoom,
];

export default rooms;

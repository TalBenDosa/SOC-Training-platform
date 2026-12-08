/**
 * Learning Rooms — Batch 14 (Room 6)
 *
 * "SOAR and Security Automation"
 *
 * This room teaches what SOAR (Security Orchestration, Automation and
 * Response) is, how it differs from a SIEM, how playbooks and enrichment
 * automation work, how automated containment works and why a human
 * approval gate matters, how SOAR value is measured, and the real risks
 * of over-automation.
 */

import type { TelemetryEvent } from "@/lib/sim/types";

// ── Log analysis event 1: raw brute-force alert BEFORE enrichment ──────────
const bruteForceRawEvent: TelemetryEvent = {
  id: "evt-soar-la1-001",
  ts: "2024-10-03T02:14:07.000Z",
  source: "ad",
  vendor: "Windows Security",
  event_type: "auth_failure",
  severity: "high",
  hostname: "BKP-GW01.nexacorp.com",
  user_email: "svc-backup@nexacorp.com",
  src_ip: "203.0.113.47",
  description: "23 failed logon attempts against the svc-backup service account on the internet-facing backup gateway in six minutes, all from a single external IP",
  // Many passwords against ONE account = T1110.001 (Password Guessing).
  // T1110.003 (Spraying) is the inverse shape — one password across many
  // accounts — and would not produce 23 hits on a single TargetUserName.
  mitre_technique: "T1110.001",
  mitre_tactic: "Credential Access",
  raw: {
    "event.code": "4625",
    "winlog.event_data.TargetUserName": "svc-backup",
    "winlog.event_data.TargetDomainName": "NEXACORP",
    "winlog.event_data.Status": "0xC000006D",
    "winlog.event_data.SubStatus": "0xC000006A",
    "winlog.event_data.LogonType": "3",
    "winlog.event_data.IpAddress": "203.0.113.47",
    "winlog.event_data.WorkstationName": "-",
    "winlog.event_data.FailureReason": "%%2313",
  },
};

// ── Log analysis event 2: the SAME alert AFTER SOAR enrichment ─────────────
const bruteForceEnrichedEvent: TelemetryEvent = {
  id: "evt-soar-la2-001",
  ts: "2024-10-03T02:14:22.000Z",
  source: "soar",
  vendor: "Cortex XSOAR",
  event_type: "auth_failure",
  severity: "critical",
  hostname: "BKP-GW01.nexacorp.com",
  user_email: "svc-backup@nexacorp.com",
  src_ip: "203.0.113.47",
  description: "Playbook 'Brute Force - Auto Containment' auto-enriched the alert: source IP has no legitimate business reason to authenticate, is TOR-associated, and the target is a privileged service account",
  // Same incident as bruteForceRawEvent above — keep the technique identical.
  mitre_technique: "T1110.001",
  mitre_tactic: "Credential Access",
  raw: {
    "incident.id": "88213",
    "incident.name": "Brute Force - svc-backup",
    "incident.playbook": "Brute Force - Auto Containment v3",
    "incident.owner": "tier1-queue",
    "DBotScore.Indicator": "203.0.113.47",
    "DBotScore.Type": "ip",
    "DBotScore.Vendor": "VirusTotal",
    "DBotScore.Score": 3,
    "IP.Address": "203.0.113.47",
    "IP.PositiveDetections": 9,
    "IP.DetectionEngines": 89,
    "IP.Tags": ["tor-exit-node", "known-scanner"],
    "IP.Geo.Country": "Netherlands",
    "IP.Geo.Description": "Amsterdam",
    "Account.Username": "svc-backup",
    "Account.Type": "service_account",
    "incident.accountprivileged": "true",
    "incident.accountnormalsourceips": ["10.10.5.0/24"],
    "incident.assetowner": "Infrastructure - Backup Team",
    "incident.assetcriticality": "high",
    "incident.recommendedaction": "block_ip_and_disable_account",
    "incident.approvalrequired": "true",
    "incident.approvalstatus": "pending",
  },
};

// ── Analyst choice event: the over-automation trap ──────────────────────────
// The raw 4625 alone looks exactly like the svc-backup brute force above; the
// verdict has to come from the enrichment and change context in the scenario.
const overAutomationEvent: TelemetryEvent = {
  id: "evt-soar-ac1-001",
  ts: "2024-11-19T09:03:41.000Z",
  source: "ad",
  vendor: "Windows Security",
  event_type: "auth_failure",
  severity: "medium",
  hostname: "HD-API-01.nexacorp.com",
  user_email: "helpdesk-integration@nexacorp.com",
  src_ip: "203.0.113.201",
  description: "The latest of 23 failed logons against the helpdesk-integration account over 40 minutes, all from 203.0.113.201; the brute-force playbook recommends blocking the source IP",
  mitre_technique: "T1110",
  mitre_tactic: "Credential Access",
  raw: {
    "event.code": "4625",
    "winlog.event_data.TargetUserName": "helpdesk-integration",
    "winlog.event_data.TargetDomainName": "NEXACORP",
    "winlog.event_data.Status": "0xC000006D",
    "winlog.event_data.SubStatus": "0xC000006A",
    "winlog.event_data.LogonType": "3",
    "winlog.event_data.IpAddress": "203.0.113.201",
    "winlog.event_data.WorkstationName": "-",
    "winlog.event_data.FailureReason": "%%2313",
  },
};

// ── Room definition ──────────────────────────────────────────────────────
const soarRoom = {
  id: "soar-automation",
  title: "SOAR and Security Automation",
  description:
    "Learn how modern SOCs use SOAR (Security Orchestration, Automation and Response) to cut through alert volume, automating the repetitive parts of investigation and response so analysts can focus on judgment calls. You will learn what a playbook actually is, how enrichment automation works, how automated containment works and why a human approval gate is non-negotiable for high-impact actions, how to measure whether SOAR is actually helping, and, critically, the real-world risk of over-automation, where a well-intentioned playbook auto-blocks a legitimate business partner.",
  difficulty: "intermediate" as const,
  category: "SOC Operations",
  estimatedMinutes: 60,
  xp: 380,
  icon: "⚙️",
  prerequisites: ["siem-fundamentals", "alert-triage"],
  tasks: [
    // ── Reading 1: What is SOAR + the smoke detector / sprinkler analogy ──
    {
      type: "reading" as const,
      id: "soar-r1",
      heading: "What Is SOAR, and How Is It Different From a SIEM?",
      content:
        "SOAR stands for **Security Orchestration, Automation and Response**. It is a category of tooling that sits on top of your other security systems and does three related things: it **orchestrates** (pulls data from many different tools into one place and coordinates actions across them), it **automates** (executes repeatable steps without a human doing them by hand every time), and it **responds** (takes action (enriching an alert, opening a ticket, or even containing a threat) based on a predefined workflow called a playbook).\n\n" +
        "**The Smoke Detector and the Sprinkler**\n\n" +
        "The clearest way to understand the difference between a SIEM and a SOAR is a simple analogy: a **SIEM is the smoke detector**. It is constantly watching, collecting signals from every room in the building (every log source in your environment), correlating them, and the moment it detects smoke, it makes noise: it generates an alert. That is genuinely valuable and often life-saving, but a smoke detector does not put out the fire. It does not call anyone. It just screams and waits for a human to react.\n\n" +
        "A **SOAR is the automatic sprinkler system plus the phone call to the fire department**, wired directly into that smoke detector. The instant the detector goes off, the sprinkler system does not wait for a human to walk over and turn a valve: it activates immediately, based on rules that were configured in advance. At the same time, an automated system dials the fire department and gives them the address, so professional help is already on the way before a human resident has even grabbed their phone. The building still needs a human to eventually inspect the damage, decide if it's safe to re-enter, and file the incident report, but the automatic, immediate part of the response already happened without waiting on that human.\n\n" +
        "**Translating the Analogy Back to the SOC**\n\n" +
        "In SOC terms: the SIEM detects a brute-force attack against a privileged account (the smoke) and raises an alert (the noise). Without SOAR, a human analyst has to notice that alert in a queue, manually look up the source IP's reputation, manually check who owns the affected account, manually decide whether to block the IP, and manually open a ticket to document all of it, often ten to fifteen minutes of repetitive, mostly mechanical work, for every single alert. With SOAR, a **playbook** fires automatically the instant the SIEM alert lands: it looks up the IP reputation, checks the account owner, checks whether this source IP has ever been seen before, drafts a ticket, and (for actions with real consequences, like blocking traffic or disabling an account) pauses and asks a human to approve before pulling the trigger. The mechanical, repeatable 90% of the work happens in seconds. The judgment-requiring 10% still goes to a human.\n\n" +
        "**SOAR Does Not Replace the SIEM: It Extends It**\n\n" +
        "A common misconception is that SOAR is a fancier SIEM, or that buying a SOAR platform means you no longer need a SIEM. That is backwards. The SIEM is still the detection engine. It is still the thing that ingests logs, correlates events, and decides 'something worth looking at just happened.' SOAR is the layer that takes what the SIEM found and does something USEFUL and FAST with it, so analysts are not spending their entire shift on repetitive manual lookups and ticket-typing instead of actual investigation and decision-making.",
      codeExample:
        "SIEM vs SOAR, WHO DOES WHAT\n" +
        "===============================\n\n" +
        "SIEM (the smoke detector)\n" +
        "  - Collects logs from everywhere\n" +
        "  - Correlates events, applies detection rules\n" +
        "  - Raises an ALERT when something looks wrong\n" +
        "  - Does NOT take action on its own\n\n" +
        "SOAR (the sprinkler + the call to the fire dept.)\n" +
        "  - Watches for alerts coming out of the SIEM (and other tools)\n" +
        "  - Runs a PLAYBOOK: a predefined sequence of automated steps\n" +
        "  - ENRICHES the alert automatically (IP reputation, asset owner,\n" +
        "    user context, geo-location...)\n" +
        "  - Can take LOW-RISK actions immediately (open a ticket, tag an\n" +
        "    alert, notify a channel)\n" +
        "  - PAUSES for human approval before HIGH-RISK actions (block an\n" +
        "    IP, disable an account, isolate a host)\n\n" +
        "  Neither tool replaces the other. The SIEM decides WHAT is worth\n" +
        "  looking at. SOAR decides HOW FAST and HOW CONSISTENTLY you react\n" +
        "  to it.",
      checkpoint: {
        question: "A playbook pulls an alert out of the SIEM, queries VirusTotal and Active Directory, and writes both results into a ServiceNow ticket: three separate tools coordinated in one flow. Which part of SOAR's name describes that coordination across tools?",
        options: [
          "Orchestration, pulling data from many tools and coordinating actions across them",
          "Automation, executing a repeatable step without a human doing it by hand",
          "Response, taking action on the alert based on a predefined playbook",
          "Correlation, linking events from many log sources into a single alert",
        ],
        answer: 0,
        explanation: "The reading defines orchestration as pulling data from many different tools into one place and coordinating actions across them: exactly what connecting the SIEM, VirusTotal, AD and ServiceNow in one flow does. Automation is the related idea that the steps run without a human, but the stem asks about the coordination across tools. Response is taking action (enriching, ticketing, containing) per the playbook. Correlation is not part of SOAR's name at all. It is the SIEM's job of linking events into an alert.",
      },
    },

    // ── Question 1 ──────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "soar-q1",
      question:
        "Using the smoke detector / sprinkler analogy from this room, which statement correctly describes the relationship between a SIEM and a SOAR platform?",
      options: [
        "SOAR replaces the SIEM: the sprinkler does its own sensing, so log correlation is redundant once playbooks run",
        "SOAR extends the SIEM: the detector still does the detecting, and the sprinkler acts on the alert it raises",
        "SOAR is a second detector: a dashboard over the SIEM's alerts, with no means of taking action of its own",
        "The roles run the other way: the SIEM is the sprinkler that acts, and SOAR is the detector that raises alerts"
      ],
      answer: 1,
      explanation:
        "SIEM and SOAR play complementary, not competing, roles. The SIEM is the smoke detector: it ingests and correlates logs to decide something is worth looking at, so it is not replaced and the roles do not swap. SOAR is the sprinkler plus the call to the fire department: it takes what the SIEM found, enriches it, coordinates a workflow across multiple tools, and takes response actions, with approval gates for anything high-risk, so it is far more than a dashboard.",
      xp: 30,
    },

    // ── Reading 2: Playbooks, workflows, and enrichment automation ─────────
    {
      type: "reading" as const,
      id: "soar-r2",
      heading: "Playbooks, Workflows, and Enrichment Automation",
      content:
        "A **playbook** is a predefined, repeatable sequence of steps that a SOAR platform executes automatically when a specific type of alert arrives: the digital equivalent of a checklist a Tier 1 analyst would otherwise follow by hand. Playbooks are usually built visually, as a flowchart of steps and decision points, and they can call out to dozens of different tools through **integrations** (API connections to your firewall, EDR, ticketing system, threat intel feeds, identity provider, and more).\n\n" +
        "**What 'Enrichment' Actually Means**\n\n" +
        "Enrichment is the process of automatically gathering extra context about an alert so a human analyst does not have to go look it up manually, one tool at a time. When a raw alert arrives, it usually contains bare facts: an IP address, a username, a file hash, a hostname. Those facts are nearly meaningless on their own: an analyst's job is to figure out what they MEAN, and that requires context from other systems. A SOAR playbook automates exactly that lookup work:\n\n" +
        "**IP reputation lookup**: is this source IP known-malicious, a TOR exit node, a cloud provider IP, or an IP with no history at all? (Queried against threat intel feeds like VirusTotal, AbuseIPDB, or a commercial feed.)\n\n" +
        "**File hash reputation lookup**: has this exact file hash been seen before, and is it flagged as malware by other engines? (Queried against VirusTotal, internal EDR history, or a malware sandbox.)\n\n" +
        "**User/account lookup**: who is this user, what is their department and role, are they a privileged or service account, and where do they normally log in from? (Queried against Active Directory / Entra ID / the HR system.) A service account is one that software, not a person, signs in with from a stored credential, so failed logons against it cannot be a mistyped password, and these accounts often hold broad standing privileges that make a compromise costly.\n\n" +
        "**Geo-IP lookup**: what country and city does this IP resolve to, and does that match where this user is expected to be?\n\n" +
        "**Asset owner lookup**: which team owns the affected server or workstation, and how critical is it? (Queried against a CMDB, configuration management database, or asset inventory.)\n\n" +
        "Each of these lookups might take a human analyst two to five minutes of clicking through separate consoles. A playbook does all of them in parallel, in seconds, and drops the results directly into the alert, so by the time a human even opens the ticket, the boring lookup work is already done and the analyst can go straight to the judgment call: is this actually bad?\n\n" +
        "**A Worked Example, Phishing Report Playbook**\n\n" +
        "A very common, high-value playbook is triggered every time an employee uses the 'Report Phishing' button in their email client. The playbook automatically: extracts the sender address, URLs, and attachment hashes from the reported email; checks the sender domain's reputation and age; detonates any attachment in an automated sandbox to see what it actually does when opened; checks whether the same email was sent to any OTHER employees (so one report can trigger a search-and-quarantine across the whole mailbox environment); and finally opens a ticket summarizing all of that, ready for a human analyst to make the final call on whether to quarantine, block the sender domain, and notify affected users. What used to be twenty minutes of manual work across four different tools becomes a two-minute human review of an already-assembled case file.",
      codeExample:
        "ENRICHMENT PLAYBOOK: WHAT GETS AUTO-LOOKED-UP\n" +
        "==================================================\n" +
        "  Raw alert arrives:  src_ip=203.0.113.47, user=svc-backup\n\n" +
        "  Playbook runs IN PARALLEL:\n" +
        "    -> IP reputation lookup      (VirusTotal / AbuseIPDB)\n" +
        "    -> Geo-IP lookup             (country / city / ASN)\n" +
        "    -> User/account lookup       (AD: role, privilege, normal IPs)\n" +
        "    -> Asset owner lookup        (CMDB: which team owns this host)\n" +
        "    -> Historical lookup         (has this IP been seen here before?)\n\n" +
        "  Result: an alert that arrived with 2 bare fields now arrives with\n" +
        "  a full context package attached, in seconds, not minutes of\n" +
        "  manual clicking across five different consoles.",
    },

    // ── Question 2 ──────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "soar-q2",
      question:
        "A SOAR playbook automatically looks up an IP address's reputation, resolves its geo-location, and identifies which team owns the affected server, all within seconds of an alert arriving. What is this category of automation called?",
      options: [
        "Automated containment",
        "Case management",
        "Enrichment",
        "Auto-triage"
      ],
      answer: 2,
      explanation:
        "This is enrichment: automatically gathering additional context (IP reputation, geo-IP, asset ownership, user role, etc.) about an alert so a human analyst does not have to manually look each piece up across separate tools. Enrichment is low-risk because it only gathers information. It does not change anything in the environment, which is why it is safe to fully automate without an approval gate.",
      xp: 30,
    },

    // ── Ordering: phishing-report playbook ────────────────────────────────
    {
      type: "ordering" as const,
      id: "soar-o1",
      heading: "Order the Steps of a Phishing-Report Playbook",
      instructions:
        "An employee clicks the 'Report Phishing' button in their email client, which triggers a SOAR playbook. Arrange the playbook's steps in the order they actually execute, from the trigger to the final human decision point.",
      items: [
        {
          id: "trigger",
          text: "Employee clicks 'Report Phishing' in their email client, which sends the reported email to the SOAR platform as a new case",
        },
        {
          id: "extract",
          text: "The playbook automatically extracts the sender address, embedded URLs, and any attachment file hashes from the reported email",
        },
        {
          id: "enrich",
          text: "Using the extracted indicators, the playbook runs its lookups in parallel: sender-domain reputation and age, sandbox detonation of any attachment, and a search for the same email in other mailboxes",
        },
        {
          id: "ticket",
          text: "The playbook opens a ticket summarizing all findings, with a recommended action (quarantine sender-wide, notify affected users) awaiting human review",
        },
        {
          id: "human_decision",
          text: "A human analyst reviews the assembled case and approves or adjusts the final response action",
        },
      ],
      correct_order: ["trigger", "extract", "enrich", "ticket", "human_decision"],
      explanation:
        "The playbook starts from the employee's report and mechanically extracts the raw indicators (sender, URLs, hashes). Every later lookup needs them. It then runs its enrichment lookups in parallel, as the reading describes: reputation and domain age, sandbox detonation, and the search for the same email elsewhere to find the true blast radius. Only THEN does it assemble everything into a ticket for a human to make the final, judgment-requiring call on quarantine and notification. This mirrors the general SOAR principle: automate the mechanical gathering, gate the disruptive decision behind a human.",
      xp: 40,
    },

    // ── Reading 3: Automated containment + the human approval gate ─────────
    {
      type: "reading" as const,
      id: "soar-r3",
      heading: "Automated Containment, and Why the Human Approval Gate Matters",
      content:
        "Enrichment is low-risk: looking up information does not change anything in your environment, so it is safe to fully automate. **Containment** is a different category entirely, because containment actions actively change something, and if the playbook's judgment is wrong, the automation itself becomes the incident.\n\n" +
        "**Common Automated Containment Actions**\n\n" +
        "**Isolate a host**: the EDR agent puts the endpoint into network quarantine, cutting it off from the rest of the network (except a channel back to the security tooling) while still leaving it running for forensic collection.\n\n" +
        "**Disable a user account**: the identity provider (AD, Entra ID, Okta) flips the account to disabled, blocking new sign-ins; sessions and tokens already issued stay valid until they expire or are revoked, which is why the separate revoke action below matters.\n\n" +
        "**Block an IP address**: the firewall or WAF adds a deny rule for a specific source IP, stopping further traffic from that address.\n\n" +
        "**Revoke active sessions / tokens**: force a re-authentication, invalidating any session an attacker may have already stolen.\n\n" +
        "**Why a Human Approval Gate Matters**\n\n" +
        "All four of those actions can be triggered by a playbook in under a second. The question a mature SOC has to answer is: should they be? The honest answer is: **it depends entirely on the confidence level and the blast radius of being wrong.**\n\n" +
        "For a clearly malicious, high-confidence indicator (say, a file hash that a threat intel feed rates as 100% malicious with zero legitimate use anywhere), fully automatic containment with no human in the loop is often the right call, because the cost of a false positive is near zero (you can't accidentally quarantine legitimate traffic to a hash that has never once been seen in benign software) and the cost of NOT acting fast is high (malware spreading).\n\n" +
        "For anything involving a judgment call, is this IP actually malicious or is it a business partner having a bad day; is this account actually compromised or did the user just forget their password fifteen times, a mature playbook is built with an **approval gate**: the playbook does all the enrichment, drafts the recommended action, and then STOPS and waits for a human analyst (or, for higher-impact actions, a Tier 2/manager) to click 'approve' before the action actually fires. This is sometimes called a **human-in-the-loop** step, as opposed to a **fully autonomous** step.\n\n" +
        "**Where You Draw the Line Is a Real Decision, Not a Default**\n\n" +
        "A common, sensible pattern many SOCs use: fully automate actions that are reversible and low blast-radius (open a ticket, tag an alert, notify a Slack channel, add an indicator to a watchlist). Automate WITH an approval gate for actions that are disruptive but recoverable (isolate a workstation, disable a low-privilege account), and require MANDATORY human approval, every time, no exceptions, for actions that are hard to reverse quickly or affect shared/critical infrastructure (disable a domain controller service account, block an IP that might be a shared corporate gateway, isolate a production server). The approval gate is not a sign that automation failed. It is the deliberate design choice that keeps automation safe enough to trust with real authority.",
      codeExample:
        "CONTAINMENT AUTOMATION: RISK TIER = HOW MUCH HUMAN IN THE LOOP\n" +
        "===================================================================\n" +
        "  TIER 1 -- Fully automatic, no approval needed\n" +
        "    e.g. open a ticket, tag the alert, add IOC to a watchlist\n" +
        "    (reversible, zero blast radius if wrong)\n\n" +
        "  TIER 2 -- Automatic ACTION + human APPROVAL GATE\n" +
        "    e.g. isolate a workstation, disable a low-privilege account\n" +
        "    (disruptive but recoverable -- a human clicks 'approve' first)\n\n" +
        "  TIER 3 -- MANDATORY human approval, every single time\n" +
        "    e.g. block traffic on a shared gateway IP, disable a service\n" +
        "    account used by production infrastructure, isolate a\n" +
        "    domain controller\n" +
        "    (hard to reverse quickly / high blast radius if the call is\n" +
        "    wrong -- automation drafts the recommendation, a human decides)",
      checkpoint: {
        question: "An attacker has stolen a user's live session token and is using it from their own machine. The playbook has already disabled the account. Which additional action actually cuts off the session the attacker is using right now?",
        options: [
          "Revoke active sessions / tokens",
          "Isolate the user's host",
          "Require MFA at the next sign-in",
          "Block the user's usual IP address",
        ],
        answer: 0,
        explanation: "Disabling blocks new sign-ins, but tokens already issued stay valid until they expire or are revoked, so the stolen session keeps working until you revoke it, which forces re-authentication. Isolating the user's host does nothing to a token being replayed from the attacker's own machine. Requiring MFA at the next sign-in only affects future sign-ins; a stolen token has already passed authentication. Blocking the user's usual IP blocks the victim, not the attacker, who is connecting from elsewhere.",
      },
    },

    // ── Question 3 ──────────────────────────────────────────────────────
    {
      type: "question" as const,
      id: "soar-q3",
      question:
        "Why do mature SOC teams typically insist on a human approval gate before a playbook auto-blocks an IP address or disables a user account, even though the technology is capable of doing it instantly with no human involved?",
      options: [
        "Because most SOAR products can only execute containment through a manual console click, so the approval gate reflects a platform limitation rather than a design choice",
        "Because containment changes the live environment, and if the confidence behind it is wrong the automation itself can cause an outage: the gate limits the blast radius of a bad decision",
        "Because PCI-DSS, HIPAA and SOC 2 each require a human-assigned ticket before any automated security action, so unattended containment is a compliance violation",
        "Because an analyst reviewing the alert reaches a containment decision faster than a playbook can, so the gate shortens time-to-contain rather than lengthening it"
      ],
      answer: 1,
      explanation:
        "The approval gate exists because containment actions are not reversible-and-harmless the way enrichment lookups are: they actively change something (blocking traffic, disabling a login). No detection or reputation signal is ever 100% certain, so a playbook that fires disruptive actions with no human check will eventually act on a false positive, and at that point the automation itself becomes an incident (e.g., blocking a legitimate business partner's IP). The gate keeps the speed of automation while bounding the cost of being wrong.",
      xp: 30,
    },

    // ── Matching: SOAR action ↔ what it does ─────────────────────────────
    {
      type: "matching" as const,
      id: "soar-m1",
      heading: "Match Each SOAR Action to What It Actually Does",
      instructions:
        "SOAR playbooks combine many different kinds of actions. Match each action on the left to the correct description of what it does on the right.",
      pairs: [
        {
          id: "enrich",
          left: "IP/hash/user reputation enrichment",
          right: "Automatically queries threat intel feeds, AD, and asset inventories to attach context to a bare alert: a read-only lookup with no risk of changing anything",
        },
        {
          id: "isolate",
          left: "Host isolation",
          right: "The EDR agent cuts the endpoint off from the network (except a channel back to security tooling) while leaving it running for forensic collection",
        },
        {
          id: "disable",
          left: "Disable user account",
          right: "The identity provider refuses new sign-ins for that identity. Sessions already issued need a separate revoke",
        },
        {
          id: "block",
          left: "Block IP address",
          right: "The firewall or WAF adds a rule that stops further traffic from one specific source",
        },
        {
          id: "approval_gate",
          left: "Human approval gate",
          right: "The playbook drafts a recommended high-impact action, then stops and waits for an analyst to say yes before anything executes",
        },
        {
          id: "case_mgmt",
          left: "Case management / ticketing integration",
          right: "Every playbook run leaves an auditable history of each step, its results, and the people who signed off",
        },
      ],
      explanation:
        "SOAR combines information-gathering actions (enrichment, which is safe to fully automate) with state-changing actions (isolate, disable, block, which carry real operational risk if wrong), and ties an approval gate to the risky ones. Case management ensures every one of these actions leaves an auditable trail, which matters both for post-incident review and for compliance.",
      xp: 40,
    },

    // ── Log analysis 1: raw vs enriched brute-force ─────────────────────
    {
      type: "log_analysis" as const,
      id: "soar-la1",
      heading: "Before Enrichment, Reading a Raw Brute-Force Alert",
      context:
        "It is 02:14 AM. A Windows Security alert has fired: 23 failed logon attempts against a service account, all from a single external IP, in six minutes. This is the RAW alert, exactly as the SIEM generated it, before any SOAR playbook has touched it. Read it and answer the questions using only what is actually present in this raw event.",
      event: bruteForceRawEvent,
      questions: [
        {
          question:
            "Looking only at this raw alert, which piece of context that a human analyst would normally need is NOT yet present, and would require manual lookup (or automated enrichment) to answer?",
          options: [
            "Why the logons failed, nothing in the raw event says whether the password was wrong or the account was locked",
            "Whether 203.0.113.47 has a malicious reputation, and whether it has ever contacted this environment before",
            "How the logons were attempted: the raw event does not show whether they were network or interactive logons",
            "Which domain the targeted account belongs to: the raw event names the user but not the user's domain"
          ],
          answer: 1,
          explanation:
            "The raw event gives you the mechanical facts: TargetUserName and TargetDomainName (svc-backup in NEXACORP), the source IpAddress, LogonType 3 (network) and SubStatus 0xC000006A (wrong password), but nothing about WHO or WHAT the source IP actually is. Is it a known-malicious TOR node, a cloud scanner, or a legitimate partner's gateway? That needs an external reputation and history lookup: exactly the step a SOAR enrichment playbook automates, and the gap the enriched version of this alert fills in. Each distractor names something that IS in the raw block: SubStatus explains the failure, LogonType shows the logon kind, and TargetDomainName names the domain.",
          xp: 35,
        },
        {
          question:
            "The target account is svc-backup: a service account, not a named human. Why does that fact alone raise the priority of this alert?",
          options: [
            "Service accounts are exempt from lockout, so an attacker can keep guessing against one with no limit at all",
            "No human types a service account's password, so “user mistyped it” is off the table, and its rights are broad",
            "Service accounts are excluded from MFA, so each wrong-password failure means MFA was already bypassed",
            "Service logons are only ever recorded as 4624, so a service account appearing in a 4625 is abnormal in itself"
          ],
          answer: 1,
          explanation:
            "Service accounts are high-value targets because they often carry broad, standing privileges, and nobody is supposed to type their password by hand. They authenticate from stored credentials in an automated process. Repeated failures against one lose the easy “the user fat-fingered it” explanation a human account has, which is the context that raises priority. “Exempt from lockout” is a misconception: lockout policy applies to service accounts too (which is exactly why locking one out can break production). “Excluded from MFA … MFA was bypassed” confuses two things: a wrong-password failure means the attempt never got past the password at all. “Only ever recorded as 4624” is false: failed logons by any account, service or human, produce 4625.",
          xp: 35,
        },
      ],
    },

    // ── Log analysis 2: the enriched version ─────────────────────────────
    {
      type: "log_analysis" as const,
      id: "soar-la2",
      heading: "After Enrichment: The Same Alert, 15 Seconds Later",
      context:
        "This is the exact same brute-force attempt from the previous event, but now a SOAR playbook ('Brute Force - Auto Containment v3') has automatically enriched it. Compare what is now present versus the raw version, and notice that the playbook has recommended an action but has NOT yet executed it.",
      event: bruteForceEnrichedEvent,
      questions: [
        {
          question:
            "Based on the enrichment fields now present, does this alert look MORE or LESS likely to be a genuine attack compared to the raw version, and which specific enriched field is most responsible for that shift?",
          options: [
            "Less likely: the Amsterdam geolocation points to a European data center of the kind backup vendors often use",
            "More likely: the IP is tagged as a TOR exit node, and svc-backup normally authenticates only from 10.10.5.0/24",
            "More likely: the Netherlands geolocation on its own shows the attempts came from outside the company",
            "About the same: 9/89 means most engines rate the IP clean, so the reputation lookup adds very little"
          ],
          answer: 1,
          explanation:
            "The enrichment turns two bare facts (an IP and a username) into a case: the IP is tagged as a TOR exit node with a malicious verdict from several engines, AND the user-context lookup shows this service account normally authenticates only from an internal subnet (10.10.5.0/24), never from an external TOR node. “A European data center backup vendors use” invents a benign story the user-context field contradicts. “The Netherlands geolocation on its own” reaches the right direction for the wrong reason: the IP being external was already visible in the raw alert; country alone proves little. “9/89 means most engines rate it clean” misreads reputation scores: nine independent malicious verdicts plus TOR tags is a strong signal, since most engines simply have no opinion on a given IP.",
          xp: 35,
        },
        {
          question:
            "The playbook set 'incident.approvalrequired' to true and 'incident.approvalstatus' to 'pending', rather than immediately executing 'block_ip_and_disable_account'. Why is this the correct design, even though the enrichment strongly supports a malicious verdict?",
          options: [
            "It is a design flaw: with a TOR source and a malicious score, the block and disable should fire automatically",
            "Disabling a privileged backup account could break production if wrong, so even strong evidence goes to a human",
            "XSOAR licenses cap automated actions per day, so playbooks queue high-impact steps behind an approval",
            "The gate only gathers more evidence; the playbook approves itself once a second matching alert arrives"
          ],
          answer: 1,
          explanation:
            "This is the approval-gate principle from the reading: disabling a service account that production backup infrastructure depends on sits in the mandatory-human-approval band: disruptive if wrong and not instantly reversible without operational impact. Even with strong enrichment, the playbook correctly drafts the action and routes it to a human. “A design flaw … should fire automatically” ignores blast radius: the evidence is strong for the IP block, but the bundled account disable could take down backups. “Licenses cap automated actions” invents a product limit; the reading presents the gate as a deliberate design choice. “Approves itself once a second alert arrives” misdescribes the gate: it waits for a human decision, not for more automation.",
          xp: 35,
        },
      ],
    },

    // ── Reading 4: Case management, tier-1 auto-triage, measuring value, over-automation risk ──
    {
      type: "reading" as const,
      id: "soar-r4",
      heading: "Case Management, Auto-Triage, Measuring Value, and the Danger of Over-Automation",
      content:
        "**Case Management and Ticketing Integration**\n\n" +
        "A SOAR platform is also, functionally, a case management system. Every playbook run typically creates or updates a **case** (sometimes called an incident record) inside the SOAR platform itself, and, through an integration, a matching ticket in whatever ticketing tool the organization already uses (ServiceNow, Jira, PagerDuty, etc.). This matters because it gives every alert a single, auditable timeline: what fired, what the enrichment found, what action was recommended, who approved or rejected it, and when it was closed. Without this, investigation notes live scattered across analysts' heads, email threads, and sticky notes, which becomes a real liability during an audit or a post-incident review.\n\n" +
        "**Auto-Triage of Tier-1 Alerts**\n\n" +
        "One of the highest-value uses of SOAR is auto-triage: automatically sorting the flood of incoming Tier-1 alerts into buckets BEFORE a human ever looks at them, based on enrichment results. A playbook might automatically close an alert as a confirmed benign true positive if the enrichment finds strong, well-documented benign indicators (e.g., the source IP is a known, allow-listed vulnerability scanner that runs on this exact schedule every week: the rule correctly saw a real scan, and the approved schedule is what makes it authorized, so it is not a false positive), while still logging that closure, with the justification it relied on, for later audit. It might automatically escalate straight to Tier 2 if enrichment finds strong malicious indicators on a high-criticality asset. And for everything in between, the genuinely ambiguous cases, it routes to a human Tier-1 queue with the enrichment already attached. The goal is not to remove humans from triage; it is to make sure human attention is spent on the alerts that actually need human judgment, instead of being spread evenly across alerts that mostly don't.\n\n" +
        "**Measuring SOAR Value**\n\n" +
        "A SOC that adopts SOAR should be able to point to concrete numbers, not just a vague sense that things feel faster. The two most common and meaningful metrics are:\n\n" +
        "**MTTR (Mean Time To Respond/Resolve)**: the average time from when an alert fires to when the appropriate response action is complete. If enrichment and initial containment that used to take an analyst fifteen minutes of manual work now happens in under sixty seconds automatically, MTTR for that alert category drops dramatically, often the single most visible, most reportable SOAR win.\n\n" +
        "**Analyst time saved / alerts auto-handled**: how many alerts per week are now closed, escalated, or enriched without requiring a human to manually perform each lookup step? This is usually expressed as hours of analyst time reclaimed per week, and it is the number that justifies the tool's cost to leadership, freeing analysts to spend that reclaimed time on genuine investigation, threat hunting, and the ambiguous cases that actually need a human brain.\n\n" +
        "**The Real Risk: Over-Automation**\n\n" +
        "Every one of these benefits comes with a matching risk, and it is the single most important caution in this entire room: **a playbook is only as good as the confidence of the enrichment feeding it, and confidence is never 100%.** A playbook that auto-blocks any IP with more than 20 failed logins in ten minutes sounds reasonable, until that exact pattern shows up from a legitimate SaaS integration partner whose credentials just got rotated and whose connector hasn't been updated yet. If that IP gets auto-blocked with no human approval gate, you have just broken a real business integration, potentially causing an outage, based entirely on a rule that could not tell the difference between an attacker guessing passwords and a broken but legitimate service losing its credential. The verdict on a case like that is a benign true positive with a harmless cause: the logons really failed and the rule counted them correctly. A false positive would mean the rule fired on something that never happened. This is exactly why the approval-gate design from the previous reading is not optional caution. It is the difference between a SOAR platform that makes your SOC faster and one that occasionally becomes its own incident.",
      codeExample:
        "SOAR VALUE METRICS: WHAT LEADERSHIP ACTUALLY WANTS TO SEE\n" +
        "==============================================================\n" +
        "  MTTR (Mean Time To Respond)\n" +
        "    BEFORE SOAR:  ~15 min/alert (manual lookups + manual action)\n" +
        "    AFTER SOAR:   <60 sec for enrichment; approval-gated action\n" +
        "                   typically resolved within minutes of analyst review\n\n" +
        "  Analyst time saved\n" +
        "    e.g. \"420 alerts/week auto-enriched, 180 auto-closed as\n" +
        "         confirmed benign, ~35 analyst-hours/week reclaimed\n" +
        "         for actual investigation and threat hunting\"\n\n" +
        "  OVER-AUTOMATION RISK -- the other side of the coin\n" +
        "    A rule that is 95% accurate still auto-fires on the 5% wrong\n" +
        "    case if there is no approval gate. When that 5% is a real\n" +
        "    business partner's IP, YOUR automation just caused an outage.\n" +
        "    Fast + wrong, at scale, is worse than slow + right.",
    },

    // ── Analyst choice: the over-automation trap ─────────────────────────
    {
      type: "analyst_choice" as const,
      id: "soar-ac1",
      heading: "Verdict: Should the Playbook Auto-Block This IP?",
      scenario:
        "The 'Brute Force - Auto Containment v3' playbook flags 23 failed logons against the shared helpdesk-integration account over 40 minutes, all from 203.0.113.201 at a steady interval of roughly 100 seconds, and recommends an automatic IP block. The rule behind the playbook counts failed logons against one account from one source; it says nothing about intent. Its enrichment panel shows: VirusTotal 0/89 malicious, no tags; asset inventory, 203.0.113.201 is registered to TicketHarbor's outbound integration servers (vendor integration ticket VEND-2291); user context, helpdesk-integration is used only by the TicketHarbor connector. The change calendar lists CHG-30117: helpdesk-integration password rotated by IT today at 08:20. Review the raw event alongside this context and decide: is this an attack the playbook should be allowed to contain, or something else?",
      event: overAutomationEvent,
      correct_verdict: "benign_true_positive" as const,
      explanation:
        "This is a benign true positive, and it is the exact over-automation trap this room warns about: the brute-force detection fired correctly on 23 real failed logons, but their cause is legitimate, a documented integration still holding its old password after a ticketed rotation. The enrichment itself, if actually read rather than rubber-stamped, tells the real story: the IP reputation score is 0/89 malicious with no threat tags at all, nothing here looks like attacker infrastructure. The asset inventory places 203.0.113.201 as a documented address belonging to TicketHarbor's outbound integration (vendor ticket VEND-2291), and the account is used only by that connector. The change calendar supplies the cause: IT rotated the helpdesk-integration password at 08:20 today, minutes before the first failure, and a connector still holding the old password fails on every scheduled attempt, which matches the raw event's SubStatus 0xC000006A (wrong password) and the steady ~100-second rhythm from one stable IP, a machine retry loop rather than the bursty pattern of someone guessing. Auto-blocking this IP would sever a legitimate, documented business integration and likely trigger a helpdesk outage: a self-inflicted incident caused by trusting the playbook's raw pattern match instead of reading the enrichment it already provided. Close it citing VEND-2291 and CHG-30117 and have the connector's credential updated; it is not a false positive, because the rule saw exactly the failure pattern it targets, and calling it a misfire would invite loosening a brute-force rule that is working.",
      fp_trap:
        "The scary-looking surface pattern ('23 failed logins, playbook recommends auto-block') is designed to tempt you into rubber-stamping the recommended containment action without reading the enrichment fields the playbook already gathered. This is precisely the over-automation risk from the reading: a detection rule that is accurate most of the time will still occasionally flag a legitimate, documented, business-critical source, and if a human (or a fully automated rule with no approval gate) approves the block reflexively instead of checking the IP reputation score (0/89, no tags), the asset inventory (a known TicketHarbor integration IP) and the change calendar (a password rotation minutes before the failures began), you cause exactly the kind of self-inflicted outage this room warns about.",
      xp: 40,
    },

    // ── Flag ──────────────────────────────────────────────────────────────
    {
      type: "flag" as const,
      id: "soar-flag1",
      prompt:
        "You are rejecting the playbook's recommended block on 203.0.113.201 and must cite, in the case record, the ticket that explains WHY the helpdesk-integration failures started. The enrichment carries a vendor registration reference and a change reference (ignore the incident id). Enter the reference that explains why the failures began, exactly as written.",
      answer: "CHG-30117",
      hint: "One reference tells you who the IP is registered to; the other tells you what changed shortly before the failures began.",
      xp: 30,
      event: {
        id: "evt-soar-flag1-001",
        ts: "2024-11-19T09:04:02.000Z",
        source: "soar",
        vendor: "Cortex XSOAR",
        event_type: "auth_failure",
        severity: "medium",
        hostname: "HD-API-01.nexacorp.com",
        user_email: "helpdesk-integration@nexacorp.com",
        src_ip: "203.0.113.201",
        description: "Playbook 'Brute Force - Auto Containment v3' enriched the alert and recommends blocking the source IP",
        mitre_technique: "T1110",
        mitre_tactic: "Credential Access",
        raw: {
          "incident.id": "90417",
          "incident.name": "Brute Force - helpdesk-integration",
          "incident.playbook": "Brute Force - Auto Containment v3",
          "DBotScore.Indicator": "203.0.113.201",
          "DBotScore.Type": "ip",
          "DBotScore.Vendor": "VirusTotal",
          "DBotScore.Score": 1,
          "IP.Address": "203.0.113.201",
          "IP.PositiveDetections": 0,
          "IP.DetectionEngines": 89,
          "IP.Tags": [],
          "Account.Username": "helpdesk-integration",
          "Account.Type": "service_account",
          "incident.accountnormalsources": ["TicketHarbor connector"],
          "incident.assetowner": "TicketHarbor outbound integration servers",
          "incident.vendorregistrationref": "VEND-2291",
          "incident.changeref": "CHG-30117",
          "incident.changetime": "2024-11-19T08:20:00Z",
          "incident.changesummary": "helpdesk-integration password rotated by IT",
          "incident.failedlogoncount": "23",
          "incident.failedlogonwindowminutes": "40",
          "incident.recommendedaction": "block_ip",
          "incident.approvalrequired": "true",
          "incident.approvalstatus": "pending",
        },
      } as TelemetryEvent,
    },
  ],
};

export default [soarRoom];

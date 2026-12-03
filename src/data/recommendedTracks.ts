/**
 * Recommended Tracks: our recommended route through the whole platform, one track per level.
 *
 * A track is an ordered list of stages. Each stage teaches one area the way an analyst
 * meets it at work: read the lesson (with its slide deck and video), practise it in a
 * room, check it with a quiz, then work a scenario or a live SOC shift on it. `steps`
 * are the recommended core; `deeper` are optional extras on the same topic.
 *
 * Client-safe: steps reference content by id only. Titles, minutes, decks and videos
 * come from the generated, answer-free indexes (src/lib/tracks/resolve.ts).
 * recommendedTracks.test.ts checks every id exists, every piece of built-in content sits in
 * exactly one place, and every room's prerequisites come earlier in the route.
 */

export type TrackLevel = "beginner" | "intermediate" | "advanced";

/**
 * read     a Lesson Library lesson (LIBRARY_INDEX id), with its slide deck and video
 * lesson   a graded Learning Path lesson ("{path}--{lesson}", knowledge check, XP)
 * room     a Learning Room (ROOMS_META id)
 * quiz     a standalone quiz (QUIZZES_META slug)
 * scenario an investigation scenario (SCENARIOS_META slug)
 * shift    a live SOC Dashboard shift, done when that company is secured (COMPANY_ORDER id)
 */
export type TrackStepKind = "read" | "lesson" | "room" | "quiz" | "scenario" | "shift";

export interface TrackStep { kind: TrackStepKind; id: string }

export interface TrackStage {
  id: string;
  title: string;
  /** What the learner can do at the end of the stage, in one sentence. */
  goal: string;
  /** The concrete skills the stage builds. */
  skills: string[];
  steps: TrackStep[];
  deeper?: TrackStep[];
}

export interface RecommendedTrack {
  id: string;
  level: TrackLevel;
  /** 1, 2, 3: the order of the ladder. Specialist tracks continue the numbering and sit after it. */
  rank: number;
  /**
   * Set on a specialist track: one subject end to end (for example AI security), outside the
   * Level 1 to 3 ladder. It is listed apart from the ladder and is never the default recommendation.
   */
  specialty?: string;
  title: string;
  /** The job this track prepares for. */
  role: string;
  summary: string;
  /** Who should start here. */
  startHere: string;
  /** What the learner can do at the end of the track. */
  outcomes: string[];
  stages: TrackStage[];
}

const read = (id: string): TrackStep => ({ kind: "read", id });
const lesson = (id: string): TrackStep => ({ kind: "lesson", id });
const room = (id: string): TrackStep => ({ kind: "room", id });
const quiz = (id: string): TrackStep => ({ kind: "quiz", id });
const scenario = (id: string): TrackStep => ({ kind: "scenario", id });
const shift = (id: string): TrackStep => ({ kind: "shift", id });

export const RECOMMENDED_TRACKS: RecommendedTrack[] = [
  // ─── Level 1 ──────────────────────────────────────────────────────────────
  {
    id: "soc-foundations",
    level: "beginner",
    rank: 1,
    title: "SOC Foundations",
    role: "Tier-1 SOC Analyst (entry level)",
    summary:
      "From zero to your first shift. Networks, Windows and Linux, logs and identities, how attackers get in, and how a Tier-1 analyst triages an alert and decides to close it or escalate it.",
    startHere: "You are new to cyber security, or you know IT but have never worked in a SOC.",
    outcomes: [
      "Read a raw log line from a firewall, a Windows host or an identity provider and say what happened",
      "Explain how traffic moves through a network and which protocol an alert is about",
      "Tell normal process and logon activity from suspicious activity on Windows and Linux",
      "Map an alert to the kill chain and to a MITRE ATT&CK technique",
      "Triage a phishing, malware or sign-in alert and write a clear close-or-escalate decision",
    ],
    stages: [
      {
        id: "t1-soc",
        title: "Welcome to the SOC",
        goal: "Explain what a SOC does, where the Tier-1 analyst fits, how risk is weighed, and how attacks are mapped on the kill chain and ATT&CK.",
        skills: ["SOC tiers, SLAs and the alert lifecycle", "The CIA triad and core security principles", "Risk: threat, vulnerability, impact", "The kill chain and MITRE ATT&CK"],
        steps: [
          read("local-lesson-4"),
          room("intro-cybersecurity"),
          read("topic-lesson-cia-triad-core-security-principles"),
          room("soc-structure"),
          lesson("soc-analyst--what-is-a-soc"),
          lesson("soc-analyst--tier-model-and-slas"),
          read("topic-lesson-risk-management-for-the-soc"),
          room("risk-fundamentals"),
          room("cyber-kill-chain"),
          room("mitre-attack"),
        ],
      },
      {
        id: "t1-network",
        title: "How networks carry an attack",
        goal: "Follow a connection from host to internet and name the protocol, port and device behind each alert.",
        skills: ["OSI and TCP/IP layers", "IP addressing, subnets and NAT", "The core protocols: DNS, HTTP, SMB, RDP, Kerberos", "What a firewall allows, blocks and logs", "VPNs and proxies"],
        steps: [
          read("local-lesson-5"),
          read("topic-lesson-osi-vs-tcp-ip"),
          room("networking-fundamentals"),
          read("networking-lesson-ip-addressing-subnets-nat"),
          read("topic-lesson-core-protocols-beginners"),
          read("networking-lesson-dns-deep-dive"),
          room("networking-protocols"),
          read("topic-lesson-firewall-fundamentals"),
          room("firewall-network-security"),
          read("networking-lesson-vpn-and-proxy-explained"),
        ],
        deeper: [
          read("topic-lesson-network-types-topologies-and-devices"),
          read("topic-lesson-http-https-explained"),
          read("topic-lesson-dhcp-explained"),
          read("topic-lesson-ssh-explained"),
          read("topic-lesson-smtp-explained"),
          read("topic-lesson-ftp-explained"),
          read("topic-lesson-pcap-wireshark-for-beginners"),
        ],
      },
      {
        id: "t1-endpoint",
        title: "The machines you will investigate",
        goal: "Read processes, services, registry keys and Linux commands well enough to spot what does not belong.",
        skills: ["Processes, PIDs and the process tree", "Registry, services and accounts on Windows", "The Linux command line", "What antivirus, EDR and the other security products each see"],
        steps: [
          read("local-lesson-7"),
          read("topic-lesson-processes-pids-process-tree"),
          room("windows-fundamentals"),
          read("topic-lesson-windows-registry-fundamentals"),
          read("topic-lesson-windows-services-fundamentals"),
          read("topic-lesson-linux-command-line-essentials"),
          room("linux-fundamentals"),
          read("topic-lesson-antivirus-fundamentals"),
          room("endpoint-security-fundamentals"),
          room("security-products-behaviour"),
          scenario("software-install-false-positive"),
        ],
        deeper: [scenario("usb-malware-basic")],
      },
      {
        id: "t1-logs",
        title: "Reading logs and building a timeline",
        goal: "Take a raw log, pull out who, what, where and when, enrich the indicators and put the events in order.",
        skills: ["The anatomy of a log entry", "Timestamps, time zones and timelines", "Hashes, encoding and encryption", "Enriching an IP, domain or hash"],
        steps: [
          read("local-lesson-6"),
          room("log-entry-anatomy"),
          room("log-management"),
          room("timestamps-and-timelines"),
          lesson("soc-analyst--building-timelines"),
          read("local-lesson-36"),
          room("encoding-encryption-hashing"),
          read("topic-lesson-enrichment-tools-virustotal-whois-passive-dns"),
        ],
      },
      {
        id: "t1-attacks",
        title: "Identities and how attackers get in",
        goal: "Recognise the common ways in (phishing, fake installers, web flaws, stolen logons) and the malware that follows.",
        skills: ["Accounts, sessions, MFA and Active Directory", "Malware families and what each wants", "Social engineering and modern initial access", "How web applications break (OWASP Top 10)", "Attack categories and threat actors: APT, DDoS, MITM, zero-day, supply chain"],
        steps: [
          read("topic-lesson-active-directory-and-domain-controllers"),
          room("identity-basics"),
          read("topic-lesson-malware-types"),
          room("malware-types"),
          read("attack-lesson-4"),
          room("commodity-initial-access"),
          room("web-application-security"),
          read("topic-lesson-owasp-top-10-tour"),
          read("topic-lesson-attack-categories-threat-actors"),
        ],
      },
      {
        id: "t1-triage",
        title: "Your first alerts",
        goal: "Triage real alerts end to end in the SIEM: read the evidence, give a verdict, contain or escalate, and write it up.",
        skills: ["The analyst's questioning habit", "How an alert is born in the SIEM", "Reading an EDR alert", "Severity versus risk", "Verdicts: true positive, false positive, benign", "Following a playbook, and when to stop", "Phishing triage"],
        steps: [
          read("local-lesson-15"),
          room("analyst-mindset"),
          read("local-lesson-10"),
          room("siem-fundamentals"),
          lesson("soc-analyst--mental-models-for-triage"),
          lesson("soc-analyst--quiz-foundations"),
          lesson("soc-analyst--reading-edr-alerts"),
          lesson("soc-analyst--severity-vs-risk-score"),
          lesson("soc-analyst--verdict-workflows"),
          lesson("soc-analyst--containment-basics"),
          read("local-lesson-2"),
          read("playbook-lesson-1"),
          quiz("soc-operations-triage"),
          quiz("lp-alert-triage"),
          scenario("backup-agent-false-positive"),
          scenario("phishing-malware-basic"),
          scenario("fake-browser-update"),
          scenario("clickfix-fake-captcha"),
          scenario("scheduled-task-persistence"),
        ],
        deeper: [
          scenario("iso-container-smuggling"),
          scenario("seo-poisoned-installer"),
          scenario("trojanized-installer-keylogger"),
          scenario("rogue-admin-account"),
        ],
      },
      {
        id: "t1-checkpoint",
        title: "Level 1 checkpoint and your first live shift",
        goal: "Show the whole level holds together: pass the Level 1 quizzes, then secure your first company on a live SOC shift.",
        skills: ["Recall across the whole level", "Working a live alert queue", "Reporting each incident before the SLA runs out"],
        steps: [
          quiz("cybersecurity-foundations"),
          quiz("security-models-principles"),
          quiz("protocols-and-ports"),
          quiz("network-security"),
          quiz("security-tools-defensive-stack"),
          quiz("attack-types-threat-actors"),
          shift("nexacorp"),
        ],
      },
    ],
  },

  // ─── Level 2 ──────────────────────────────────────────────────────────────
  {
    id: "soc-investigator",
    level: "intermediate",
    rank: 2,
    title: "SOC Investigator",
    role: "Tier-1 to Tier-2 SOC Analyst",
    summary:
      "From triage to investigation. Windows and Linux telemetry, SIEM work, network and identity evidence, EDR, email and Microsoft 365, the cloud, and the full investigate, respond and report cycle.",
    startHere: "You finished SOC Foundations, or you already triage alerts and want to run investigations on your own.",
    outcomes: [
      "Investigate Windows, Linux, network, identity, email and cloud alerts from the raw logs",
      "Work a SIEM: search, pivot between entities, and judge an alert against asset context",
      "Triage EDR detections and malware without reverse engineering",
      "Investigate phishing, BEC and Microsoft 365 account compromise end to end",
      "Run the incident response cycle and write a report a manager can act on",
    ],
    stages: [
      {
        id: "t2-host",
        title: "Windows and Linux telemetry",
        goal: "Investigate a host from its own logs: logons, process creation, persistence and PowerShell on Windows, auth and shell activity on Linux.",
        skills: ["Security and Sysmon event IDs", "Linux auth, syslog and shell history", "Persistence: tasks, services, cron, Run keys", "PowerShell and LOLBins from the defender's side"],
        steps: [
          read("local-lesson-3"),
          room("windows-event-logs"),
          read("local-lesson-9"),
          room("linux-log-analysis"),
          read("topic-lesson-scheduled-tasks-and-cron-jobs"),
          room("persistence-mechanisms"),
          read("topic-lesson-lolbins-living-off-the-land"),
          room("powershell-for-soc-analyst"),
          quiz("windows-security-event-ids"),
          quiz("linux-security-for-analysts"),
          scenario("linux-ssh-persistence"),
        ],
        deeper: [
          read("topic-lesson-dll-explained"),
          read("topic-lesson-linux-bash-scripting-fundamentals"),
          read("topic-lesson-linux-networking-and-troubleshooting"),
        ],
      },
      {
        id: "t2-siem",
        title: "SIEM work, triage and ATT&CK mapping",
        goal: "Know where each log source comes from, triage at volume against asset context and vulnerabilities, and map every alert to ATT&CK.",
        skills: ["How logs reach a SIEM", "Alert triage at volume", "Vulnerabilities and asset context", "Escalate, close or dig deeper", "Mapping alerts to ATT&CK"],
        steps: [
          read("topic-lesson-log-ingestion-agents-and-collection"),
          room("log-sources-integration"),
          room("alert-triage"),
          room("vulnerability-management"),
          room("asset-context-prioritisation"),
          read("local-lesson-27"),
          read("local-lesson-12"),
          lesson("soc-analyst--tactics-and-techniques"),
          lesson("soc-analyst--mapping-alerts-to-attack"),
          quiz("log-analysis-siem"),
          quiz("soc-decision-making"),
          quiz("vulnerability-management"),
          quiz("mitre-attack"),
          quiz("lp-mitre-attack"),
        ],
        deeper: [
          read("topic-lesson-building-a-soc-home-lab"),
          room("sentinel-fundamentals"),
          room("wazuh-fundamentals"),
          read("topic-lesson-splunk-for-soc-analysts"),
          read("topic-lesson-ibm-qradar-for-soc-analysts"),
          room("soar-automation"),
        ],
      },
      {
        id: "t2-network",
        title: "Network evidence",
        goal: "Investigate an alert from firewall, DNS, VPN and IDS logs, and recognise SMB and RDP abuse on the wire.",
        skills: ["Firewall log analysis", "DNS investigation", "VPN monitoring", "IDS versus IPS", "SMB and RDP in attacks"],
        steps: [
          read("local-lesson-1"),
          read("local-lesson-29"),
          room("firewall-log-analysis"),
          room("dns-investigation"),
          room("vpn-monitoring"),
          read("networking-lesson-ids-vs-ips"),
          read("topic-lesson-smb-explained"),
          read("topic-lesson-rdp-explained"),
        ],
        deeper: [
          room("protocols-masterclass"),
          room("firewall-masterclass"),
          read("topic-lesson-switching-vlans-trunking-and-stp"),
          read("topic-lesson-routing-fundamentals-static-and-inter-vlan"),
          read("topic-lesson-cisco-ios-configuration-and-operations"),
          read("topic-lesson-wireless-networking-lap-and-wlc"),
          read("topic-lesson-network-automation-apis-and-json"),
        ],
      },
      {
        id: "t2-identity",
        title: "Identity and Active Directory",
        goal: "Read Kerberos and NTLM logons, and find brute force, spraying, pass-the-hash and AD recon in the logs.",
        skills: ["Active Directory objects and groups", "Kerberos and NTLM logons", "Password attacks in the logs", "Pass-the-hash and pass-the-ticket", "LDAP and BloodHound recon"],
        steps: [
          read("local-lesson-8"),
          room("active-directory"),
          read("topic-lesson-kerberos-vs-ntlm"),
          room("auth-identity-monitoring"),
          read("attack-lesson-1"),
          room("credential-attacks-practice"),
          read("topic-lesson-pth-ptt"),
          read("topic-lesson-ldap-bloodhound-ad-recon"),
          scenario("brute-force-single-account"),
          scenario("lateral-movement-pth"),
        ],
        deeper: [scenario("okta-password-burst"), room("nac-masterclass"), scenario("nac-rogue-device")],
      },
      {
        id: "t2-endpoint",
        title: "Endpoint detections and malware triage",
        goal: "Work an EDR detection in Falcon, SentinelOne or Defender, read the process tree, and triage the file and its indicators.",
        skills: ["AV versus EDR versus XDR", "Process trees", "Vendor EDR consoles", "Static and dynamic malware triage", "IOCs and pivoting", "Remote access tool abuse"],
        steps: [
          read("local-lesson-11"),
          room("av-vs-edr-masterclass"),
          lesson("soc-analyst--process-trees-in-depth"),
          room("crowdstrike-falcon"),
          room("sentinelone"),
          read("local-lesson-13"),
          room("malware-analysis-fundamentals"),
          read("topic-lesson-static-vs-dynamic-malware-analysis"),
          read("local-lesson-28"),
          room("ioc-analysis"),
          room("rmm-abuse-remote-access-tools"),
          quiz("endpoint-security-edr"),
          quiz("malware-analysis-triage"),
        ],
        deeper: [
          room("macos-security-fundamentals"),
          read("topic-lesson-malware-analysis-lab-setup-and-safety"),
          read("topic-lesson-malware-analysis-reporting-and-sysinternals"),
          scenario("macos-stealer-dmg"),
          scenario("macos-tcc-pkg"),
        ],
      },
      {
        id: "t2-email",
        title: "Email and phishing",
        goal: "Investigate a reported email from headers to clicks, and tell a phishing lure or payment fraud from a real request.",
        skills: ["SPF, DKIM, DMARC and headers", "Phishing investigation", "Payment fraud"],
        steps: [
          room("email-security"),
          room("phishing-analysis"),
          scenario("bec-wire-fraud"),
          scenario("email-bomb-helpdesk"),
        ],
      },
      {
        id: "t2-m365",
        title: "Microsoft 365 and cloud identity",
        goal: "Investigate a compromised Microsoft 365 account: risky sign-ins, inbox rules, OAuth consent, device registration, BEC and help-desk social engineering.",
        skills: ["The Microsoft security stack", "Safe Links and Safe Attachments", "Defender XDR incidents and timelines", "Entra ID, Conditional Access and risky sign-ins", "Federation, SAML and AD FS", "Inbox rules and mail collection", "OAuth consent abuse", "Vishing and help-desk social engineering", "Okta"],
        steps: [
          read("local-lesson-32"),
          room("microsoft-365-security"),
          read("topic-lesson-defender-for-office-365-safe-links-attachments"),
          room("exchange-online-security"),
          room("defender-xdr"),
          read("topic-lesson-defender-xdr-alerts-incidents-timeline"),
          room("entra-id"),
          read("topic-lesson-conditional-access-risky-signins-entra"),
          read("topic-lesson-federation-saml-sso"),
          read("topic-lesson-impossible-travel-signin-anomalies"),
          room("remote-email-collection"),
          room("device-registration-persistence"),
          room("bec-investigation"),
          read("topic-lesson-oauth-consent-phishing"),
          read("topic-lesson-microsoft-365-and-graph-for-security"),
          room("okta-identity-fundamentals"),
          room("vishing-helpdesk-social-engineering"),
          quiz("email-security-phishing"),
          quiz("microsoft-security-stack"),
          scenario("impossible-travel-basic"),
          scenario("ueba-compromised-account"),
          scenario("key-left-behind"),
          scenario("infostealer-session-theft"),
          scenario("helpdesk-mfa-reset"),
          scenario("vishing-rmm"),
        ],
        deeper: [
          scenario("bec-mailbox-rule"),
          scenario("mfa-fatigue-ato"),
          scenario("gws-phishing-attachment"),
          room("sharepoint-teams-monitoring"),
          room("google-workspace-security"),
          scenario("gws-oauth-marketplace"),
          scenario("mobile-mdm-compromise"),
        ],
      },
      {
        id: "t2-cloud",
        title: "Cloud monitoring",
        goal: "Read CloudTrail and Azure activity, spot exposed storage and leaked keys, and follow an attacker's discovery steps.",
        skills: ["The shared responsibility model", "Cloud identities and access keys", "Cloud audit logs", "Storage and security-group exposure", "Discovery and enumeration"],
        steps: [
          read("topic-lesson-cloud-fundamentals-aws-azure"),
          read("local-lesson-25"),
          room("cloud-security-monitoring"),
          read("topic-lesson-cloud-authentication-access-keys"),
          read("topic-lesson-cloud-audit-logs-cloudtrail-azure-activity"),
          room("aws-security"),
          read("topic-lesson-cloud-storage-permissions-security-groups"),
          room("azure-security"),
          read("topic-lesson-discovery-enumeration-logs"),
          room("discovery-and-enumeration"),
          quiz("cloud-security-fundamentals"),
        ],
        deeper: [
          room("gcp-security"),
          read("topic-lesson-aws-compute-ec2-and-scaling"),
          read("topic-lesson-aws-storage-s3-ebs-and-classes"),
          read("topic-lesson-aws-databases-and-analytics"),
          read("topic-lesson-aws-serverless-and-containers"),
          read("topic-lesson-aws-networking-vpc-and-connectivity"),
          read("topic-lesson-aws-iac-monitoring-and-billing"),
        ],
      },
      {
        id: "t2-ir",
        title: "Investigation, response and reporting",
        goal: "Run an investigation from alert to root cause, follow the playbook, escalate correctly and write the incident report.",
        skills: ["The incident response lifecycle", "The 7-step investigation workflow", "Pivoting on entities", "Playbooks and escalation", "Evidence and chain of custody", "Reports and customer communication"],
        steps: [
          room("incident-response-methodology"),
          room("investigation-methodology"),
          read("local-lesson-16"),
          room("investigate-alert-workflow"),
          lesson("soc-analyst--pivoting-on-entities"),
          room("playbook-execution-and-escalation"),
          room("escalation-procedures"),
          read("topic-lesson-evidence-collection-chain-of-custody"),
          room("digital-forensics-basics"),
          room("reporting-documentation"),
          read("local-lesson-17"),
          room("incident-report-writing"),
          room("customer-communication"),
          quiz("incident-response"),
          quiz("lp-investigation-workflow"),
        ],
      },
      {
        id: "t2-threats",
        title: "Threat intelligence and data threats",
        goal: "Use threat intel to hunt an indicator list, and investigate insider, DLP and exfiltration cases from mailbox to cloud bucket.",
        skills: ["Threat intelligence from feed to decision", "DLP triage", "Insider threat", "Data staging and exfiltration channels"],
        steps: [
          room("threat-intelligence"),
          room("dlp-fundamentals"),
          read("attack-lesson-6"),
          read("topic-lesson-data-staging-exfiltration-channels"),
          room("data-staging-exfiltration-channels"),
          quiz("data-loss-prevention"),
          scenario("threat-intel-hunt"),
          scenario("insider-threat-finance"),
          scenario("insider-dlp-usb-cloud"),
          scenario("phishing-to-cloud-exfil"),
          scenario("s3-exfil-exposure"),
        ],
        deeper: [
          room("osint-fundamentals"),
          read("topic-lesson-osint-methodology-opsec-and-personas"),
          read("topic-lesson-osint-advanced-search-and-dorking"),
          read("topic-lesson-osint-image-exif-and-geolocation"),
          read("topic-lesson-osint-people-email-and-username"),
          read("topic-lesson-osint-social-media-investigation"),
          read("topic-lesson-osint-tools-frameworks-and-reporting"),
          read("local-lesson-37"),
          room("google-secops-fundamentals"),
        ],
      },
      {
        id: "t2-ot",
        title: "The plant floor: OT and ICS",
        goal: "Know what changes when an alert comes from an OT network: which devices and protocols are there, what normal looks like and what you must not touch.",
        skills: ["OT and ICS basics for the SOC", "Industrial protocols in the logs", "Safety first on a plant network"],
        steps: [
          read("topic-lesson-ot-ics-security-for-soc-analysts"),
          room("ot-ics-security"),
        ],
      },
      {
        id: "t2-capstone",
        title: "Capstone: two live shifts",
        goal: "Hold a full live SOC shift on your own: triage the queue, investigate the real attacks, and report each one before the SLA runs out.",
        skills: ["Working a mixed alert queue", "Investigating under time pressure", "Reporting each incident"],
        steps: [shift("rocketstack"), shift("medcore")],
      },
    ],
  },

  // ─── Level 3 ──────────────────────────────────────────────────────────────
  {
    id: "incident-responder-hunter",
    level: "advanced",
    rank: 3,
    title: "Advanced Threat Analyst",
    role: "Tier-2 to Tier-3: senior analyst, threat hunter, detection engineer",
    summary:
      "From investigation to advanced analysis. Deep network and Active Directory attacks, EDR investigations, identity and cloud intrusions, web attacks, threat hunting, detection engineering, forensics and ransomware.",
    startHere: "You finished SOC Investigator, or you already run investigations and want to hunt, write detections and work complex intrusions.",
    outcomes: [
      "Investigate AD attacks such as Kerberoasting, DCSync and lateral movement across hosts",
      "Trace token theft, OAuth abuse and privilege escalation inside a cloud tenant",
      "Run a hypothesis-driven hunt with KQL, and turn the result into a tested detection",
      "Write Sigma and YARA rules and tune them against false positives",
      "Collect and read forensic evidence from memory, disk and timelines, and follow a ransomware intrusion end to end",
    ],
    stages: [
      {
        id: "t3-network",
        title: "Deep network analysis",
        goal: "Read TCP, DNS and TLS at the packet level and find tunnels and C2 hidden in normal-looking traffic.",
        skills: ["TCP/IP internals", "DNS tunnelling and abuse", "TLS and encrypted-traffic analysis", "C2 channels and proxies", "Email header forensics"],
        steps: [
          room("tcpip-deep-dive"),
          room("dns-deep-dive"),
          room("tls-encrypted-traffic"),
          read("local-lesson-14"),
          room("tunneling-c2-channels"),
          room("email-protocols-forensics"),
          scenario("dns-tunneling"),
        ],
        deeper: [read("topic-lesson-dynamic-routing-ospf-eigrp-and-fhrp")],
      },
      {
        id: "t3-ad",
        title: "Active Directory under attack",
        goal: "Detect and scope the AD attack chain, from Kerberoasting and credential dumping to lateral movement and DCSync.",
        skills: ["Kerberos in depth", "Kerberoasting and AS-REP roasting", "Credential dumping", "Lateral movement over Windows protocols", "DCSync and forged tickets", "Privileged access monitoring"],
        steps: [
          room("kerberos-authentication"),
          read("local-lesson-30"),
          read("topic-lesson-kerberoasting"),
          read("topic-lesson-as-rep-roasting"),
          read("topic-lesson-credential-dumping-lsass-sam-ntds"),
          room("windows-protocols-lateral"),
          read("attack-lesson-2"),
          room("lateral-movement-practice"),
          read("topic-lesson-dcsync-golden-silver-ticket"),
          room("privileged-access-monitoring"),
          read("topic-lesson-unsecured-credentials-and-credential-stores"),
          room("unsecured-credentials-practice"),
          quiz("active-directory-kerberos"),
          scenario("kerberoasting"),
          scenario("asrep-roasting"),
          scenario("ntlm-relay-responder"),
          scenario("dcsync-golden-ticket"),
          scenario("pam-vault-abuse"),
        ],
        deeper: [read("topic-lesson-ad-domain-trusts-and-cross-forest-attacks")],
      },
      {
        id: "t3-endpoint",
        title: "Endpoint attacks and EDR investigations",
        goal: "Take an EDR detection end to end in the vendor console: privilege escalation, injection, LOLBins and the full scope across hosts.",
        skills: ["Windows privilege escalation and UAC bypass", "Process injection", "HTML smuggling and LOLBins", "Falcon, SentinelOne and Defender in depth"],
        steps: [
          room("windows-privilege-escalation"),
          read("topic-lesson-process-injection"),
          room("html-smuggling-and-lolbins"),
          read("local-lesson-33"),
          room("edr-detection-investigation"),
          read("local-lesson-34"),
          read("local-lesson-35"),
          quiz("vendor-edr-in-practice"),
          scenario("windows-privesc-token"),
          scenario("linux-privesc-suid"),
          scenario("lolbins"),
        ],
      },
      {
        id: "t3-cloud",
        title: "Identity and cloud attacks",
        goal: "Investigate token theft, MFA bypass, cloud privilege escalation and attackers impairing defences inside a tenant.",
        skills: ["MFA attacks and session theft", "Cloud IAM privilege escalation", "Defence impairment in the cloud", "Containers and Kubernetes", "ESXi and virtualisation"],
        steps: [
          read("topic-lesson-mfa-session-token-attacks"),
          room("mfa-session-token-attacks"),
          read("topic-lesson-cloud-iam-privilege-escalation"),
          room("cloud-attacker-defense-evasion"),
          room("kubernetes-container-security"),
          room("esxi-virtualization-security"),
          quiz("cloud-identity-security"),
          scenario("aitm-token-theft"),
          scenario("oauth-app-persistence"),
          scenario("aws-key-leak-s3-exfil"),
          scenario("azure-managed-identity-abuse"),
          scenario("k8s-pod-escape-imds"),
        ],
        deeper: [scenario("cicd-supply-chain"), scenario("gcp-sa-key-theft")],
      },
      {
        id: "t3-web",
        title: "Web applications",
        goal: "Reconstruct a web attack from WAF and server logs to the web shell, and investigate exploitation of exposed edge devices.",
        skills: ["Injection to web shell", "Reading IIS and WAF logs together", "Edge-device exploitation"],
        steps: [
          read("attack-lesson-3"),
          room("web-attacks-practice"),
          quiz("web-application-security"),
          scenario("web-shell-sqli"),
          scenario("sqli-db-exfil"),
          scenario("edge-vpn-cve-exploit"),
        ],
      },
      {
        id: "t3-hunt",
        title: "Threat hunting",
        goal: "Run a hunt from a hypothesis: choose the data, write the KQL, baseline normal, and report what you found or ruled out.",
        skills: ["Hypothesis-driven hunting", "TTP-based hunts and coverage gaps", "KQL joins, aggregations and time series", "Baselining entities", "Edge-case attacks"],
        steps: [
          read("local-lesson-26"),
          lesson("threat-hunter--ttp-based-hunting"),
          lesson("threat-hunter--hypothesis-framework"),
          lesson("threat-hunter--coverage-gaps"),
          room("threat-hunting-fundamentals"),
          read("topic-lesson-advanced-hunting-kql-defender"),
          lesson("threat-hunter--kql-joins"),
          lesson("threat-hunter--kql-aggregations"),
          lesson("threat-hunter--time-series-analysis"),
          lesson("threat-hunter--entity-baselining"),
          room("edge-case-usecases"),
          scenario("supply-chain-vendor-update"),
          quiz("threat-hunting-fundamentals"),
          quiz("lp-hunt-methodology"),
          quiz("lp-query-languages"),
          quiz("threat-intelligence"),
        ],
      },
      {
        id: "t3-detection",
        title: "Detection engineering",
        goal: "Turn a technique into a detection: write the rule in Sigma or YARA, test it, tune out false positives and measure coverage.",
        skills: ["Detection rules and tuning", "Use-case development", "Sigma and YARA authoring", "False-positive analysis and allowlists", "ATT&CK coverage"],
        steps: [
          room("detection-rules-tuning"),
          room("detection-engineering"),
          room("use-case-development"),
          lesson("soc-analyst--coverage-thinking"),
          lesson("threat-hunter--sigma-syntax-basics"),
          lesson("threat-hunter--backend-conversion"),
          lesson("detection-engineer--sigma-selection-patterns"),
          lesson("detection-engineer--sigma-modifiers"),
          read("topic-lesson-yara-rules"),
          room("sigma-yara-rule-authoring"),
          lesson("detection-engineer--fp-analysis"),
          lesson("detection-engineer--allowlists-and-exceptions"),
          quiz("detection-engineering"),
          quiz("lp-sigma-and-detection"),
          quiz("lp-sigma-mastery"),
          quiz("lp-detection-tuning"),
        ],
        deeper: [
          lesson("threat-hunter--sigma-test-data"),
          lesson("detection-engineer--sigma-coverage-testing"),
          lesson("detection-engineer--edr-vs-sysmon"),
          lesson("detection-engineer--o365-ual"),
          lesson("detection-engineer--cloudtrail-for-detection"),
          lesson("detection-engineer--tiered-severities"),
          quiz("lp-telemetry-sources"),
        ],
      },
      {
        id: "t3-forensics",
        title: "Forensics and ransomware",
        goal: "Read memory, disk and timeline evidence and follow a ransomware intrusion from first access to encryption.",
        skills: ["Windows forensic artifacts", "Memory and disk forensics", "Super-timelines", "Ransomware response", "Containment, eradication and recovery", "Executive briefings"],
        steps: [
          read("topic-lesson-windows-forensic-artifacts"),
          room("memory-disk-forensics"),
          read("topic-lesson-memory-forensics-volatility"),
          read("topic-lesson-timeline-analysis-super-timelines"),
          lesson("incident-responder--timeline-analysis"),
          lesson("incident-responder--containment-strategies"),
          lesson("incident-responder--eradication-and-recovery"),
          read("attack-lesson-5"),
          room("ransomware-full-lifecycle"),
          lesson("incident-responder--exec-briefings"),
          lesson("incident-responder--post-incident-review"),
          quiz("digital-forensics-evidence"),
          quiz("lp-forensics-101"),
          scenario("ransomware-lockbit"),
          scenario("destructive-wiper"),
        ],
        deeper: [
          lesson("incident-responder--triage-acquisition"),
          lesson("incident-responder--memory-forensics-basics"),
          lesson("incident-responder--customer-notifications"),
          lesson("incident-responder--postmortems"),
          quiz("lp-comms-and-reporting"),
          scenario("esxi-ransomware"),
          scenario("ot-network-anomaly"),
        ],
      },
      {
        id: "t3-capstone",
        title: "Capstone: the hardest shifts and expert cases",
        goal: "Prove it at Tier-3 level: two live shifts on the hardest environments and three expert multi-stage intrusions.",
        skills: ["Multi-host intrusions", "Federation and identity-provider attacks", "Working multi-stage intrusions under pressure"],
        steps: [
          shift("globallogis"),
          shift("quantumbank"),
          scenario("multi-host-intrusion"),
          scenario("oauth-consent-grant-phishing"),
          scenario("golden-saml"),
        ],
        deeper: [
          lesson("purple-team--atomic-red-team"),
          lesson("purple-team--caldera-platform"),
          lesson("purple-team--custom-ttps"),
          lesson("purple-team--replay-frameworks"),
          lesson("purple-team--kpi-tracking"),
          lesson("purple-team--heatmap-delta"),
          lesson("purple-team--investment-justification"),
          lesson("purple-team--detection-maturity"),
          quiz("lp-adversary-emulation"),
          quiz("lp-detection-validation"),
          quiz("lp-reporting-and-roi"),
        ],
      },
    ],
  },

  // ─── Specialist track: AI security ────────────────────────────────────────
  // Every AI lesson, room and scenario on the platform, in one route: how LLM systems work and
  // how they are attacked, then the telemetry, detection engineering, investigation and response.
  {
    id: "ai-security",
    level: "intermediate",
    rank: 4,
    specialty: "AI Security",
    title: "AI Threat Detection & Response",
    role: "SOC analyst for AI systems and AI threats",
    summary:
      "Everything the platform teaches about AI in one route. How LLM applications and agents work and how they are attacked, then the logs they leave, the detections you build on those logs, and how you investigate and respond when an AI system is misused.",
    startHere: "You can already triage SIEM alerts and read cloud and identity logs (Level 2), and your organisation uses AI assistants, model APIs or agents.",
    outcomes: [
      "Explain how an LLM application, a RAG pipeline and an agent work, and how each is attacked",
      "Read the audit trails of AI assistants, model APIs, gateways and agents field by field",
      "Find shadow AI, abused API keys, prompt injection, risky tool calls and data leaving through AI",
      "Turn AI threats into use cases and working detection rules, and join the AI sources in the SIEM",
      "Investigate an AI incident from its logs and run the response from a written playbook",
    ],
    stages: [
      {
        id: "ai-foundations",
        title: "How AI systems work and how they are attacked",
        goal: "Explain how LLMs, RAG and agents work and recognise the main attacks on them: prompt injection, agent abuse, jailbreaks, deepfakes and AI-made phishing.",
        skills: ["LLMs, prompts, grounding and tools","Prompt injection and attacks on LLM apps","Agents, output handling and jailbreaks","Deepfakes, AI phishing and shadow AI"],
        steps: [
          read("topic-lesson-working-with-llms-and-prompt-engineering"),
          read("topic-lesson-ai-attacks-detection"),
          room("ai-attacks-soc-detection"),
          read("topic-lesson-ai-attacks-detection-2"),
          room("ai-attacks-soc-llm-risks"),
          room("ai-attacks-soc-social"),
        ],
      },
      {
        id: "ai-visibility",
        title: "Who uses AI and how: assistants, APIs and keys",
        goal: "Read the audit trails of AI assistants and model APIs, find unsanctioned AI use, and tell normal use from a compromised account or a stolen key.",
        skills: ["Assistant audit records","Shadow AI discovery","Baselines for AI use","Model API and gateway logs","API key abuse"],
        steps: [
          read("topic-lesson-ai-user-activity-monitoring"),
          room("ai-user-activity-monitoring"),
          read("topic-lesson-shadow-ai-detection"),
          room("shadow-ai-detection"),
          read("topic-lesson-enterprise-ai-anomalous-use"),
          room("enterprise-ai-anomalous-use"),
          read("topic-lesson-llm-api-access-monitoring"),
          room("llm-api-access-monitoring"),
          read("topic-lesson-ai-api-key-abuse"),
          room("ai-api-key-abuse"),
        ],
      },
      {
        id: "ai-attacks",
        title: "Detecting attacks on AI applications and agents",
        goal: "Detect prompt injection, follow an agent run and its tool calls, and scope data that was reached or leaked through an AI system.",
        skills: ["Prompt injection telemetry","Agent traces","Tool-call anomalies","Oversharing through assistants","Scoping an AI data leak"],
        steps: [
          read("topic-lesson-prompt-injection-detection"),
          room("prompt-injection-detection"),
          read("topic-lesson-ai-agent-activity-monitoring"),
          room("ai-agent-activity-monitoring"),
          read("topic-lesson-anomalous-function-calling"),
          room("anomalous-function-calling"),
          read("topic-lesson-ai-unauthorized-data-access"),
          room("ai-unauthorized-data-access"),
          read("topic-lesson-ai-data-leakage-analysis"),
          room("ai-data-leakage-analysis"),
        ],
      },
      {
        id: "ai-engineering",
        title: "Detection engineering for AI",
        goal: "Turn AI threats into use cases and working rules, and bring the AI sources into the SIEM so they join on user, session and key.",
        skills: ["AI use-case design with ATLAS","Rules for AI telemetry","Joining AI sources in the SIEM"],
        steps: [
          read("topic-lesson-ai-threat-use-cases"),
          room("ai-threat-use-cases"),
          read("topic-lesson-ai-detection-rules"),
          room("ai-detection-rules"),
          read("topic-lesson-ai-siem-source-integration"),
          room("ai-siem-source-integration"),
        ],
      },
      {
        id: "ai-response",
        title: "Investigating and responding to AI incidents",
        goal: "Investigate an AI incident from its logs, build its timeline, run the response from a written playbook, then work a full AI case on your own.",
        skills: ["AI incident timelines","AI incident playbooks","Containment for AI systems","A full AI investigation"],
        steps: [
          read("topic-lesson-ai-incident-log-investigation"),
          room("ai-incident-log-investigation"),
          read("topic-lesson-ai-incident-response-process"),
          room("ai-incident-response-process"),
          scenario("ai-llmjacking-bedrock"),
        ],
      },
    ],
  },
  // ─── Specialist track: Incident Response I ────────────────────────────────
  // The first of three incident response tracks: the lifecycle, preparation, running and
  // leading an incident, and triage up to a written investigation and collection plan.
  {
    id: "ir-prepare-lead",
    level: "intermediate",
    rank: 5,
    specialty: "Incident Response",
    title: "Incident Response I: Prepare, Lead and Triage",
    role: "Incident responder and incident lead",
    summary:
      "How an incident is handled from before it starts to the first investigation plan. The NIST incident response lifecycle and CSF 2.0, the IR plan, responder access and log readiness, tabletop exercises, declaring an incident and setting its severity, incident command, case notes, intake from any channel, proving a false positive, and the investigation and collection plan.",
    startHere: "You finished SOC Investigator (Level 2), or you already triage and escalate alerts and now take part in incident response.",
    outcomes: [
      "Explain how an incident is handled under NIST SP 800-61 Rev. 3 and CSF 2.0, and where the responder, the SOC and DFIR each fit",
      "Write the parts of an IR plan that decide who acts, and check that responder access and logs will be there when needed",
      "Run a tabletop exercise and turn its findings into tracked improvements",
      "Declare an incident with a defensible severity, run it as incident commander, and keep notes that hold up",
      "Take a first signal from any channel, prove or disprove it, and write the investigation and collection plan",
    ],
    stages: [
      {
        id: "ir1-lifecycle",
        title: "The incident response lifecycle",
        goal: "Explain how an incident is handled under NIST SP 800-61 Rev. 3 and CSF 2.0 and where the responder, the SOC and DFIR each fit.",
        skills: ["Event, alert and incident", "Rev. 3 and CSF 2.0 functions", "Responder roles", "The handling sequence"],
        steps: [
          read("topic-lesson-ir-lifecycle-nist-csf"),
          room("ir-lifecycle-nist-csf"),
          quiz("lp-ir-lifecycle"),
        ],
        deeper: [lesson("incident-responder--ir-phases-overview")],
      },
      {
        id: "ir1-prepare",
        title: "Preparation: plan, readiness and rehearsal",
        goal: "Write the parts of an IR plan that decide who acts, check that access and logs will be there, and run a tabletop that finds the gaps.",
        skills: ["IR plan and RACI", "Responder access and break-glass", "Log retention and audit policy readiness", "Tabletop design and after-action"],
        steps: [
          read("topic-lesson-ir-plan-team-raci"),
          room("ir-plan-team-raci"),
          read("topic-lesson-ir-readiness-access-logging"),
          room("ir-readiness-access-logging"),
          read("topic-lesson-ir-tabletop-exercises"),
          room("ir-tabletop-exercises"),
        ],
        deeper: [lesson("incident-responder--ir-playbooks")],
      },
      {
        id: "ir1-lead",
        title: "Running and leading an incident",
        goal: "Declare an incident with a defensible severity, run it as incident commander across teams, and keep notes that hold up.",
        skills: ["Declaration and severity", "The incident record", "Incident command and cadence", "Parallel incidents", "Case notes, action log and evidence register"],
        steps: [
          read("topic-lesson-incident-declaration-severity"),
          room("incident-declaration-severity"),
          read("topic-lesson-incident-command-coordination"),
          room("incident-command-coordination"),
          read("topic-lesson-ir-case-notes-documentation"),
          room("ir-case-notes-documentation"),
        ],
      },
      {
        id: "ir1-triage",
        title: "Triage: from first signal to an investigation plan",
        goal: "Take a first signal from any channel, prove or disprove it, and write the investigation and collection plan.",
        skills: ["Intake channels", "Reading detection logic", "Proving legitimacy", "Investigation questions", "Collection window and order"],
        steps: [
          read("topic-lesson-incident-intake-first-assessment"),
          room("incident-intake-first-assessment"),
          read("topic-lesson-false-positive-validation"),
          room("false-positive-validation"),
          read("topic-lesson-investigation-collection-plan"),
          room("investigation-collection-plan"),
          scenario("exfil-first-extortion"),
        ],
        deeper: [lesson("incident-responder--detection-and-analysis")],
      },
    ],
  },
];

export function findTrack(id: string): RecommendedTrack | undefined {
  return RECOMMENDED_TRACKS.find(t => t.id === id);
}

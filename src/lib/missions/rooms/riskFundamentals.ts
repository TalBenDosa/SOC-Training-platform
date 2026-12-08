/**
 * risk-fundamentals (variety audit).
 *  riskfund-m2 (SIGNATURE) Write the Risk Register Entry for one finding: threat,
 *    vulnerability, impact and treatment with an owner and a date, for the VPN finding the
 *    learner judged in riskfund-ac1. Replaces riskfund-m1 and riskfund-q2.
 *  riskfund-m3 Rank this week's findings from the export (P2). Replaces riskfund-f1 and riskfund-q3.
 */
import type { MissionTask } from "../types";

const ASSET = [
  "CMDB record: SRV-EDGE-VPN02",
  "  role ............ SSL-VPN gateway, the only remote-access path for staff",
  "  exposure ........ internet-facing, TCP 443",
  "  users ........... about 1,400 remote staff sign in daily",
  "  reaches ......... office VLANs, the finance VLAN and the HR file servers",
  "  owner ........... Daniel Kovac, Network Infrastructure",
  "  change window ... Tuesdays 22:00 to 02:00",
].join("\n");

const FINDING = [
  "Tenable Vulnerability Management finding on SRV-EDGE-VPN02 (10.60.0.12:443)",
  "  plugin 246719  SSL-VPN Web Management Interface: Authenticated Users Can Read Other Sessions",
  "  CVE-2026-24819  CWE-287  CVSS 3.1 base 6.5  VPR 9.4  EPSS 0.874",
  "  exploit_available true  cisa_known_exploited true  cisa_kev_due_date 2026-07-23",
  "  vendor fix: firmware 7.4.6 (published 2026-06-24)  first_found 2026-06-26",
].join("\n");

const INTEL = "Threat intelligence note, 2026-07-12: a ransomware affiliate tracked as Ember Lynx has mass-scanned for CVE-2026-24819 since 2026-07-08. Victims report stolen VPN session cookies reused to reach internal file servers within hours.";

export const RISKFUND_REGISTER: MissionTask = {
  type: "mission",
  id: "riskfund-m2",
  heading: "Write the Risk Register Entry for One Finding",
  mentor: "Marta Novak, Risk and Vulnerability Lead",
  story: "You argued that the Medium VPN finding jumps the queue. Marta agrees, and now it has to go into the risk register, where the CISO and the asset owner will read it. A register entry is not a CVSS number: it says who threatens what, through which weakness, what it would cost this company, and who fixes it by when.",
  objective: "Write the four parts of the register entry: threat, vulnerability, impact on this asset, and treatment with an owner and a date.",
  artifacts: [
    { id: "finding", title: "The finding", format: "mono", body: FINDING },
    { id: "asset", title: "The asset record", format: "mono", body: ASSET },
    { id: "intel", title: "The threat intelligence note", format: "text", body: INTEL },
  ],
  steps: [
    {
      kind: "report", id: "entry", xp: 45,
      prompt: "**Fill the register entry.** Keep each part short and specific to this asset.\n1. Threat: who, and what they are doing now.\n2. Vulnerability: the weakness, by its identifier.\n3. Impact: what a successful attack would cost this company, given what the asset reaches.\n4. Treatment: the action, the owner by name, and the date it must be done by.",
      slots: [
        {
          id: "threat", label: "1. Threat", maxWords: 50,
          checks: [{ label: "Names the actor or the active exploitation", anyOf: ["ember lynx", "ransomware", "actively exploit", "re:known exploited|kev", "mass-scan", "scanning"] }],
        },
        {
          id: "vuln", label: "2. Vulnerability", maxWords: 50,
          checks: [{ label: "Names the weakness by CVE", anyOf: ["CVE-2026-24819", "24819"] }],
        },
        {
          id: "impact", label: "3. Impact on this asset", maxWords: 60,
          checks: [
            { label: "It is internet-facing remote access", anyOf: ["internet", "remote access", "remote staff", "vpn"] },
            { label: "What it reaches: finance or HR, or the internal network", anyOf: ["finance", "hr", "internal network", "file server", "internal"] },
          ],
        },
        {
          id: "treat", label: "4. Treatment, owner, date", maxWords: 60,
          checks: [
            { label: "The fix: patch or upgrade to the vendor firmware", anyOf: ["patch", "upgrade", "7.4.6", "firmware", "update"] },
            { label: "The owner by name", anyOf: ["kovac", "daniel"] },
            { label: "A date on or before the KEV due date", anyOf: ["re:2026-07-(1[4-9]|2[0-3])", "re:\\b(1[4-9]|2[0-3])\\s+jul", "re:jul(y)?\\s+(1[4-9]|2[0-3])\\b", "re:\\b0?7/(1[4-9]|2[0-3])\\b"] },
          ],
          forbidden: [{ pattern: "re:\\baccept(ed|ing)? (the )?risk", say: "Accepting a known-exploited flaw on the only remote-access gateway needs a compensating control and a named executive, and the KEV due date still applies. The treatment here is to fix it." }],
        },
      ],
      hint: "Each part has one fact in the artifacts that makes it specific: the actor, the CVE, what the gateway reaches, the owner and the KEV due date.",
      where: "Threat: Ember Lynx scanning since 2026-07-08. Vulnerability: CVE-2026-24819. Impact: internet-facing VPN for 1,400 staff that reaches finance and HR. Treatment: firmware 7.4.6, Daniel Kovac, by 2026-07-21 (the Tuesday window before the 2026-07-23 KEV due date).",
      worked: "**Threat:** Ember Lynx, a ransomware affiliate, has mass-scanned for this flaw since 8 July and reuses stolen VPN sessions. **Vulnerability:** CVE-2026-24819 (CWE-287), authenticated users can read other sessions; on CISA's KEV list. **Impact:** the internet-facing VPN for 1,400 staff reaches the finance VLAN and HR file servers; a stolen session is a way into both. **Treatment:** upgrade to firmware 7.4.6 in the Tuesday 21 July window; owner Daniel Kovac; due no later than 23 July (KEV due date).",
      debrief: "This is risk as an organization records it: threat times vulnerability times impact, written about one asset, with a named owner and a date someone will check. The CVSS score of 6.5 appears nowhere in the decision, and that is the point of this room: the score describes the flaw, the register entry describes your risk.",
      solution: { slots: {
        threat: "Ember Lynx, a ransomware affiliate, is actively exploiting and mass-scanning for this flaw since 8 July.",
        vuln: "CVE-2026-24819: authenticated users can read other users' VPN sessions.",
        impact: "SRV-EDGE-VPN02 is the internet-facing remote access gateway for 1,400 staff and reaches the finance VLAN and HR file servers.",
        treat: "Upgrade to firmware 7.4.6 in the 2026-07-21 window; owner Daniel Kovac; due by the KEV date 2026-07-23.",
      } },
    },
  ],
};

const EXPORT = [
  "Tenable Vulnerability Management export, open findings, week of 2026-07-14 (one row per finding)",
  "",
  "host         plugin  cve             cvss3  epss   kev  kev_due     exploit",
  "WEB-DEV03    251004  CVE-2026-30112  9.8    0.02   no   -           false",
  "PAY-API01    249877  CVE-2026-21455  7.2    0.91   yes  2026-07-30  true",
  "HR-FS02      250318  CVE-2026-27760  8.1    0.05   no   -           false",
  "MAIL-GW01    248102  CVE-2026-19904  5.3    0.40   no   -           true",
  "PRN-FL3-02   252660  CVE-2026-31873  9.1    0.01   no   -           false",
].join("\n");

const INVENTORY = [
  "Asset inventory (role, exposure, data class)",
  "WEB-DEV03    lab web server, internal only, test data, rebuilt weekly",
  "PAY-API01    payment API, internet-facing, cardholder data",
  "HR-FS02      HR file share, internal, personal data",
  "MAIL-GW01    mail gateway, internet-facing, mail in transit (the flaw leaks the version banner)",
  "PRN-FL3-02   floor printer, isolated printer VLAN, no stored data",
].join("\n");

export const RISKFUND_RANK: MissionTask = {
  type: "mission",
  id: "riskfund-m3",
  heading: "Rank This Week's Findings From the Export",
  mentor: "Marta Novak, Risk and Vulnerability Lead",
  story: "Monday's vulnerability meeting starts from the scanner export and the asset inventory, not from a sorted CVSS column. Marta wants your ranking before she walks in.",
  objective: "Pick the finding to fix first, read its outside deadline, and name the high-scoring findings that can wait for the normal cycle.",
  artifacts: [
    { id: "export", title: "Scanner export", format: "mono", body: EXPORT },
    { id: "inv", title: "Asset inventory", format: "mono", body: INVENTORY },
  ],
  steps: [
    {
      kind: "fields", id: "rank", xp: 40,
      prompt: "**Rank with context, not with the score.**\n1. For each row, weigh threat (EPSS, KEV, exploit), exposure and data.\n2. Pick the finding to fix first.\n3. Read its outside deadline.\n4. Name the findings scored 9 or higher that can safely wait.",
      artifactIds: ["export", "inv"],
      fields: [
        {
          id: "first", label: "Fix first (escalate today)", format: "choice", options: ["WEB-DEV03", "PAY-API01", "HR-FS02", "MAIL-GW01", "PRN-FL3-02"], accept: ["PAY-API01"],
          coach: "Which row combines active exploitation, internet exposure and the most sensitive data?",
          traps: [{ value: "WEB-DEV03", say: "WEB-DEV03 has the highest CVSS, but EPSS 0.02, no known exploitation, an internal lab with test data. The score describes the flaw, not your risk." }],
        },
        { id: "due", label: "Its outside deadline (YYYY-MM-DD)", format: "text", accept: ["2026-07-30", "re:^30 jul(y)? 2026$", "re:^jul(y)? 30,? 2026$"], coach: "Read kev_due on that row." },
        {
          id: "wait", label: "Scored 9 or higher, but can wait for the normal cycle (comma-separated hosts)", format: "set", item: "text", accept: ["WEB-DEV03", "PRN-FL3-02"],
          coach: "Two rows score 9 or higher. Read their EPSS, KEV and what the inventory says about where they sit and what they hold.",
        },
      ],
      hint: "Threat x vulnerability x impact: a lower score on an exposed, exploited, data-rich asset outranks a high score on an isolated, empty one.",
      where: "Read four columns per row before the CVSS score: KEV (and its due date), EPSS, exposure and data. The rows that fail all four wait, whatever their score.",
      worked: "Fix first: **PAY-API01**, KEV-listed with a due date of **2026-07-30**, EPSS 0.91, internet-facing with cardholder data. **WEB-DEV03** and **PRN-FL3-02** score 9.8 and 9.1 but have no known exploitation and sit on internal or isolated assets with no real data: normal cycle.",
      debrief: "A CVSS-sorted list would have put PAY-API01 fourth. CISA's KEV catalog and EPSS add the threat side the base score leaves out, and the inventory adds the impact side. Write the reason next to each ranking: the meeting will ask why a 9.8 waits.",
    },
  ],
};

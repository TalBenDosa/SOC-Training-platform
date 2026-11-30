/**
 * The hint tiers of the solo dashboard's "Stuck?" panel (HintPanel.tsx), as pure data and derivations.
 * Stage B2: the story never reaches the browser, so the Tier 2 tactic and Tier 3 source category are
 * derived on the server (GET /api/dashboard/shift/[id]/hint) from the training's current (newest dealt)
 * attack, whether or not its rows are on screen yet (PRO-023), and only when the learner asks for that tier. Pure, so the route and the panel share it.
 */
import { techniqueById } from "@/lib/mitre/attack";
import type { LogSource, Severity, TelemetryEvent } from "@/lib/sim/types";

// ── Tier 2: tactic → methodology guidance (never the technique id / IOC) ──────
// Priority order: the most investigation-guiding tactic present wins, so a
// multi-stage story points the student at its meaty middle, not "Initial Access".
export const TACTIC_PRIORITY: string[] = [
  "TA0040", // Impact
  "TA0010", // Exfiltration
  "TA0006", // Credential Access
  "TA0004", // Privilege Escalation
  "TA0008", // Lateral Movement
  "TA0003", // Persistence
  "TA0011", // Command and Control
  "TA0009", // Collection
  "TA0112", // Defense Impairment
  "TA0005", // Stealth
  "TA0007", // Discovery
  "TA0002", // Execution
  "TA0001", // Initial Access
];

export const TACTIC_HINT: Record<string, string> = {
  TA0040: "This attack builds toward impact (encryption, destruction, or resource hijacking). Find the most damaging-looking event, then trace backwards to how it started.",
  TA0010: "This involves data exfiltration - focus on unusually large or unusual-destination outbound transfers, uploads, or email flows.",
  TA0006: "This involves credential access - focus on authentication, identity, and secrets-store events (failed/odd logons, MFA, credential dumping, token or vault activity).",
  TA0004: "This involves privilege escalation - watch for a normal account or process suddenly gaining elevated rights.",
  TA0008: "This involves lateral movement - follow the same identity or host as it appears across more than one system.",
  TA0003: "The attacker sets up persistence - look for new accounts, scheduled tasks, services, run keys, or mailbox rules being created.",
  TA0011: "This involves command-and-control - focus on repeated or beaconing outbound connections to an unfamiliar destination.",
  TA0009: "This involves data collection - look for staging, bulk file access, or new mail-forwarding / inbox rules.",
  TA0112: "The attacker tries to impair defenses: watch for cleared or disabled logs, stopped or tampered security tooling, and weakened firewall or auth controls.",
  TA0005: "The attacker tries to stay hidden: watch for a process masquerading under a trusted name, obfuscated commands, or signed system binaries proxying execution.",
  TA0007: "This involves discovery - look for enumeration of accounts, hosts, groups, or the network.",
  TA0002: "This involves code execution - focus on unusual process launches and, crucially, their parent processes.",
  TA0001: "Start at the entry point - focus on how the first foothold was gained (a phishing email, an exploit, or valid stolen accounts).",
};

// ── Tier 3: source → category (never the exact host / IP / user) ──────────────
export type SourceCategory = "identity" | "endpoint" | "cloud" | "network" | "email" | "data" | "security tooling";

export const SOURCE_CATEGORY: Partial<Record<LogSource, SourceCategory>> = {
  ad: "identity", okta: "identity", iam: "identity", mfa: "identity",
  edr: "endpoint", sysmon: "endpoint", av: "endpoint", windows_security: "endpoint", linux_audit: "endpoint",
  o365: "cloud", gws: "cloud", cloudtrail: "cloud", cloud_azure: "cloud", cloud_gcp: "cloud",
  sharepoint: "cloud", teams: "cloud", k8s_audit: "cloud",
  firewall: "network", ids: "network", vpn: "network", proxy: "network", dns: "network",
  dhcp: "network", nac: "network", waf: "network", web_server: "network",
  exchange: "email", email_gateway: "email",
  dlp: "data", db_monitor: "data",
  ueba: "security tooling", threat_intel: "security tooling", siem: "security tooling", soar: "security tooling",
};

export const CATEGORY_HINT: Record<SourceCategory, string> = {
  identity: "The key evidence sits on an identity source (Active Directory / Okta / Azure AD / MFA). Concentrate your reading there.",
  endpoint: "The key evidence sits on an endpoint source (EDR / Sysmon / AV). Concentrate on the host telemetry.",
  cloud: "The key evidence sits on a cloud or SaaS source (O365 / CloudTrail / Azure / GCP). Concentrate your reading there.",
  network: "The key evidence sits on a network source (firewall / proxy / VPN / DNS). Follow the traffic.",
  email: "The key evidence sits on an email source (mail gateway / Exchange). Start from the message flow.",
  data: "The key evidence sits on a data-security source (DLP / database monitoring). Follow the data movement.",
  "security tooling": "The key evidence surfaces in a security-analytics source (UEBA / threat intel). Pivot from the flagged entity.",
};

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5, high: 4, medium: 3, low: 2, informational: 1,
};

/** Derive the highest-priority tactic present in the story (by technique ids). */
export function deriveTactic(story: { mitre: string[] } | null): string | null {
  if (!story) return null;
  const present = new Set<string>();
  for (const t of story.mitre) {
    const tech = techniqueById(t);
    if (tech?.tactic) present.add(tech.tactic);
    tech?.tactics?.forEach((x) => present.add(x));
  }
  for (const id of TACTIC_PRIORITY) if (present.has(id)) return id;
  return null;
}

/** Derive the source category of the story's most significant (detection / most severe) event. */
export function deriveCategory(story: { events: TelemetryEvent[] } | null): SourceCategory | null {
  if (!story || story.events.length === 0) return null;
  let best = story.events[0];
  let bestScore = -1;
  for (const e of story.events) {
    const score = (e.is_detection ? 100 : 0) + (e.severity ? SEVERITY_RANK[e.severity] : 0);
    if (score > bestScore) { bestScore = score; best = e; }
  }
  return SOURCE_CATEGORY[best.source] ?? null;
}


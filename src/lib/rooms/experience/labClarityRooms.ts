/**
 * Rooms whose labs have passed the lab-clarity pass (learner feedback, 2026-11-24: "I did not
 * understand what the lab is for"). For every room here, labClarity.test.ts requires each lab to
 * carry `teaches` (why the lab exists) and a `primer` (what to know first, with a worked example).
 * When every room is listed, the test switches to all rooms.
 *
 * MERGE-SAFE REGISTRY: one room id per line (merge=union in .gitattributes).
 */
export const LAB_CLARITY_ROOMS: ReadonlySet<string> = new Set([
  "sharepoint-teams-monitoring",
  "llm-api-access-monitoring",
  "ai-incident-response-process",
  "ai-incident-log-investigation",
  "ai-siem-source-integration",
  "ai-detection-rules",
  "ai-threat-use-cases",
  "ai-data-leakage-analysis",
  "ai-unauthorized-data-access",
  "anomalous-function-calling",
  "ai-agent-activity-monitoring",
  "prompt-injection-detection",
  "ai-api-key-abuse",
  "enterprise-ai-anomalous-use",
  "shadow-ai-detection",
  "ai-user-activity-monitoring",
  "elastic-stack-investigation",
  "network-detection-signatures",
  "hostile-javascript-analysis",
  "malware-code-reading-debugging",
  "windows-event-logs-at-scale",
  "ad-weak-spots",
  "packet-capture-cli-and-decryption",
  "network-anomaly-recognition",
  "cold-bastion",
  "quiet-installer",
  "loud-neighbour",
  "second-svchost",
  "downloads-folder",
  "paste-trap",
  "plugin-night",
  "directory-notes",
  "quiet-installer-returns",
  "plugin-night-day-after",
  "remittance-thread",
  "statement-run",
  "edge-firewall-drill",
  "logon-trail-drill",
  "siem-queue-drill",
  "forge-run-keys",
  "forge-spray-morning",
]);

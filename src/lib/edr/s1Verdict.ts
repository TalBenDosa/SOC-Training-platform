/**
 * The SentinelOne threat verdict (threatInfo.confidenceLevel) a record carries, from the agent's policy mode and
 * whether the threat was mitigated. One rule for every SentinelOne threat the platform prints, authored (re-homed
 * to SentinelOne in attackStories reshapeEdrRaw) or engine-added (sentinelone.ts threat), so two alerts on one
 * host never disagree about what the policy does (TSA-051, TSA-064).
 *
 *  - Protect mode (the platform's agents, AGENT_MODE in sentinelone.ts): SentinelOne kills and quarantines a
 *    "malicious" threat by itself; only a "suspicious" one is left for review (default policy: Malicious =
 *    Protect, Suspicious = Detect). A threat left not mitigated is therefore "suspicious"; a mitigated one is
 *    "malicious".
 *  - Detect mode: the agent acts on nothing, so a "malicious" threat can stay not mitigated (Elastic sample:
 *    confidenceLevel malicious, mitigationStatus not_mitigated, agentMitigationMode detect).
 *
 * Sources: https://raw.githubusercontent.com/elastic/integrations/main/packages/sentinel_one/data_stream/threat/sample_event.json ;
 * https://docs.datadoghq.com/security/default_rules/def-000-85o/ (malicious / suspicious meaning); SentinelOne's
 * policy docs are portal-only, partner docs agree: https://helpdesk.sherweb.com/en-US/knowledge-base/articles/KA-03929 ,
 * https://support.guardz.com/en/articles/10823885-mitigation-and-threat-actions
 *
 * Pure (no imports), safe for client code.
 */
export type S1MitigationMode = "protect" | "detect";
export type S1Confidence = "malicious" | "suspicious";

export function s1ConfidenceLevel(mitigated: boolean, mode: S1MitigationMode = "protect"): S1Confidence {
  if (mitigated) return "malicious";
  return mode === "protect" ? "suspicious" : "malicious";
}

/**
 * The product-specific keys of an EDR alert's raw block (TSA-057).
 *
 * An alert the engine adds (edrAlertsEveryHost.ts) and a benign-positive EDR alert (team/fpAlerts.ts) used to carry
 * Defender keys (mde.Category, mde.DetectionSource, mde.EvidenceRole, mde.IncidentId, mde.DeviceName, mde.SHA256)
 * on every session, also where the endpoint runs CrowdStrike, SentinelOne or Sophos, and a Defender incident number
 * drawn at random per row. Now the block names only what the session's own product records for a detect-only
 * behavioural alert, with that product's documented field names, and the same values its native record prints:
 *
 *  - Microsoft Defender for Endpoint: AlertInfo.Category, AlertInfo / AlertEvidence.DetectionSource,
 *    AlertEvidence.EvidenceRole, DeviceName, SHA256, and the Defender incident the alert is correlated into
 *    (incidentId of the Incidents API).
 *    https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertinfo-table
 *    https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table
 *    https://learn.microsoft.com/en-us/defender-xdr/api-list-incidents
 *  - CrowdStrike Falcon: the DetectionSummaryEvent columns ComputerName, SHA256String, PatternDispositionValue and
 *    PatternDispositionDescription (0 / "Detection, standard detection." = detected, not prevented). The alert's
 *    grouping (aggregate_id) is derived by the native record itself (sources/crowdstrike.ts), not repeated here.
 *    https://www.elastic.co/docs/reference/integrations/crowdstrike (falcon data stream, DetectionSummaryEvent)
 *  - SentinelOne: the Threats API item's agentRealtimeInfo.agentComputerName and threatInfo.sha256,
 *    threatInfo.detectionType ("dynamic" = behavioural), threatInfo.incidentStatus ("unresolved") and
 *    threatInfo.analystVerdict ("undefined" until an analyst sets one), the values sources/sentinelone.ts prints.
 *    The storyline the threat belongs to is derived by the native record (threatInfo.storyline).
 *    https://www.elastic.co/docs/reference/integrations/sentinel_one (threat data stream)
 *  - Sophos Central: the SIEM Integration API event's location (host), endpoint_type ("computer" / "server"),
 *    severity and appSha256, as sources/sophos.ts prints them.
 *    https://developer.sophos.com/docs/siem-v1/1/routes/events/get
 *  - Any other product: neutral ECS keys only (host.name, event.kind, event.category), never another vendor's.
 *    https://www.elastic.co/guide/en/ecs/current/ecs-allowed-values-event-category.html
 *
 * Pure (no server imports).
 */
import { isServer } from "@/lib/logs/native/sources/_edr_mde_sophos_common";

export type EdrProduct = "mde" | "crowdstrike" | "sentinelone" | "sophos" | "other";

/** The session's EDR product from its id (stack.edr) or its label (PRODUCT_LABEL, a company profile's architecture). */
export function edrProductOf(vendor: string | undefined): EdrProduct {
  const v = (vendor ?? "").toLowerCase();
  if (/^mde$|defender for endpoint|defender atp|microsoft defender/.test(v)) return "mde";
  if (/crowdstrike|falcon/.test(v)) return "crowdstrike";
  if (/sentinel ?one|^s1$/.test(v)) return "sentinelone";
  if (/sophos|intercept x/.test(v)) return "sophos";
  return "other";
}

/** The Defender keys a relabelled alert may carry: removed where the session's product is not Defender. */
export const MDE_ALERT_KEYS = ["mde.Category", "mde.DetectionSource", "mde.EvidenceRole", "mde.IncidentId", "mde.DeviceName", "mde.SHA256"] as const;

export interface AlertKeyFacts {
  host: string;
  /** Defender's AlertInfo.Category token (Execution, CredentialAccess, SuspiciousActivity, ...). */
  category: string;
  /** Lower-case severity of the alert (low / medium / high). */
  severity: string;
  sha256?: string;
  /** The Defender incident number the alert is correlated into (Defender only). */
  mdeIncidentId?: string;
  /** Defender AlertEvidence.DetectionSource ("EDR" for a behavioural detection). */
  detectionSource?: string;
}

/** The product's own keys for a detect-only behavioural alert on `host`. */
export function productAlertKeys(product: EdrProduct, f: AlertKeyFacts): Record<string, unknown> {
  const sev = (f.severity || "medium").toLowerCase();
  switch (product) {
    case "mde":
      return {
        "mde.Category": f.category,
        "mde.DetectionSource": f.detectionSource ?? "EDR",
        "mde.EvidenceRole": "Impacted",
        ...(f.mdeIncidentId ? { "mde.IncidentId": f.mdeIncidentId } : {}),
        "mde.DeviceName": f.host,
        ...(f.sha256 ? { "mde.SHA256": f.sha256 } : {}),
      };
    case "crowdstrike":
      return {
        "crowdstrike.ComputerName": f.host,
        ...(f.sha256 ? { "crowdstrike.SHA256String": f.sha256 } : {}),
        "crowdstrike.PatternDispositionValue": "0",
        "crowdstrike.PatternDispositionDescription": "Detection, standard detection.",
      };
    case "sentinelone":
      return {
        "s1.agent.computerName": f.host,
        ...(f.sha256 ? { "s1.threat.sha256": f.sha256 } : {}),
        "s1.threat.detectionType": "dynamic",
        "s1.threat.incidentStatus": "unresolved",
        "s1.threat.analystVerdict": "undefined",
      };
    case "sophos":
      return {
        "sophos.location": f.host,
        ...(f.sha256 ? { "sophos.appSha256": f.sha256 } : {}),
        "sophos.endpoint_type": isServer(f.host) ? "server" : "computer",
        "sophos.severity": sev === "critical" ? "critical" : sev === "high" ? "high" : sev === "low" || sev === "informational" ? "low" : "medium",
      };
    default:
      return { "host.name": f.host, "event.kind": "alert", "event.category": "intrusion_detection" };
  }
}

/**
 * An alert written as Defender (sim/emitters/mde mdeAlert) shown on another product: its Defender keys give way to
 * that product's own. On a Defender session the block is returned as it is.
 */
export function withProductAlertKeys(raw: Record<string, unknown>, product: EdrProduct, severity: string): Record<string, unknown> {
  if (product === "mde") return raw;
  const host = String(raw["mde.DeviceName"] ?? raw["DeviceName"] ?? "");
  // The process's own hash only: an authored Defender alert's SHA256 may be the file it is about, and a Falcon
  // DetectionSummaryEvent's SHA256String is the triggering process's hash (edr-normalize reads it as such).
  const sha = raw["process.hash.sha256"];
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) if (!(MDE_ALERT_KEYS as readonly string[]).includes(k)) out[k] = v;
  return { ...productAlertKeys(product, { host, category: String(raw["mde.Category"] ?? ""), severity, sha256: typeof sha === "string" ? sha : undefined }), ...out };
}

/** Event types of an EDR / AV alert row (the rows whose raw block carries alert keys). */
const ALERT_TYPES = new Set(["edr_alert", "av_detection", "av_quarantine", "av_blocked"]);

/**
 * An EDR alert row relabelled to the session's product (logs/native applyStack): an alert authored as Defender and
 * shown as CrowdStrike, SentinelOne or Sophos loses its Defender alert keys for that product's own. mde.AlertTitle
 * stays (the authored title every native renderer turns into its own alert name). Any other row, a Defender session,
 * or a block with no Defender alert key is returned as it is (so a second pass changes nothing).
 */
export function relabelAlertRaw<T extends { event_type?: string; severity?: string; raw?: Record<string, unknown> }>(ev: T, productId: string | undefined): T {
  const product = edrProductOf(productId);
  if (product === "mde" || product === "other" || !ev.raw || !ALERT_TYPES.has(ev.event_type ?? "")) return ev;
  if (!MDE_ALERT_KEYS.some(k => k in ev.raw!)) return ev;
  return { ...ev, raw: withProductAlertKeys(ev.raw, product, ev.severity ?? "medium") };
}

/** A stable Defender incident number for one incident on one host: the same for every alert of it, 4000-9799. */
export function mdeIncidentNumber(incident: string, host: string): string {
  let x = 2166136261;
  for (const ch of `${incident}|${host.split(".")[0].toLowerCase()}`) { x ^= ch.charCodeAt(0); x = Math.imul(x, 16777619); }
  return String(4000 + ((x >>> 0) % 5800));
}

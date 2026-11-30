/**
 * Would a real product tag this log with an ATT&CK technique?
 *
 * Detections do — an EDR alert, an IDS/WAF signature, a SIEM correlation, a UEBA
 * anomaly, a DLP policy match. A raw log does not: a firewall allow, a process
 * creation, a sign-in carry no technique. Showing one there (the MITRE badge, a
 * technique-specific rule name) marked attack logs apart from the noise — about 80 %
 * of attack rows against 4 % of benign rows — so the analyst could read the answer
 * off the tag instead of the evidence (QA H1, 2026-10-02).
 */
const DETECTION_SOURCES = new Set(["siem", "ueba", "ids", "waf", "dlp", "threat_intel"]);
const DETECTION_TYPES = /alert|detection|threat|quarantine|^av_|ids|ips|risk|anomal|malware|ransom/i;

/**
 * Products whose records are raw audit telemetry. A story may mark one of their rows as the row its SIEM rule fires
 * on (is_detection, the row a SOC is paged on), but the record itself is no alert: in a Team Training feed it carries
 * no detection flag and no technique, like every other row of its source (QA 2026-11-30: the tag marked one row of a
 * story in a source whose ordinary rows never have one).
 */
export const RAW_AUDIT_VENDORS: ReadonlySet<string> = new Set(["GCP Cloud Audit Logs", "Kubernetes Audit", "AWS CloudTrail"]);

export function mitreVisible(ev: { source?: string; event_type?: string; is_detection?: boolean }): boolean {
  if (ev.is_detection) return true;
  if (ev.source && DETECTION_SOURCES.has(ev.source)) return true;
  return DETECTION_TYPES.test(ev.event_type ?? "");
}

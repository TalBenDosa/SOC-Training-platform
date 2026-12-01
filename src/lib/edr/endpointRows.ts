/**
 * Which feed rows are endpoint rows and endpoint detections (the solo EDR's scope and its "new detections" count).
 * Dependency-free so the feed and the page import it without the case builder.
 */
import type { WireRow } from "@/app/(app)/dashboard/wireRow";

/** Feed sources the endpoint console reads (the sensor's own telemetry and the host's own logs). */
export const ENDPOINT_FEED_SOURCES: ReadonlySet<string> = new Set(["edr", "sysmon", "av", "windows_security", "linux_audit"]);
/** Sources whose detections are the endpoint product's own alerts (the "new EDR detections" count). */
export const EDR_ALERT_SOURCES: ReadonlySet<string> = new Set(["edr", "av"]);

export type FeedRow = Pick<WireRow, "source" | "hostname" | "is_detection"> & Partial<WireRow>;

/** An endpoint row of the feed: it has a host and comes from an endpoint source. */
export const isEndpointRow = (r: FeedRow): boolean => !!r.hostname && ENDPOINT_FEED_SOURCES.has(r.source);
/** An endpoint row the feed marks as a detection (it carries a technique in the feed). */
export const isEndpointDetection = (r: FeedRow): boolean => isEndpointRow(r) && !!r.is_detection;
/** A detection the EDR product itself raised (the dashboard's "new EDR detections" count). */
export const isEdrAlert = (r: FeedRow): boolean => isEndpointDetection(r) && EDR_ALERT_SOURCES.has(r.source);

/** Host names compare case-insensitively (a SIEM prints WS-01, a sensor ws-01). */
export const hostKey = (h: string | null | undefined): string => (h ?? "").trim().toLowerCase();


/**
 * The dashboard's "new EDR detections" count (CODE-305): the EDR product's own alerts (isEdrAlert: an alert from
 * the EDR / its antivirus, not a SIEM rule on Windows Security, Sysmon or auditd) that ARRIVED since the console
 * was last opened (`seen`: the ids of those in the feed then), noise and attack alike. Counted by row, never by
 * event time: a row's time is when it happened, earlier than when the feed received it, so a time cut-off misses
 * rows that arrive late.
 */
export function newEndpointDetections(rows: readonly (FeedRow & { id: string })[], seen: ReadonlySet<string>): number {
  let n = 0;
  for (const r of rows) if (isEdrAlert(r) && !seen.has(r.id)) n++;
  return n;
}
/** The ids `newEndpointDetections` counts from when the console is opened now. */
export const seenEndpointDetections = (rows: readonly (FeedRow & { id: string })[]): Set<string> =>
  new Set(rows.filter(isEdrAlert).map(r => r.id));

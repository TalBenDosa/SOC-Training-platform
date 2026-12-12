/**
 * The title an EDR alert carries in its own product, read from the native record the engine prints for it
 * (Tal, 2026-12-11: the EDR console names a detection the way the product does, not with the feed's generic
 * "Endpoint detection on HOST: image" sentence).
 *
 *  - CrowdStrike Falcon (Alerts API resource): display_name
 *  - Microsoft Defender for Endpoint (AlertInfo / AlertEvidence): Title
 *  - SentinelOne (threat): threatName and its classification
 *  - Sophos (Detections API item / SIEM event): detection_name, else the SIEM event's threat, else its name
 *
 * An engine-raised alert (edrAlertFor, edrAlertsEveryHost) has no authored name: the product names it from the
 * technique, so the title says no more than the real product would. The title is stamped as raw `alert.name`,
 * the key the EDR console (fromLiveStory detectionName) reads and no EDR renderer takes a detection name from, so
 * the native record itself is unchanged. It must be read from the record the analyst's own view renders (the same
 * row id, company, stack and identity), since some products seed their rule names from the row.
 *
 * Server only in practice: it loads the whole native engine (the shift builders and the solo wire call it).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { Stack } from "@/lib/logs/native/stack";
import type { NativeLog } from "@/lib/logs/native/types";
import { nativeView, type NativeIdentity } from "@/lib/logs/native";

/** The first value of `key` anywhere in a nested record (breadth first). */
function find(rec: unknown, key: string): unknown {
  const queue: unknown[] = [rec];
  while (queue.length) {
    const o = queue.shift();
    if (!o || typeof o !== "object") continue;
    if (!Array.isArray(o) && key in (o as Record<string, unknown>)) {
      const v = (o as Record<string, unknown>)[key];
      if (v !== null && v !== undefined && v !== "") return v;
    }
    for (const v of Array.isArray(o) ? o : Object.values(o as Record<string, unknown>)) if (v && typeof v === "object") queue.push(v);
  }
  return undefined;
}
const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : undefined);

/** The product's own alert title in a native EDR record, or undefined when the record is not an EDR alert. */
export function titleOfNativeLog(log: Pick<NativeLog, "sourceId" | "record"> | null | undefined): string | undefined {
  if (!log) return undefined;
  const r = log.record;
  switch (log.sourceId) {
    case "crowdstrike": return str(find(r, "display_name"));
    case "mde": return str(find(r, "Title"));
    case "sentinelone": {
      const name = str(find(r, "threatName"));
      const cls = str(find(r, "classification"));
      return name ? (cls ? `${name} (${cls})` : name) : undefined;
    }
    case "sophos": {
      // TSA-053: a Detections API item names the rule in rawData.detection_name; a Sophos Central SIEM event
      // (Event::Endpoint::CoreBehavioralDetection, Event::Endpoint::Threat::Detected) has none and names the
      // threat in its top-level `threat`, with the console sentence in `name`.
      const top = r && typeof r === "object" ? r as Record<string, unknown> : {};
      return str(find(r, "detection_name")) ?? str(top.threat) ?? str(top.name);
    }
    default: return undefined;
  }
}

/** The product's own title of this alert row, as the analyst's view renders it. */
export function nativeAlertTitle(ev: TelemetryEvent, companyId: string, stack?: Stack, identity?: NativeIdentity): string | undefined {
  try { return titleOfNativeLog(nativeView(ev, companyId, stack, identity)?.log); } catch { return undefined; }
}

/** The alert row with its product title stamped where the EDR console reads it (raw `alert.name`). */
export function withNativeAlertTitle<T extends TelemetryEvent>(ev: T, title: string | undefined): T {
  return title ? { ...ev, raw: { ...(ev.raw ?? {}), "alert.name": title } } : ev;
}

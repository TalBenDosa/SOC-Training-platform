/**
 * Stage B2: what one feed row looks like in the browser. The server (src/lib/dashboard/feedWire.ts) builds
 * every row, attack and noise alike, with exactly these keys, an opaque id and no answer field: no
 * verdict, baseline flag, FP explanation, IT answer, incident id, tier, story id or authored description.
 * A technique is present only where a real product tags the row (a detection, mitreVisible).
 * Type-only and dependency-light, so client components import it freely.
 */
import type { LiveEvent } from "./liveEventEnrich";
import type { NativeView } from "@/lib/logs/native/NativeLogContext";

/** Every key a wire row carries (a missing value is null, never an absent key). */
export const WIRE_KEYS = [
  "id", "ts", "source", "feed_source", "vendor", "event_type", "severity", "hostname", "asset_id",
  "user", "user_email", "user_title", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "geo",
  "process", "file", "network", "registry", "dns", "authentication", "cloud", "rule", "raw",
  "ruleLevel", "ruleId", "displayDescription", "mitre_technique", "mitre_tactic", "is_detection", "it_check", "native", "edr_pop",
] as const;

/** Keys that must never reach the browser on a solo row. */
export const TRUTH_KEYS = [
  "expected_verdict", "fp_explanation", "blend_note", "is_baseline", "it_verify_result", "it_verify_message", "it_context",
  "incident_id", "tier", "edr_scope", "description", "storyId", "story_id", "family", "attack_name",
] as const;

/** A feed row as the browser holds it. Structurally a LiveEvent (the feed components take it as one). */
export type WireRow = LiveEvent & {
  /** The row in its product's own format, rendered on the server. */
  native: NativeView | null;
  /** The row offers "Verify with IT" (the answer stays on the server). */
  it_check: boolean;
  /**
   * Why the EDR alert interrupts the analyst (the red pop-up), from what the product recorded: it killed,
   * quarantined or blocked, it isolated the device, or it saw an active critical threat. Null for every other row.
   */
  edr_pop: "killed" | "quarantined" | "blocked" | "isolated" | "active" | null;
};

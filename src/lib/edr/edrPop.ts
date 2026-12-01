/**
 * Which EDR alerts interrupt the analyst with the red pop-up (Tal, 2026-12-01): not every EDR event, only the
 * ones a real SOC is paged for. A High or Critical detection where the product acted on the host (it killed a
 * process, blocked or quarantined a file), any device the product isolated, or a High or Critical detection it
 * did not stop (detect-only: the threat is active). Research brief: docs/dashboard-ops/2026-12-01-edr-popup. Read from what the product itself recorded (the row's native action
 * fields, edr-normalize actionOf) and its severity, never from the story, so noise and attack are judged alike.
 * Server only (the feed sanitizer sends the result as `edr_pop`).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { edrFacts } from "@/lib/logs/native/sources/edr-normalize";
import { isEdrAlertRow } from "./processStart";

export type EdrPop = "killed" | "quarantined" | "blocked" | "isolated" | "active";

/** The device was network-contained by the product (Falcon NetworkContainmentState, MDE / S1 isolation). */
function isolated(raw: Record<string, unknown>): boolean {
  const v = [raw["crowdstrike.NetworkContainmentState"], raw["device.isolation"], raw["s1.agent.networkStatus"], raw["mde.isolation"], raw["isolation.status"]]
    .map(x => String(x ?? "").toLowerCase());
  return v.some(t => /^(contained|isolated|disconnected)$/.test(t));
}

/** Why this row pops, or null when it stays a row in the feed. */
export function edrPopOf(ev: TelemetryEvent): EdrPop | null {
  if (!isEdrAlertRow(ev) || !ev.hostname) return null;
  const raw = (ev.raw ?? {}) as Record<string, unknown>;
  // An isolation takes a business device offline: always in front of the analyst.
  if (isolated(raw)) return "isolated";
  // Like a real SOC's paging rule (MDE notification rules by severity, Falcon / S1 / Sophos consoles): High and
  // Critical interrupt; Low and Medium (PUA, adware, routine admin tooling) stay in the queue, handled or not.
  if (!/^(high|critical)$/i.test(ev.severity ?? "")) return null;
  let action: string | undefined;
  try { action = edrFacts(ev).detection?.action; } catch { action = undefined; }
  if (action === "killed" || action === "quarantined" || action === "blocked") return action;
  // Detect-only (Falcon disposition 0, S1 not_mitigated, MDE "Detected", Sophos not cleaned): the threat is active.
  return "active";
}

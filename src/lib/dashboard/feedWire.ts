/**
 * Stage B2: the one sanitizer every solo feed row passes through on its way to the browser (SEC-001, SEC-003,
 * INT-001, LOG-027). Story rows and noise rows leave with the same key set (WIRE_KEYS, a missing value is
 * null), an opaque id that names nothing, the row's time moved to the browser's clock, its native record
 * rendered here, and no answer field. Server only.
 */
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { mitreVisible } from "@/lib/sim/mitreVisible";
import { itVerifyApplies } from "@/lib/sim/itVerify";
import { nativeView } from "@/lib/logs/native";
import { edrPopOf } from "@/lib/edr/edrPop";
import { titleOfNativeLog, withNativeAlertTitle } from "@/lib/edr/nativeAlertTitle";
import type { LiveEvent } from "@/app/(app)/dashboard/liveEventEnrich";
import { WIRE_KEYS, type WireRow } from "@/app/(app)/dashboard/wireRow";
import type { TimelineRow } from "./shiftTimeline";

/** The answer-free row the browser receives. `delta` moves the row from the timeline frame to wall time. */
export function toWire(row: TimelineRow, company: string, delta: number): WireRow {
  const truth = row.event;
  const at = Date.parse(truth.ts ?? "");
  let moved: LiveEvent = Number.isFinite(at) ? withRebasedTime(truth, new Date(at + delta).toISOString()) : truth;
  let native: WireRow["native"] = null;
  try { native = nativeView(moved, company, {}); } catch { native = null; }
  // The EDR's own alert on an endpoint step (processStart.ts edrAlertFor) carries no authored name: the EDR
  // console names it with the title its product prints in this very record (nativeAlertTitle.ts).
  if (/_edralert$/.test(truth.id ?? "")) moved = withNativeAlertTitle(moved, titleOfNativeLog(native?.log));
  // A technique is shown only where a real product tags the log (a detection): never on a raw log (QA H1).
  const tagged = mitreVisible(truth);
  const src: Record<string, unknown> = {
    ...moved,
    id: row.key,
    mitre_technique: tagged ? truth.mitre_technique ?? null : null,
    mitre_tactic: tagged ? truth.mitre_tactic ?? null : null,
    is_detection: tagged,
    // Whether the row offers the call is decided here; the answer is asked of the server (it-verify route).
    it_check: itVerifyApplies(truth),
    native,
    // The red pop-up: only what the product did or its severity, judged alike for noise and attack (edrPop.ts).
    edr_pop: tagged ? edrPopOf(truth) : null,
  };
  const out: Record<string, unknown> = {};
  for (const k of WIRE_KEYS) out[k] = src[k] === undefined ? null : src[k];
  return out as unknown as WireRow;
}

/** Shuffle a batch by its opaque ids: the order inside one response says nothing about which row is which. */
export const byKey = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

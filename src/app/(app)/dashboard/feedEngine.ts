/**
 * The solo Live Feed's pure engine helpers (no React, no "use client"): event times for a phase, a tick and
 * the clean start, the newest-first merge, and the SIEM mirror of an EDR detection. Stage B2 moved the feed
 * to the server (src/lib/dashboard/shiftTimeline.ts), which imports these; the browser hook keeps only
 * mergeByTime. Re-exported from useLiveEvents.ts for older imports.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { describeEvent } from "@/lib/sim/describeEvent";
import { sentinelAlert } from "@/lib/sim/emitters/sentinel";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { buildRuleId, ingestionDelayMs, jitteredOffset, severityBase, type LiveEvent } from "./liveEventEnrich";

/**
 * Event times for a batch that arrives together (one attack phase): spread over the
 * last minute or two and strictly in story order, the newest a few seconds before
 * now. A log is never stamped in the future - ingestion lag makes it arrive AFTER it
 * happened, not before (the old stamping added the lag to the event time).
 */
export function phaseTimes(n: number, now: number, rnd: () => number = Math.random): number[] {
  const out: number[] = new Array(n);
  let t = now - (5_000 + Math.floor(rnd() * 15_000));          // newest: 5-20 s ago
  for (let i = n - 1; i >= 0; i--) { out[i] = t; t -= 20_000 + Math.floor(rnd() * 25_000); } // 20-45 s apart
  return out;
}

/**
 * Newest first by event time (stable): a log that arrives late slots into its place, as in a SIEM. A row whose
 * id is already in the feed is not added twice (CODE-010: two answers to polls from the same cursor).
 */
export function mergeByTime<T extends { ts?: string; id?: string }>(batch: T[], prev: T[], max: number): T[] {
  const have = new Set<string>();
  for (const e of prev) if (e.id) have.add(e.id);
  const fresh = batch.filter(e => {
    if (!e.id) return true;
    if (have.has(e.id)) return false;
    have.add(e.id);
    return true;
  });
  return [...fresh, ...prev]
    .map((e, i) => { const t = Date.parse(e.ts ?? ""); return { e, i, t: Number.isFinite(t) ? t : Infinity }; })
    .sort((a, b) => b.t - a.t || a.i - b.i)
    .slice(0, max)
    .map(x => x.e);
}

/**
 * Event times for benign rows that land together on one tick: each row is
 * back-dated by its source's ingestion lag, exactly like the attack phases are,
 * so "the rows stamped right now with identical ms" no longer singles out the
 * noise from the attack (QA-DASH-7).
 */
export function benignTimes(sources: string[], now: number): number[] {
  return sources.map(s => now - ingestionDelayMs(s) - Math.floor(Math.random() * 1_000));
}

/**
 * Clean start: how many ordinary rows open a fresh shift, and their pace. The first lands within
 * 2-4 s, the rest 4-9 s apart, so roughly a minute of normal traffic builds up before the first
 * attack phase (2-3 min) and the attack still blends into a baseline.
 */
export const WARMUP_ROWS = 12;
export const warmupFirst = () => 2_000 + Math.floor(Math.random() * 2_000);
export const warmupGap = () => 4_000 + Math.floor(Math.random() * 5_000);

/**
 * Backfill times for the k-th most recent of n rows on a fresh shift: an
 * irregular (never a fixed 60s grid) cumulative offset plus a few seconds of
 * random jitter. Gaps are >= 20s and jitter < 5s, so order is preserved.
 */
export function backfillTimes(n: number, now: number, rnd: () => number = Math.random): number[] {
  const out: number[] = new Array(n);
  for (let i = 0; i < n; i++) out[i] = now - jitteredOffset(n - 1 - i) - 2_000 - Math.floor(rnd() * 3_000);
  return out;
}

/**
 * SIEM correlation mirror of an EDR detection. Real SOCs forward EDR alerts into
 * the SIEM, so an analyst working the SIEM feed sees the EDR verdict as its own
 * log line, not only in the /edr console. Generated at stream time (never a
 * static feed event) so it can't disturb the positional attack-chain split.
 *
 * Deliberately emitted at MEDIUM severity: the paired EDR event remains the
 * high/critical, gradeable primary detection, while this is a corroboration log.
 * Because the grader's feedAttackEvents gate is severity high|critical, a medium
 * mirror is never counted as a second attack, but it IS part of the serialized
 * evidence, so a student who cites the SIEM alert's host/technique is validated
 * as citing real evidence.
 *
 * The row is a Microsoft Sentinel SecurityAlert built by the shared Sentinel emitter (R1: the
 * same columns as every other Sentinel alert on the platform, no ECS-only block). Its StartTime /
 * EndTime are the detection's own time and it is generated after it, never before (R4).
 * A detection that IT will explain away (a training false positive) is forwarded too: a real
 * SIEM forwards every EDR alert, and a mirror only on real attacks told the learner the verdict
 * (R2 / R9). The mirror of a false positive keeps only its verdict, never the IT-verify material,
 * so the decoy still has one "verify with IT" row.
 */
export function siemMirror(e: LiveEvent, index: number): LiveEvent | null {
  if (e.source !== "edr") return null;
  const isDetection =
    e.is_detection === true ||
    e.event_type === "av_detection" ||
    e.event_type === "edr_alert" ||
    ((e.severity === "high" || e.severity === "critical") && !!e.mitre_technique);
  if (!isDetection) return null;
  const fp = !!(e.it_verify_result || e.fp_explanation || e.expected_verdict === "fp");

  const vendor = e.vendor ?? "EDR";
  const host = e.hostname ? ` on ${e.hostname}` : "";
  const tech = e.mitre_technique ? ` (${e.mitre_technique})` : "";
  // What the detection observably is, never the authored description, which on an
  // attack event states the conclusion the analyst is meant to reach (L-05).
  const observed = describeEvent(e);
  const desc = `SIEM correlation: ${vendor} detection ingested${host}: ${observed}${tech}`;
  const companyId = companyOfEvent(e);
  // Generated after the detection it forwards (the connector's lag), never in the future.
  const evMs = Date.parse(e.ts ?? "");
  const alertMs = Number.isFinite(evMs) ? Math.max(evMs, Math.min(evMs + 30_000 + (index % 60) * 1_000, Date.now())) : Date.now();
  const alert = sentinelAlert({
    id: `${e.id}__siem`, ts: new Date(alertMs).toISOString(), companyId,
    host: e.hostname, user: e.user_email ?? null,
    // R3: the host's own address only. A remote peer on the row (an inbound attacker) is not this host's IP.
    srcIp: e.src_ip && /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(e.src_ip) ? e.src_ip : "",
    alertName: `${vendor} endpoint detection${host}`,
    detail: observed, severity: "medium", eventType: "edr_alert",
    alertKind: /defender/i.test(vendor) ? "mde" : "scheduled",
    mitre: e.mitre_technique, tactic: e.mitre_tactic,
    startTime: e.ts, endTime: e.ts,
    extendedProperties: { "Source EDR Vendor": vendor, "Original Detection": observed },
    eventAction: "edr-alert-forwarded",
    description: desc,
  });
  const ruleId = buildRuleId({ ...e, source: "siem", event_type: "edr_alert", severity: "medium" } as TelemetryEvent, index);
  const mirror: LiveEvent = {
    ...alert,
    id: `${e.id}__siem`,
    tier: e.tier,
    ...(e.incident_id ? { incident_id: e.incident_id } : {}),
    ...(fp ? { expected_verdict: "fp" as const } : {}),
    // No top-level technique/tactic, so the mirror is NOT mapped to a kill-chain stage in
    // AttackChainBoard (it would duplicate the EDR event's card). The analyst still sees the
    // technique in the alert's Techniques / Tactics columns.
    mitre_technique: undefined,
    mitre_tactic: undefined,
    // One level per rule: the row's level is the one its rule id carries (HTS-xxxxx.<level>), never a second guess.
    ruleId,
    ruleLevel: Number(ruleId.split(".").pop()) || severityBase("medium"),
    displayDescription: desc,
  } as LiveEvent;
  return mirror;
}

/** The built-in company an event belongs to, from its mail domain (the mirror's tenant). */
function companyOfEvent(e: TelemetryEvent): string | undefined {
  const domain = e.user_email?.split("@")[1]?.toLowerCase();
  if (!domain) return undefined;
  return Object.entries(COMPANY_ASSETS).find(([, a]) => a.domain === domain)?.[0];
}


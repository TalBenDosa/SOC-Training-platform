/**
 * The process start behind an endpoint detection (Tal, 2026-12-01: "an EDR alert must be backed by logs in the
 * SIEM"). A sensor that alerts on a process (a handle open, a connection, a scheduled task, a quarantine) has
 * logged that process's creation first: Sysmon event 1, Defender DeviceProcessEvents ProcessCreated, Falcon
 * ProcessRollup2, SentinelOne / Sophos process events, auditd EXECVE. When a story's detection names a process
 * whose start the feed never carried, the timeline releases that start just before it, from the same sensor,
 * with the facts the detection itself states (pid, image, path, command line, parent, user, hash) and nothing
 * else: no invented field, no technique, no alert flag.
 *
 * Pure (no server imports).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { withRebasedTime } from "@/lib/sim/rebaseTime";

const ENDPOINT = new Set(["edr", "sysmon", "av", "windows_security", "linux_audit"]);
const START = /^(process_create|linux_execve)$/;

/** Sysmon writes these as its event 1 (process creation): the schtasks / sc / runas start is the record. */
const SYSMON_AS_START = /^(scheduled_task|privilege_escalation|service_install)$/;

/** Is this row a process-creation record (Sysmon 1, ProcessCreated, ProcessRollup2, EXECVE)? */
export function isProcessStartRow(e: Pick<TelemetryEvent, "event_type" | "source"> & { raw?: Record<string, unknown> | null }): boolean {
  if (START.test(e.event_type)) return true;
  if (e.source !== "sysmon" || !SYSMON_AS_START.test(e.event_type)) return false;
  const id = e.raw?.["winlog.event_id"] ?? e.raw?.["event.code"];
  return id === undefined || id === null || String(id) === "1";
}

/** `host|pid` of a process start row (null when the row is not one). */
export const startKey = (e: Pick<TelemetryEvent, "event_type" | "source" | "hostname" | "process"> & { raw?: Record<string, unknown> | null }): string | null =>
  isProcessStartRow(e) && e.hostname && typeof e.process?.pid === "number" ? `${e.hostname.toLowerCase()}|${e.process.pid}` : null;

/** Does this endpoint row name a process whose start a sensor logs (and is not itself that start)? */
export function needsProcessStart(e: TelemetryEvent): boolean {
  return ENDPOINT.has(e.source) && !!e.hostname && typeof e.process?.pid === "number" && !!e.process?.name && !isProcessStartRow(e);
}

/**
 * The start row of `e`'s process, `leadMs` before it (1-4 s, from the pid so no random draw moves). Same source,
 * vendor, host and user; the process object as the detection states it (minus the access target).
 */
export function processStartOf(e: TelemetryEvent): TelemetryEvent {
  const p = e.process!;
  const leadMs = 1_000 + (p.pid % 3_000);
  const at = Date.parse(e.ts);
  const ts = Number.isFinite(at) ? new Date(at - leadMs).toISOString() : e.ts;
  const { target: _t, ...proc } = p;
  const start: TelemetryEvent = {
    id: `${e.id}_start`,
    ts,
    source: e.source === "av" ? "edr" : e.source,
    ...(e.vendor ? { vendor: e.vendor } : {}),
    event_type: e.source === "linux_audit" ? "linux_execve" : "process_create",
    severity: "informational",
    ...(e.hostname ? { hostname: e.hostname } : {}),
    ...(e.asset_id ? { asset_id: e.asset_id } : {}),
    ...(e.user ? { user: e.user } : {}),
    ...(e.user_email ? { user_email: e.user_email } : {}),
    ...(e.user_title ? { user_title: e.user_title } : {}),
    ...(e.src_ip ? { src_ip: e.src_ip } : {}),
    process: proc,
    // No vendor raw of its own: the native engine renders the start from the typed fields above.
    raw: {},
    description: `${p.name} (pid ${p.pid}) started on ${e.hostname}`,
    // The start carries the detection's verdict for the grader's truth (it is the same process); never sent.
    ...(e.expected_verdict ? { expected_verdict: e.expected_verdict } : {}),
    ...(e.is_baseline ? { is_baseline: e.is_baseline } : {}),
    ...(e.fp_explanation ? { fp_explanation: e.fp_explanation } : {}),
    ...(e.tier ? { tier: e.tier } : {}),
    ...(e.incident_id ? { incident_id: e.incident_id } : {}),
  };
  return withRebasedTime(start, ts);
}

// ── The EDR's own alert on an endpoint attack (dashboard ops 2026-12-01) ──────────────────────────────────

/** Row kinds a real EDR (Falcon, Defender for Endpoint, SentinelOne, Sophos) alerts on at the first malicious step. */
const ALERTABLE = /^(process_create|linux_execve|scheduled_task|service_install|registry_set)$/;
const HIGH = /^(medium|high|critical)$/;

/** Is `e` an EDR's own alert row (an endpoint product's detection, not a raw log a SIEM rule fires on)? */
export const isEdrAlertRow = (e: Pick<TelemetryEvent, "source" | "event_type" | "is_detection">): boolean =>
  (e.source === "edr" || e.source === "av") && (!!e.is_detection || /alert|detection|quarantine|^av_/i.test(e.event_type));

/**
 * The first step of an endpoint attack a sensor alerts on: a malicious execution or persistence row the host
 * logged (process start, scheduled task, service, Run key) with its technique, naming its
 * process, at medium severity or above. A browser or Office app opening the lure is not one. Only attack rows
 * (the caller checks the row's verdict).
 */
export function isEdrTrigger(e: TelemetryEvent): boolean {
  return (e.source === "edr" || e.source === "sysmon") && ALERTABLE.test(e.event_type) && HIGH.test(e.severity ?? "")
    && !!e.mitre_technique && !!e.hostname && typeof e.process?.pid === "number" && !!e.process?.name
    && !USER_APPS.test(e.process.name);
}
/** A browser, mail or Office app opening a file is user activity, not what an EDR alerts on (a lure rendered). */
const USER_APPS = /^(msedge|chrome|firefox|iexplore|outlook|winword|excel|powerpnt|acrord32|acrobat|explorer|teams|ms-teams)\.exe$/i;

/**
 * The EDR's alert on `trigger`, from the company's EDR (`vendor`), a few seconds after it (never after `notAfter`,
 * the moment it reaches the feed). It states only what the trigger row states: host, user, process (pid, image,
 * path, command line, parent, hash), the file it ran from, the technique; the product titles it from those
 * (native engine). `index` keeps ids unique.
 */
export function edrAlertFor(trigger: TelemetryEvent, vendor: string, notAfter: number,
  as?: { technique: string; tactic: string; severity: TelemetryEvent["severity"] }): TelemetryEvent {
  const p = trigger.process!;
  const at = Date.parse(trigger.ts);
  const ts = Number.isFinite(at) ? new Date(Math.max(at + 1, Math.min(at + 2_000 + (p.pid % 4_000), notAfter))).toISOString() : trigger.ts;
  const { target: _t, ...proc } = p;
  const alert: TelemetryEvent = {
    id: `${trigger.id}_edralert`,
    ts,
    source: "edr",
    vendor,
    event_type: "edr_alert",
    severity: as?.severity ?? trigger.severity,
    ...(trigger.hostname ? { hostname: trigger.hostname } : {}),
    ...(trigger.asset_id ? { asset_id: trigger.asset_id } : {}),
    ...(trigger.user ? { user: trigger.user } : {}),
    ...(trigger.user_email ? { user_email: trigger.user_email } : {}),
    ...(trigger.user_title ? { user_title: trigger.user_title } : {}),
    ...(trigger.src_ip ? { src_ip: trigger.src_ip } : {}),
    process: proc,
    ...(trigger.file?.path ? { file: trigger.file } : {}),
    ...(trigger.registry ? { registry: trigger.registry } : {}),
    mitre_technique: as?.technique ?? trigger.mitre_technique,
    ...((as?.tactic ?? trigger.mitre_tactic) ? { mitre_tactic: as?.tactic ?? trigger.mitre_tactic } : {}),
    is_detection: true,
    raw: {},
    description: `${vendor} raised an alert on ${p.name} (pid ${p.pid}) on ${trigger.hostname}`,
    ...(trigger.expected_verdict ? { expected_verdict: trigger.expected_verdict } : {}),
    ...(trigger.tier ? { tier: trigger.tier } : {}),
    ...(trigger.incident_id ? { incident_id: trigger.incident_id } : {}),
  };
  return withRebasedTime(alert, ts);
}

// ── Benign EDR alerts in the noise (dashboard ops 2026-12-01) ─────────────────────────────────────────────

/**
 * What a real EDR raises, at low or medium severity, on ordinary work: dual-use admin and developer tools run by
 * staff. Most EDR alerts a SOC triages are of this kind; without them in the noise, any EDR alert would be the
 * attack. Keyed by image name; each is the product's behavioural technique for that tool.
 */
const BENIGN_ALERTS: Record<string, { technique: string; tactic: string; severity: "low" | "medium" }> = {
  "psexec.exe": { technique: "T1569.002", tactic: "Execution", severity: "medium" },
  "psexec64.exe": { technique: "T1569.002", tactic: "Execution", severity: "medium" },
  "wmic.exe": { technique: "T1047", tactic: "Execution", severity: "low" },
  "certutil.exe": { technique: "T1105", tactic: "Command and Control", severity: "medium" },
  "regsvr32.exe": { technique: "T1218.010", tactic: "Defense Evasion", severity: "low" },
  "rclone.exe": { technique: "T1567.002", tactic: "Exfiltration", severity: "low" },
  "ntdsutil.exe": { technique: "T1003.003", tactic: "Credential Access", severity: "medium" },
  "net.exe": { technique: "T1087.002", tactic: "Discovery", severity: "low" },
  "wireshark.exe": { technique: "T1040", tactic: "Discovery", severity: "low" },
  "msbuild.exe": { technique: "T1127.001", tactic: "Defense Evasion", severity: "low" },
  "schtasks.exe": { technique: "T1053.005", tactic: "Persistence", severity: "low" },
};
/** PowerShell is alerted on only with the switches an EDR scores (hidden window, bypass, encoded command). */
const PS_FLAGS = /(-|\/)(w(indowstyle)?\s+hidden|ep\s+bypass|executionpolicy\s+bypass|enc(odedcommand)?\s)/i;

/** The benign alert a company's EDR raises on this ordinary process start, or null. */
export function benignAlertOf(e: TelemetryEvent): { technique: string; tactic: string; severity: "low" | "medium" } | null {
  if (!(e.source === "edr" || e.source === "sysmon") || !isProcessStartRow(e) || !e.hostname || typeof e.process?.pid !== "number") return null;
  const name = (e.process.name ?? "").toLowerCase();
  if ((name === "powershell.exe" || name === "pwsh.exe") && PS_FLAGS.test(e.process.cmdline ?? "")) return { technique: "T1059.001", tactic: "Execution", severity: "low" };
  return BENIGN_ALERTS[name] ?? null;
}

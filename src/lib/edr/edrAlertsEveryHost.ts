/**
 * The session's EDR alerts on every host it protects (Tal, 2026-12-11: every endpoint runs the session's EDR
 * product, T3V-011 closed as "keep", and the EDR console shows the alerts a real product raises there).
 *
 * A team story sometimes records an attack step on a host only through the host's own logs (Sysmon, the
 * Security / System log, auditd), or only as the product's plain telemetry (a process start with no detection on
 * it), and carries no alert from the EDR product for it. A real EDR sensor on that host sees the same behaviour
 * and raises its own detection. This pass adds that detection, once per host and step, from the session's
 * product, built by the same `edrAlertFor` the single-player shift uses: same host, process (pid, image, path,
 * command line, parent, hash), user and file as the row, right after the last record of the step and before the
 * story's next row.
 * The native engine then prints it in the product's own alert shape (Falcon Alerts API resource, Defender
 * AlertInfo / AlertEvidence, SentinelOne threat, Sophos detection) and titles it from the technique.
 *
 * Rules:
 *  - Only attack rows (tp / escalate verdicts), never a look-alike, an FP or context row.
 *  - Never on a cloud control-plane CLI (az, aws, gcloud, kubectl, terraform; isCloudCliStep): the act is in the
 *    cloud's audit log, not on the endpoint (TSA-056).
 *  - Only behaviours an EDR detects on the endpoint (BEHAVIOUR below): execution chains and LOLBins, credential
 *    access, persistence, injection, defense evasion and impairment, driver loads, side-loading, impact.
 *    Discovery commands, sign-ins, account changes and plain network connections or DNS lookups are not EDR
 *    behaviour detections (identity products and the SIEM own those); they get none.
 *  - A step the product already alerted on (an EDR / AV alert on the host naming the same process or the same
 *    technique) gets none: one alert per host per step, never a duplicate.
 *  - Detect only: the story continues on the host, so the product did not block (action "detected").
 *  - Severity from the shared behaviour table (alertSeverity), capped at High: the tuned queue raises no
 *    Critical incident from an engine-added alert.
 *  - Not after the sensor went silent on that host (an EDR killer, an offline agent): a dead sensor raises
 *    nothing.
 *  - At most MAX_PER_HOST added alerts per host and story, the first steps first, so the queue is not flooded.
 *
 * Pure (no server imports).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { edrAlertFor, isEdrAlertRow } from "./processStart";
import { ecsTechnique, signState } from "@/lib/logs/ecsFields";
import { edrFacts, threadOf, withThread } from "@/lib/logs/native/sources/edr-normalize";
import { edrProductOf, mdeIncidentNumber, productAlertKeys, type EdrProduct } from "./edrAlertKeys";

/**
 * Rows an EDR sensor on the same host sees the behaviour of: the host's own logs, and the product's own
 * telemetry rows (a process start it logged without a detection on it).
 */
const STEP_SOURCES = new Set(["sysmon", "windows_security", "linux_audit", "edr"]);

/** At most this many engine-added alerts per host in one story. */
export const MAX_PER_HOST = 3;

/**
 * Row kinds and the techniques on them an EDR raises a behavioural detection for. Keyed by event_type; the
 * technique (ATT&CK id prefix) must match.
 * Absent on purpose, because an EDR raises no behavioural detection on them: discovery (T1007/T1012/T1016/T1018/
 * T1033/T1046/T1049/T1057/T1069/T1082/T1083/T1087/T1124/T1135/T1201/T1482/T1518), valid-account use (T1078,
 * T1021.001 RDP, T1021.004 SSH, T1021.005 VNC), cloud CLI and API work (T1485 by a cloud CLI, T1530, T1552.005,
 * T1565), reading a file that holds a secret (T1552.001), a script run by a language runtime (T1059.006 Python,
 * T1059.007 Node / JavaScript), archiving and exfiltration with a common tool (T1560, T1041, T1048, T1567).
 */
const EXEC_TECH = /^(T1003|T1006|T1014|T1027|T1036|T1047|T1053|T1055|T1059\.00[1345]|T1068|T1070|T1105|T1112|T1127|T1136|T1140|T1197|T1202|T1218|T1219|T1220|T1484|T1486|T1489|T1490|T1505|T1543|T1546|T1547|T1548|T1550|T1555|T1556|T1558|T1562|T1564|T1569|T1570|T1574|T1620|T1649|T1685|T1021\.00[236]|T1529|T1531|T1561|T1497|T1134|T1204\.002)/;
const BEHAVIOUR: Record<string, RegExp> = {
  process_create: EXEC_TECH,
  linux_execve: EXEC_TECH,
  process_access: /^(T1003|T1055|T1555)/,
  create_remote_thread: /^(T1055|T1003)/,
  process_injection: /^(T1055)/,
  image_load: /^(T1574|T1055|T1129|T1218|T1003|T1620|T1562|T1685)/,
  driver_load: /^(T1068|T1014|T1543|T1562|T1685)/,
  registry_set: /^(T1547|T1112|T1562|T1685|T1546|T1574|T1003|T1556|T1543|T1548)/,
  file_create: /^(T1547|T1486|T1505|T1543|T1003|T1574)/,
  scheduled_task: /^(T1053)/,
  service_install: /^(T1543|T1569|T1068|T1562|T1685)/,
  audit_log_cleared: /^(T1070)/,
  privilege_escalation: /^(T1548|T1068|T1134)/,
};

/**
 * A shell a person opened (cmd / PowerShell / a Unix shell from Explorer or a terminal) with nothing a product
 * scores on its command line is interactive work, not a detection: a shell is alerted on when an unusual parent
 * spawned it (a web server, an Office app, a remote-support tool, a service) or its command line carries what
 * the product scores (hidden window, policy bypass, encoded command, a download cradle, shadow-copy deletion).
 */
const SHELL_TECH = /^T1059\.00[134]/;
const INTERACTIVE_PARENT = /^(explorer\.exe|userinit\.exe|windowsterminal\.exe|openconsole\.exe|conhost\.exe|sshd|sshd-session|bash|zsh|login|gnome-terminal-server)$/i;
const SCORED_CMDLINE = /(-|\/)(w(indowstyle)?\s+hidden|ep\s+bypass|executionpolicy\s+bypass|enc(odedcommand)?\s|nop(rofile)?\b)|\biex\b|invoke-expression|downloadstring|frombase64string|\bcurl\b|\bwget\b|certutil|bitsadmin|vssadmin|wbadmin|bcdedit|base64\s+-d|\/dev\/tcp\//i;

/**
 * A cloud control-plane CLI (Azure CLI, AWS CLI, gcloud, kubectl, Terraform) run on the host (TSA-056). What it
 * does happens in the cloud provider's API, which the cloud's own audit log records (Azure Activity Log,
 * CloudTrail, Cloud Audit Logs, the Kubernetes audit log); the endpoint only sees a CLI start. Whatever technique
 * the row carries (T1490 for `az storage account delete`, T1485, T1098), the EDR raises no behavioural detection
 * on it, and never one of the local-recovery titles (shadow copies, backups).
 */
const CLOUD_CLI_IMAGE = /^(az|az\.cmd|az\.exe|aws|aws\.exe|aws\.cmd|gcloud|gcloud\.cmd|gcloud\.exe|kubectl|kubectl\.exe|terraform|terraform\.exe)$/i;
const CLOUD_CLI_CMD = /(^|[\s"'&|;(\\/])(az|aws|gcloud|kubectl|terraform)(\.cmd|\.exe)?"?\s+[a-z][a-z0-9-]*/i;
export function isCloudCliStep(e: Pick<TelemetryEvent, "process">): boolean {
  const p = e.process;
  if (!p) return false;
  return CLOUD_CLI_IMAGE.test(p.name ?? "") || CLOUD_CLI_CMD.test(p.cmdline ?? "");
}

/** Images a user opens a lure in: the EDR alerts on what they spawn, not on the app itself. */
const USER_APPS = /^(msedge|chrome|firefox|iexplore|outlook|winword|excel|powerpnt|acrord32|acrobat|explorer|teams|ms-teams)\.exe$/i;

/** ATT&CK technique root (T1059.001 -> T1059). */
const root = (t?: string) => (t ?? "").split(",")[0].trim().split(".")[0];
const hk = (h?: string) => (h ?? "").split(".")[0].toLowerCase();

/** The image path and SHA256 an EDR / AV alert names, from its process object or its raw block (TSA-054). */
function alertImages(a: TelemetryEvent): string[] {
  let f: ReturnType<typeof edrFacts> | undefined;
  try { f = edrFacts(a); } catch { f = undefined; }
  const path = a.process?.path ?? f?.proc.path;
  // A system binary (cmd.exe, powershell.exe, bash) runs many unrelated steps: only the pid or technique
  // rules cover those; an image of its own (a dropped or user-folder binary) is covered by its path or hash.
  if (!path || SYSTEM_IMAGE.test(path)) return [];
  return [path, a.process?.hash?.sha256, f?.proc.sha256]
    .filter((x): x is string => typeof x === "string" && x.length > 3).map(x => x.toLowerCase());
}
const SYSTEM_IMAGE = /^[a-z]:\\(windows|program files( \(x86\))?)\\|^\/(usr|bin|sbin|lib|opt)\//i;

/** Is the row's image validly signed (the story's own record of it says so)? */
function signedImage(e: TelemetryEvent): boolean {
  return signState(e.raw as Record<string, unknown> | undefined, "process") === "trusted";
}

/** A row that says the host's EDR sensor stopped reporting (an EDR killer, a dead agent). */
export function sensorSilenced(e: TelemetryEvent): boolean {
  const r = (e.raw ?? {}) as Record<string, unknown>;
  if (r["event.action"] === "agent_offline") return true;
  const xp = r["ExtendedProperties"] ?? r["extendedProperties"];
  const sensorStatus = String(r["SensorStatus"] ?? r["extendedProperties.SensorStatus"] ?? r["ExtendedProperties.SensorStatus"] ?? (xp && typeof xp === "object" ? (xp as Record<string, unknown>)["SensorStatus"] : "") ?? "");
  if (/^offline$/i.test(sensorStatus)) return true;
  return /\b(endpoint|edr|protection) sensor (stopped reporting|fell silent|went offline)/i.test(`${e.description ?? ""} ${String(r["AlertName"] ?? r["alertName"] ?? r["rule.name"] ?? "")}`)
    || /sensor stopped reporting/i.test(e.rule?.name ?? "");
}

/** Defender alert categories by ATT&CK tactic (AlertInfo.Category); anything else is SuspiciousActivity. */
const CATEGORY: Record<string, string> = {
  "execution": "Execution", "persistence": "Persistence", "privilege escalation": "PrivilegeEscalation",
  "defense evasion": "DefenseEvasion", "stealth": "DefenseEvasion", "defense impairment": "DefenseEvasion",
  "credential access": "CredentialAccess", "discovery": "Discovery", "lateral movement": "LateralMovement",
  "collection": "Collection", "command and control": "CommandAndControl", "exfiltration": "Exfiltration",
  "impact": "Impact", "initial access": "InitialAccess",
};

/**
 * The alert's raw block: the same field set the shift's other EDR alerts carry (fpAlerts edrDetection, an
 * mdeAlert relabelled to the session's product), so an engine-added alert has the shape of any other alert in
 * the feed, attack or not (decoyShape.test). No title: each product names the alert itself from the technique.
 */
function alertRaw(e: TelemetryEvent, sev: string, product: EdrProduct, mdeIncidentId: string): Record<string, unknown> {
  const p = e.process!;
  const [dom, acc] = (p.user ?? "").includes("\\") ? p.user!.split("\\") : ["", p.user ?? (e.user_email ?? "").split("@")[0]];
  const category = CATEGORY[(e.mitre_tactic ?? "").toLowerCase()] ?? "SuspiciousActivity";
  const tech = (e.mitre_technique ?? "").split(",")[0].trim();
  return {
    // TSA-057: only the session's own product's keys (Defender's on a Defender session), and on Defender one
    // incident number per incident and host, never a random one per row (edrAlertKeys.ts).
    ...productAlertKeys(product, { host: e.hostname ?? "", category, severity: sev, sha256: p.hash?.sha256, mdeIncidentId }),
    "alert.severity": sev[0].toUpperCase() + sev.slice(1),
    "alert.category": category,
    ...ecsTechnique(tech || undefined),
    ...(acc ? { AccountName: acc.toLowerCase() } : {}),
    ...(dom ? { AccountDomain: dom.toLowerCase() } : {}),
    "event.action": "alert",
    "process.name": p.name,
    ...(p.path ? { "process.executable": p.path } : {}),
    ...(p.cmdline ? { "process.command_line": p.cmdline } : {}),
    ...(p.parent_name ? { "process.parent.name": p.parent_name } : {}),
    ...(p.hash?.sha256 ? { "process.hash.sha256": p.hash.sha256 } : {}),
    action_result: "detected",
  };
}

/** Would the session's EDR raise a behavioural detection on this host-log row? */
export function isDetectableStep(e: TelemetryEvent): boolean {
  if (!STEP_SOURCES.has(e.source) || isEdrAlertRow(e) || !e.hostname || !e.mitre_technique) return false;
  const p = e.process;
  if (!p?.name || typeof p.pid !== "number") return false;
  if (USER_APPS.test(p.name)) return false;
  if (isCloudCliStep(e)) return false;
  const re = BEHAVIOUR[e.event_type];
  const tech = e.mitre_technique.trim();
  // TSA-054: a user starting a validly signed binary is not what an EDR calls a malicious file (a side-load host
  // such as a signed updater is clean; the unsigned DLL it loads is the detection).
  if (/^T1204\.002/.test(tech) && signedImage(e)) return false;
  if (!re || !re.test(tech)) return false;
  if (SHELL_TECH.test(tech) && INTERACTIVE_PARENT.test(p.parent_name ?? "") && !SCORED_CMDLINE.test(p.cmdline ?? "")) return false;
  return true;
}

/**
 * The alerts the session's EDR (`vendor`, its product label) raises on `events` (one story, already labelled for
 * the session's stack). `isAttack` is the story's verdict rule. Returns the new rows only; the caller merges them.
 */
export function sensorAlertsForStory(events: TelemetryEvent[], vendor: string | undefined, isAttack: (e: TelemetryEvent) => boolean): TelemetryEvent[] {
  if (!vendor) return [];
  const byHost = new Map<string, TelemetryEvent[]>();
  for (const e of events) if (e.hostname) (byHost.get(hk(e.hostname)) ?? byHost.set(hk(e.hostname), []).get(hk(e.hostname))!).push(e);
  // Every row time of the story, in order: an alert lands before the next row of the story, whatever its host.
  const times = [...new Set(events.map(e => Date.parse(e.ts)).filter(Number.isFinite))].sort((a, b) => a - b);
  const out: TelemetryEvent[] = [];
  const product = edrProductOf(vendor);
  // The story's incident: every alert of it on one host is correlated into one Defender incident (TSA-057).
  const storyIncident = events.find(e => e.incident_id)?.incident_id ?? events[0]?.id ?? "story";
  for (const rows0 of byHost.values()) {
    const rows = [...rows0].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
    // An ESXi / appliance host carries no EDR agent: nothing is added there.
    if (rows.some(e => /vmware|esxi/i.test(`${e.vendor ?? ""}`)) && !rows.some(e => e.source === "sysmon" || e.source === "windows_security")) continue;
    const silentAt = Math.min(...rows.filter(sensorSilenced).map(e => Date.parse(e.ts)).filter(Number.isFinite), Infinity);
    const alerts = rows.filter(e => isEdrAlertRow(e) && !sensorSilenced(e));
    const coveredPid = new Set(alerts.map(a => a.process?.pid).filter((x): x is number => typeof x === "number"));
    const coveredTech = new Set(alerts.map(a => root(a.mitre_technique)).filter(Boolean));
    // TSA-054: an alert the story already has on this host covers every row of the same image (path or SHA256),
    // even when the authored alert names its process only in the raw block (no pid to match).
    const coveredImage = new Set(alerts.flatMap(alertImages));
    // An authored Defender alert of the same incident on this host already names its incident: the added alerts
    // join it. Otherwise one stable number for the incident on this host.
    const incidentOn = (inc: string) => {
      const own = alerts.find(a => (a.incident_id ?? storyIncident) === inc && typeof a.raw?.["mde.IncidentId"] === "string");
      return own ? String(own.raw!["mde.IncidentId"]) : mdeIncidentNumber(inc, rows[0].hostname ?? "");
    };
    let added = 0;
    for (const e of rows) {
      if (added >= MAX_PER_HOST) break;
      if (!isAttack(e) || !isDetectableStep(e)) continue;
      const at = Date.parse(e.ts);
      if (!Number.isFinite(at) || at >= silentAt) continue;
      const tech = root(e.mitre_technique);
      if (coveredPid.has(e.process!.pid) || coveredTech.has(tech)) continue;
      if ([e.process!.path, e.process!.hash?.sha256].some(x => !!x && coveredImage.has(x.toLowerCase()))) continue;
      // The step as the host logged it: the same process in the same second, in every record of it (the product's
      // telemetry and Sysmon often log one start twice). The alert follows the last of them and lands before the
      // story's next row on any host, so the feed shows it right after the step, never once the sensor is silent.
      const pid = e.process!.pid;
      const stepEnd = Math.max(...rows.filter(x => x.process?.pid === pid && Math.abs(Date.parse(x.ts) - at) <= 1_000).map(x => Date.parse(x.ts)), at);
      const next = times.find(t => t > stepEnd);
      const notAfter = Math.min(next !== undefined ? next - 1 : stepEnd + 6_000, silentAt - 1, stepEnd + 6_000);
      const a = edrAlertFor({ ...e, ts: new Date(stepEnd).toISOString() }, vendor, notAfter);
      // Detect only (the story goes on on this host), and no Critical from an engine-added alert (tuned queue).
      const sev = a.severity === "critical" ? "high" : a.severity;
      // TSA-047: the alert names the trigger's own process instance. The trigger's endpoint thread (instance tag,
      // the pid the session printed on it) rides along, so the second applyStack and every native record print
      // the trigger's pid, never a fresh one derived from an instance key without the tag.
      const built: TelemetryEvent = { ...a, id: `${e.id}_sensor`, severity: sev, raw: alertRaw(e, sev ?? "medium", product, incidentOn(e.incident_id ?? storyIncident)) };
      const thread = threadOf(e);
      out.push(thread ? withThread(built, { ...thread,
        proc: { ...thread.proc, shownPid: e.process!.pid },
        ...(typeof e.process!.parent_pid === "number" ? { parent: { ...thread.parent, shownPid: e.process!.parent_pid } } : {}) }) : built);
      coveredPid.add(e.process!.pid);
      coveredTech.add(tech);
      added++;
    }
  }
  return out;
}

/**
 * The solo dashboard's EDR is one product with its SIEM feed (Tal, 2026-12-01: "the EDR event must match the
 * event"; "an EDR alert must be backed by logs in the SIEM").
 *
 * Everything here works on the feed's own rows as the browser received them (WireRow: answer-free, opaque id,
 * the time the feed showed). The EDR view of a host is built from that host's endpoint rows released so far,
 * attack and noise alike, so every process, time, hash and command line the console prints is a value of a feed
 * row, and a host the trainee sees in the feed can always be opened. No verdict, story or answer is read here.
 *
 * Pure and isomorphic (no server imports): the route builds the cases, tests check them.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { WireRow } from "@/app/(app)/dashboard/wireRow";
import type { EdrInvestigation } from "./investigations";
import { buildInvestigationFromStory, caseClock } from "./fromLiveStory";
import { isProcessStartRow } from "./processStart";

export { ENDPOINT_FEED_SOURCES, EDR_ALERT_SOURCES, isEndpointRow, isEndpointDetection, isEdrAlert, hostKey, newEndpointDetections, seenEndpointDetections } from "./endpointRows";
import { isEndpointRow, isEndpointDetection, hostKey, type FeedRow } from "./endpointRows";

/**
 * The newest-first host list of the feed's endpoint rows: name, endpoint rows, detections, the newest row's time.
 * Noise and attack hosts alike (a real EDR covers the whole fleet).
 */
export interface EdrHostSummary { name: string; rows: number; detections: number; lastTs: string }
export function endpointHosts(rows: readonly FeedRow[]): EdrHostSummary[] {
  const by = new Map<string, EdrHostSummary & { order: number }>();
  rows.forEach((r, i) => {
    if (!isEndpointRow(r)) return;
    const k = hostKey(r.hostname);
    const cur = by.get(k) ?? { name: r.hostname!, rows: 0, detections: 0, lastTs: "", order: -1 };
    cur.rows++;
    if (r.is_detection) cur.detections++;
    const ts = r.ts ?? "";
    if (ts > cur.lastTs) cur.lastTs = ts;
    cur.order = i;
    by.set(k, cur);
  });
  // Newest activity first: by arrival in the feed (row order), not by event time.
  return [...by.values()].sort((a, b) => b.order - a.order).map(({ order: _o, ...s }) => s);
}

/** The host the console opens on: the newest endpoint detection's, else the newest endpoint row's. */
export function focusHost(rows: readonly FeedRow[]): string | null {
  for (let i = rows.length - 1; i >= 0; i--) if (isEndpointDetection(rows[i])) return rows[i].hostname!;
  for (let i = rows.length - 1; i >= 0; i--) if (isEndpointRow(rows[i])) return rows[i].hostname!;
  return null;
}

/** A wire row as telemetry for the case builder: nulls dropped, no native record. */
function asTelemetry(r: WireRow): TelemetryEvent {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) if (v !== null && v !== undefined && k !== "native" && k !== "it_check") out[k] = v;
  return out as unknown as TelemetryEvent;
}

/** The case id of a host's EDR view. */
export { hostCaseIdOf as hostCaseId } from "./liveFocus";
import { hostCaseIdOf as hostCaseId } from "./liveFocus";

/**
 * The EDR view of `host` from the feed rows released so far (the host's endpoint rows, plus the perimeter rows that
 * name the host, which give its processes their connections), WITHOUT any answer: every process benign-labelled,
 * no notes, no payload. Null when the host has no endpoint row with a process the sensor could show.
 */
export function buildHostCase(rows: readonly WireRow[], host: string): EdrInvestigation | null {
  const k = hostKey(host);
  const own = rows.filter(r => hostKey(r.hostname) === k);
  if (!own.some(isEndpointRow)) return null;
  // Built as "benign" so nothing in the view depends on a payload guess (the builder seeds look-twice siblings
  // only around a payload): an attack host and a noise host are built the same way.
  let inv: EdrInvestigation | null;
  try { inv = buildInvestigationFromStory({ id: hostCaseId(host), title: host, events: own.map(asTelemetry), benign: true }); } catch { inv = null; }
  const name = own.find(isEndpointRow)?.hostname ?? host;
  // A host whose endpoint rows name no process (logons, a service record, a DNS lookup) still has its device
  // page: the host and its timeline from those rows, an empty process tree.
  if (!inv) inv = deviceOnly(own, name);
  if (!inv) return null;
  const first = inv.detections[0];
  return {
    ...inv,
    id: hostCaseId(host),
    title: `${name}: ${first?.name ?? "endpoint activity"}`,
    summary: `The endpoint view of ${name}, from its telemetry already in your SOC Dashboard feed. Walk the process tree, decide what it is, and act.`,
    host: { ...inv.host, name },
    processes: inv.processes.map(p => ({ ...p, verdict: "benign" as const, note: undefined })),
    iocTruth: undefined,
    answer: { pid: -1, explanation: "" },
  };
}

/** HH:MM:SS of a row's time on the viewer's clock (the server build passes the zone via the case builder). */
const clockOf = (ts: string) => caseClock(ts);

function deviceOnly(own: readonly WireRow[], name: string): EdrInvestigation | null {
  const rows = own.filter(isEndpointRow).sort((a, b) => a.ts.localeCompare(b.ts));
  if (!rows.length) return null;
  const ip = rows.map(r => r.src_ip).find(v => !!v && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v)) ?? "-";
  const user = rows.map(r => r.user_email ?? r.user?.email).find(Boolean) ?? "-";
  return {
    id: hostCaseId(name), title: name, summary: "", host: { name, os: rows.some(r => r.source === "linux_audit") ? "Linux" : "Windows", ip, user },
    processes: [], detections: [],
    timeline: rows.slice(-30).map(r => ({ at: clockOf(r.ts), kind: "process" as const, text: r.displayDescription || r.event_type })),
    answer: { pid: -1, explanation: "" },
  };
}

// ── SIEM backing of an endpoint detection (Tal, 2026-12-01) ──────────────────────────────────────────────

const FILE_EVENT = /^(file_|av_)/;
const NET_EVENT = /^(net_|dns_|http_)/;
const REG_EVENT = /^registry_/;
/** Long-running ancestors a sensor started before any shift window (their start is not expected in the feed). */
const ROOT_PARENTS = /^(explorer\.exe|services\.exe|svchost\.exe|wininit\.exe|winlogon\.exe|smss\.exe|lsass\.exe|userinit\.exe|systemd|init|sshd|launchd|containerd-shim|dockerd|wmiprvse\.exe|taskeng\.exe|taskhostw\.exe)$/i;
const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1|f[cd])/i;
const account = (u?: string | null) => (u ?? "").split("\\").pop()!.split("@")[0].toLowerCase();

export interface DetectionSupport {
  id: string;
  label: string;
  /** What the feed lacks, or where it disagrees: "process ...", "file ...", "network ...", "registry ...", "field ...", "time ...". */
  missing: string[];
  /** Context the feed lacks that a real SIEM may also lack (an ancestor's start, the binary's arrival). */
  notes: string[];
}

/**
 * For every endpoint detection of the feed: the SIEM rows that back it, released at or before it on the same host.
 *   - its process start (pid, image, command line, hash, user and parent as the detection names them);
 *   - the file it names (a write of that path, or the process start of that image);
 *   - the remote endpoint it names (a connection or lookup of that IP or domain, from any source);
 *   - the registry value it names.
 * A detection that is itself the row of that kind backs that part.
 */
export function edrDetectionSupport(feed: readonly { row: WireRow; releasedAt: number }[]): DetectionSupport[] {
  const out: DetectionSupport[] = [];
  feed.forEach(({ row: d, releasedAt }, i) => {
    if (!isEndpointDetection(d)) return;
    const before = feed.filter((f, j) => j !== i && f.releasedAt <= releasedAt).map(f => f.row);
    const host = hostKey(d.hostname);
    const onHost = before.filter(r => hostKey(r.hostname) === host);
    const missing: string[] = [];
    const dTs = Date.parse(d.ts);
    const late = (r: WireRow) => Date.parse(r.ts) > dTs;
    const p = d.process;
    if (p && typeof p.pid === "number" && !isProcessStartRow(d)) {
      const starts = onHost.filter(r => isProcessStartRow(r) && r.process?.pid === p.pid);
      if (!starts.length) missing.push(`process start of ${p.name}(${p.pid}) not in the feed before the detection`);
      else {
        const s = starts[starts.length - 1];
        if (late(s)) missing.push(`time: process start of ${p.name}(${p.pid}) at ${s.ts} is after the detection at ${d.ts}`);
        const sp = s.process!;
        if (sp.name.toLowerCase() !== p.name.toLowerCase()) missing.push(`field image: detection ${p.name}, process start ${sp.name}`);
        if (p.cmdline && sp.cmdline && p.cmdline !== sp.cmdline) missing.push(`field cmdline: detection "${p.cmdline.slice(0, 60)}", process start "${sp.cmdline.slice(0, 60)}"`);
        if (p.hash?.sha256 && sp.hash?.sha256 && p.hash.sha256.toLowerCase() !== sp.hash.sha256.toLowerCase()) missing.push(`field sha256: detection ${p.hash.sha256.slice(0, 12)}, process start ${sp.hash.sha256.slice(0, 12)}`);
        if (p.parent_pid != null && sp.parent_pid != null && p.parent_pid !== sp.parent_pid) missing.push(`field ppid: detection ${p.parent_pid}, process start ${sp.parent_pid}`);
        if (p.user && sp.user && account(p.user) !== account(sp.user)) missing.push(`field user: detection ${p.user}, process start ${sp.user}`);
      }
    }
    const f = d.file;
    // A process start whose image is the file it names is that file's own evidence on the host.
    const ownImage = !!f?.path && isProcessStartRow(d) && (p?.path ?? "").toLowerCase() === f.path.toLowerCase();
    if (f?.path && !FILE_EVENT.test(d.event_type) && !ownImage) {
      const base = f.path.toLowerCase();
      const has = onHost.some(r => (r.file?.path ?? "").toLowerCase() === base || (r.process?.path ?? "").toLowerCase() === base);
      if (!has) missing.push(`file ${f.path} has no write or start in the feed before the detection`);
    }
    const remoteIp = d.dst_ip && !PRIVATE.test(d.dst_ip) ? d.dst_ip : null;
    const domain = (d.network?.domain ?? d.dns?.query ?? null)?.toLowerCase() ?? null;
    if ((remoteIp || domain) && !NET_EVENT.test(d.event_type)) {
      const has = before.some(r => (remoteIp && (r.dst_ip === remoteIp || r.src_ip === remoteIp))
        || (domain && ((r.network?.domain ?? "").toLowerCase() === domain || (r.dns?.query ?? "").toLowerCase() === domain)));
      if (!has) missing.push(`network ${remoteIp ?? ""}${remoteIp && domain ? " / " : ""}${domain ?? ""} has no connection or lookup in the feed before the detection`);
    }
    const reg = d.registry?.path ?? d.registry?.key;
    if (reg && !REG_EVENT.test(d.event_type)) {
      const has = onHost.some(r => (r.registry?.path ?? r.registry?.key) === reg);
      if (!has) missing.push(`registry ${reg} has no change in the feed before the detection`);
    }
    // Context a real SIEM may or may not hold (an ancestor started before the window, a binary that arrived by a
    // path no sensor logged): reported, not required.
    const notes: string[] = [];
    if (p?.parent_pid && p.parent_name && !ROOT_PARENTS.test(p.parent_name)
      && !onHost.some(r => isProcessStartRow(r) && r.process?.pid === p.parent_pid)) notes.push(`parent ${p.parent_name}(${p.parent_pid}) has no start in the feed`);
    if (ownImage && !onHost.some(r => FILE_EVENT.test(r.event_type) && (r.file?.path ?? "").toLowerCase() === f!.path.toLowerCase())) notes.push(`binary ${f!.path} has no file write in the feed`);
    out.push({ id: d.id, notes, label: `${d.hostname} ${d.source}/${d.event_type}${p ? ` ${p.name}(${p.pid})` : ""}`, missing });
  });
  return out;
}

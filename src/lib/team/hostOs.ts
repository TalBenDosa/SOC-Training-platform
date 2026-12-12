/**
 * The operating system of a story host, read only from what the host itself logged (TSA-058, 2026-12-11).
 *
 * A proxy, firewall, WAF or web-server row puts the requested URL path in `file.path` ("/prereq.zip"), so a path
 * that starts with "/" proves nothing about the host unless an endpoint source on that host wrote it. Only
 * endpoint records count: the host's EDR telemetry and AV, Sysmon, the Windows Security log and auditd. A
 * Windows image (".exe") or a drive-letter path wins over anything else, because one Windows record settles it.
 * A network or web row alone (a Linux web server with no endpoint rows) is a weak hint for Linux, used only when
 * the host has no endpoint record at all.
 *
 * A host with no endpoint record at all (a DC, a server or a laptop the story only names through network or
 * identity rows) takes the OS the company's asset inventory records for it (COMPANY_ASSETS hostOs, TSA-067), before
 * the weak web-server hint and the Windows default: rocketstack's Linux prod-srv-01 or Mac LAP-012 is never read as
 * Windows because no row of the story describes it.
 *
 * Pure (no server imports).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { COMPANY_ASSETS, companyHostOs } from "@/lib/sim/companyProfilesMeta";

export type HostOs = "windows" | "linux" | "mac";

/** Sources a host writes about itself (its own processes and files). */
const ENDPOINT_SOURCES = new Set(["edr", "av", "sysmon", "windows_security", "linux_audit"]);
const DRIVE_PATH = /^[A-Za-z]:[\\/]|^\\\\/;
const WIN_IMAGE = /\.(exe|dll|sys|com|scr|ps1|bat|cmd|msi)$/i;
const MAC_PATH = /^\/(Users|Applications|System|Library)\//;

export function hostOsOf(host: string, hostEvents: TelemetryEvent[], companyId?: string): HostOs {
  const endpoint = hostEvents.filter(e => ENDPOINT_SOURCES.has(e.source));
  const paths = endpoint.flatMap(e => [e.process?.path, e.file?.path]).filter((x): x is string => typeof x === "string" && !!x);
  const names = endpoint.flatMap(e => [e.process?.name, e.process?.parent_name]).filter((x): x is string => typeof x === "string" && !!x);
  // Sysmon alone decides nothing (Sysmon for Linux exists); the Windows Security log does.
  if (endpoint.some(e => e.source === "windows_security")
    || paths.some(p => DRIVE_PATH.test(p)) || names.some(n => WIN_IMAGE.test(n) && !n.startsWith("/"))) return "windows";
  if (paths.some(p => MAC_PATH.test(p)) || /macbook|mbp/i.test(host)) return "mac";
  if (endpoint.some(e => e.source === "linux_audit") || paths.some(p => p.startsWith("/"))) return "linux";
  const listed = companyId ? COMPANY_ASSETS[companyId]?.hostOs?.[host] : undefined;
  if (endpoint.length === 0 && listed) return listed;
  if (endpoint.length === 0 && hostEvents.some(e => e.source === "k8s_audit" as TelemetryEvent["source"] || e.source === "web_server")) return "linux";
  return endpoint.length === 0 && companyId ? companyHostOs(companyId, host) : "windows";
}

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
 * Pure (no server imports).
 */
import type { TelemetryEvent } from "@/lib/sim/types";

export type HostOs = "windows" | "linux" | "mac";

/** Sources a host writes about itself (its own processes and files). */
const ENDPOINT_SOURCES = new Set(["edr", "av", "sysmon", "windows_security", "linux_audit"]);
const DRIVE_PATH = /^[A-Za-z]:[\\/]|^\\\\/;
const WIN_IMAGE = /\.(exe|dll|sys|com|scr|ps1|bat|cmd|msi)$/i;
const MAC_PATH = /^\/(Users|Applications|System|Library)\//;

export function hostOsOf(host: string, hostEvents: TelemetryEvent[]): HostOs {
  const endpoint = hostEvents.filter(e => ENDPOINT_SOURCES.has(e.source));
  const paths = endpoint.flatMap(e => [e.process?.path, e.file?.path]).filter((x): x is string => typeof x === "string" && !!x);
  const names = endpoint.flatMap(e => [e.process?.name, e.process?.parent_name]).filter((x): x is string => typeof x === "string" && !!x);
  // Sysmon alone decides nothing (Sysmon for Linux exists); the Windows Security log does.
  if (endpoint.some(e => e.source === "windows_security")
    || paths.some(p => DRIVE_PATH.test(p)) || names.some(n => WIN_IMAGE.test(n) && !n.startsWith("/"))) return "windows";
  if (paths.some(p => MAC_PATH.test(p)) || /macbook|mbp/i.test(host)) return "mac";
  if (endpoint.some(e => e.source === "linux_audit") || paths.some(p => p.startsWith("/"))) return "linux";
  if (endpoint.length === 0 && hostEvents.some(e => e.source === "k8s_audit" as TelemetryEvent["source"] || e.source === "web_server")) return "linux";
  return "windows";
}

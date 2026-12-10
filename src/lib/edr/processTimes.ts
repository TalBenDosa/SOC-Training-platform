/**
 * Process identity facts shared by the EDR console and the forensic workbench: the session a
 * process runs in (T3V-020) and when it was created (T3V-024). One function, so the console's
 * "Started" and windows.pslist CreateTime are the same instant.
 */
import type { EdrProcess } from "./investigations";

function hash(s: string): number { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const SYSTEM_NAMES = new Set(["system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "registry", "fontdrvhost.exe", "dwm.exe"]);

/**
 * The SessionId windows.pslist prints (T3V-020). Volatility 3 reads EPROCESS.Session and prints
 * N/A when it is null (System, Registry, smss, MemCompression have no session). Services and
 * other service-account processes run in session 0 (session 0 isolation since Vista); winlogon,
 * LogonUI, the session's csrss, dwm (DWM-n) and the user font driver host (UMFD-n) run in the
 * interactive session, as does everything the signed-in user starts.
 */
export function sessionIdOf(p: Pick<EdrProcess, "name" | "user" | "session">): number | "N/A" {
  if (typeof p.session === "number") return p.session;
  const n = p.name.toLowerCase();
  if (/^(system|registry|smss\.exe|memcompression|memory compression)$/.test(n)) return "N/A";
  const u = (p.user ?? "").trim();
  const sess = /\\(?:DWM|UMFD)-(\d+)$/i.exec(u);
  if (sess) return Number(sess[1]);
  if (/^(winlogon\.exe|logonui\.exe)$/.test(n)) return 1;
  if (!u || /^(unknown|-|n\/a)$/i.test(u)) return SYSTEM_NAMES.has(n) && n !== "dwm.exe" ? 0 : 1;
  if (/^(nt authority\\)?(system|local ?service|network ?service)$/i.test(u) || /^localsystem$/i.test(u)) return 0;
  if (/^(nt service|iis apppool)\\/i.test(u)) return 0;
  return 1;
}

/**
 * T3V-024: when each process in the image was created. Only a process-creation row (Sysmon 1, 4688,
 * an EDR process start) gives a process its start; everything else started before the host's
 * telemetry window and gets a time on the host's own clock that fits what it is:
 * - the boot chain and the services at boot (System, smss, csrss, wininit, services, lsass, the
 *   svchost groups, the EDR and Defender services) seconds after a boot two to three days before
 *   the host's first row;
 * - the signed-in user's shell (explorer.exe) at logon, earlier the same morning;
 * - any other process the logs first see mid-flight, after logon and before its first row (and
 *   before any child the logs show it starting).
 * The window anchor is the host's FIRST row, so every capture of the host prints the same times.
 * The boot and logon offsets are deterministic placeholders (unverified as values; the order is the
 * Windows boot order on the SANS Hunt Evil poster).
 */
export function processStartTimes(hostName: string, procs: EdrProcess[], anchorMs: number, linux = false): Map<number, number> {
  const h = (s: string) => hash(`${hostName.toLowerCase()}|${s}`);
  const boot = Math.floor((anchorMs - 2 * 86_400_000 - (h("boot") % 86_400_000)) / 1000) * 1000;
  const logon = Math.max(boot + 90_000, Math.floor((anchorMs - 20 * 60_000 - (h("logon") % (100 * 60_000))) / 1000) * 1000);
  const BOOT_ORDER: Record<string, number> = {
    "system": 0, "registry": 400, "smss.exe": 1_200, "csrss.exe": 3_100, "wininit.exe": 3_400, "winlogon.exe": 3_700,
    "services.exe": 3_900, "lsass.exe": 4_000, "fontdrvhost.exe": 4_300, "dwm.exe": 5_200, "memcompression": 6_000,
  };
  const out = new Map<number, number>();
  const byPid = new Map(procs.map(p => [p.pid, p]));
  const fixed = new Set<number>();
  for (const p of procs) {
    const n = p.name.toLowerCase();
    if (p.createdMs !== undefined) { out.set(p.pid, p.createdMs); fixed.add(p.pid); continue; }
    if (linux) {
      // init (1) and kthreadd (2) at boot, daemons of the system accounts shortly after, anything else mid-flight.
      if (p.pid <= 2) { out.set(p.pid, boot + p.pid * 10); continue; }
      if (/^(root|daemon|syslog|messagebus|systemd-\w+|www-data|sshd|nobody)$/i.test((p.user ?? "").split(/[\\/@]/).pop() ?? "") && p.startedMs === undefined && p.firstSeenMs === undefined) {
        out.set(p.pid, boot + 2_000 + (h(`d|${p.pid}|${n}`) % 30_000)); continue;
      }
      out.set(p.pid, Math.min(boot + 60_000 + (h(`u|${p.pid}|${n}`) % 86_400_000), (p.startedMs ?? p.firstSeenMs ?? anchorMs) - 1_000));
      continue;
    }
    const s = sessionIdOf(p);
    if (n in BOOT_ORDER) { out.set(p.pid, boot + BOOT_ORDER[n] + (n === "csrss.exe" && s === 1 ? 400 : 0)); continue; }
    if (n === "explorer.exe" || n === "userinit.exe") { out.set(p.pid, logon + 6_000); continue; }
    if (s === 0) { out.set(p.pid, boot + 4_500 + (h(`svc|${p.pid}|${n}`) % 55_000)); continue; }
    // A user process first seen mid-flight: after logon, before the first row that names it.
    const seen = p.startedMs ?? p.firstSeenMs ?? anchorMs;
    out.set(p.pid, Math.min(logon + 30_000 + (h(`usr|${p.pid}|${n}`) % (40 * 60_000)), seen - 1_000));
  }
  // A parent is older than every child it started: pull an unlogged parent before its oldest child.
  for (let pass = 0; pass < 4; pass++) {
    for (const p of procs) {
      const parent = byPid.get(p.ppid);
      if (!parent || fixed.has(parent.pid)) continue;
      const pt = out.get(parent.pid), ct = out.get(p.pid);
      if (pt != null && ct != null && pt >= ct) out.set(parent.pid, ct - 1_000 - (h(`gap|${parent.pid}`) % 4_000));
    }
  }
  // A child whose own start is unlogged but whose parent's creation is logged started between the
  // two: after its parent and before the first row that names it (never days before its parent).
  for (let pass = 0; pass < 4; pass++) {
    for (const p of procs) {
      if (fixed.has(p.pid)) continue;
      const pt = out.get(p.ppid), ct = out.get(p.pid);
      if (pt == null || ct == null || ct > pt || !byPid.has(p.ppid)) continue;
      const seen = p.startedMs ?? p.firstSeenMs ?? anchorMs;
      const room = Math.max(1_000, seen - pt - 1_000);
      out.set(p.pid, pt + Math.min(room, 1_000 + (h(`after|${p.pid}`) % 5_000)));
    }
  }
  return out;
}

/**
 * RTR-lite — the simulated Real Time Response shell of the EDR console, as a pure
 * function so it is deterministic and testable. It answers from the investigation
 * (the case's own processes, connections and persistence) layered over the host's
 * NORMAL background (hostBaseline.ts): `ps` shows System / smss / csrss / wininit /
 * services / lsass / several svchost next to the attack processes; `reg query …\Run`,
 * `schtasks /query`, `sc query` and the WMI-subscription check list the benign
 * entries every host has plus the malicious one when the story planted persistence.
 * The analyst has to find the odd one out — the shell never labels it.
 */
import type { EdrInvestigation, EdrProcess } from "./investigations";
import {
  buildHostBaseline, baselineRunKeys, baselineServices, baselineTasks, baselineWmi,
  isLinuxHost, isServerHost, RUN_HKLM,
  type RunKeyEntry, type ServiceEntry, type TaskEntry, type WmiEntry,
} from "./hostBaseline";
import { netstatWithSwitches, isDnsLookup } from "./netstat";
import { canonicalKey, regQuery } from "./registry";

export interface RtrState {
  inv: EdrInvestigation;
  killed: ReadonlySet<number>;
  isolated: boolean;
}
export interface RtrResult {
  out: string;
  kill?: number;        // pid the caller should mark terminated
  contain?: boolean;    // caller should network-contain the host
  clear?: boolean;      // caller should clear the transcript
}

export const RTR_HELP =
  "Commands: ps · netstat [-ano | -tulpn] · kill <pid> · get <path> · cat <path> · reg query Run | reg query <full key> [/v <value>] [/s] · " +
  "schtasks /query [/v] · sc query | sc qc <name> · wmi (root\\subscription filters/consumers) · contain · clear";

const CRITICAL = new Set(["system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe"]);

/** Every process on the host right now: the case's tree + the normal background. */
export function hostProcesses(inv: EdrInvestigation, killed: ReadonlySet<number>): EdrProcess[] {
  const all = [...inv.processes, ...buildHostBaseline(inv)];
  return all.filter(p => !killed.has(p.pid)).sort((a, b) => a.pid - b.pid);
}

function normKey(k: string): string {
  return k.trim().replace(/^HKCU(?=\\|$)/i, "HKEY_CURRENT_USER").replace(/^HKLM(?=\\|$)/i, "HKEY_LOCAL_MACHINE").toUpperCase();
}

function runKeys(inv: EdrInvestigation): RunKeyEntry[] {
  const out = baselineRunKeys(inv.host);
  for (const a of inv.autoruns ?? []) {
    // autoruns carry "Name    REG_SZ    data" (or a bare data string) under the key
    const m = a.value.match(/^(.+?)\s{2,}(REG_\w+)\s{2,}(.*)$/);
    const key = a.key.replace(/^HKCU(?=\\|$)/i, "HKEY_CURRENT_USER").replace(/^HKLM(?=\\|$)/i, "HKEY_LOCAL_MACHINE");
    out.push(m ? { key, name: m[1].trim(), type: m[2], data: m[3], malicious: true }
               : { key, name: "(unnamed)", type: "REG_SZ", data: a.value, malicious: true });
  }
  return out;
}

function tasks(inv: EdrInvestigation, asOfMs?: number): TaskEntry[] {
  const out = baselineTasks(inv.host, asOfMs ?? inv.observedUntilMs ?? Date.now());
  for (const t of inv.persistence?.tasks ?? []) out.push({ name: t.name, next: "At log on", status: "Ready", action: t.action, author: t.author, malicious: true });
  return out;
}

function services(inv: EdrInvestigation): ServiceEntry[] {
  const out = baselineServices(inv.host, inv.edrAgent, { sysmon: inv.sysmon });
  for (const s of inv.persistence?.services ?? []) {
    if (out.some(x => x.name.toLowerCase() === s.name.toLowerCase())) continue;
    out.push({ name: s.name, display: s.name, state: s.running === false ? "STOPPED" : "RUNNING", start: s.start ?? "DEMAND_START", binPath: s.binPath, account: s.account ?? "LocalSystem", kind: s.kind, malicious: true });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

function wmi(inv: EdrInvestigation): WmiEntry[] {
  return [...baselineWmi(), ...(inv.persistence?.wmi ?? []).map(w => ({ filter: w.filter, query: w.query ?? "(not captured)", consumer: w.consumer, command: w.command, malicious: true }))];
}

/**
 * T3V-013: the autostart category of a registry value, or null when the key is a setting and not
 * a launch point (a Defender policy, an LSA or WDigest switch). Only launch points belong in an
 * autoruns listing; every written value still reads in `reg query` and printkey.
 */
export function asepCategory(key: string, name: string): string | null {
  let k = key.replace(/\\+$/, "");
  // Sysmon's TargetObject ends with the value name.
  if (name && k.toLowerCase().endsWith(`\\${name.toLowerCase()}`)) k = k.slice(0, -(name.length + 1));
  if (/\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce|Policies\\Explorer\\Run)$/i.test(k)) return "Run key";
  if (/\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon$/i.test(k) && /^(Shell|Userinit|Taskman|AppSetup)$/i.test(name)) return "Winlogon";
  if (/\\Image File Execution Options\\[^\\]+$/i.test(k) && /^(Debugger|GlobalFlag)$/i.test(name)) return "Image hijack";
  if (/\\Microsoft\\Windows NT\\CurrentVersion\\Windows$/i.test(k) && /^AppInit_DLLs$/i.test(name)) return "AppInit";
  if (/\\Control\\Session Manager$/i.test(k) && /^BootExecute$/i.test(name)) return "Boot execute";
  if (/\\Explorer\\Shell Folders$|\\Explorer\\User Shell Folders$/i.test(k) && /^Startup$/i.test(name)) return "Startup folder";
  if (/\\Classes\\CLSID\\\{[^}]+\}\\InprocServer32$/i.test(k)) return "COM hijack";
  return null;
}

const START_CODES: Record<string, number> = { BOOT_START: 0, SYSTEM_START: 1, AUTO_START: 2, DEMAND_START: 3, DISABLED: 4 };
/**
 * T3V-014: dwServiceType of a service (CreateService): 0x1 kernel driver, 0x2 file-system driver,
 * 0x10 own process, 0x20 shared (svchost) process; with the names sc.exe and Volatility print.
 */
export function serviceTypeOf(s: Pick<ServiceEntry, "kind" | "binPath">): { code: number; sc: string; vol: string; driver: boolean } {
  const kind = s.kind ?? (/svchost\.exe/i.test(s.binPath) ? "share" : /\.sys("|\s|$)/i.test(s.binPath) ? "kernel" : "own");
  if (kind === "kernel") return { code: 0x1, sc: "KERNEL_DRIVER", vol: "SERVICE_KERNEL_DRIVER", driver: true };
  if (kind === "filesys") return { code: 0x2, sc: "FILE_SYSTEM_DRIVER", vol: "SERVICE_FILE_SYSTEM_DRIVER", driver: true };
  if (kind === "share") return { code: 0x20, sc: "WIN32_SHARE_PROCESS", vol: "SERVICE_WIN32_SHARE_PROCESS", driver: false };
  return { code: 0x10, sc: "WIN32_OWN_PROCESS", vol: "SERVICE_WIN32_OWN_PROCESS", driver: false };
}

/** The host's autostart entries (case + normal background), for the forensic workbench's triage views. */
export const hostAutostarts = (inv: EdrInvestigation, asOfMs?: number) => ({ runKeys: runKeys(inv), tasks: tasks(inv, asOfMs), services: services(inv), wmi: wmi(inv) });

function listening(inv: EdrInvestigation, procs: EdrProcess[]): string[] {
  const find = (pred: (p: EdrProcess) => boolean) => procs.find(pred);
  const rpc = find(p => /-k RPCSS/i.test(p.cmdline));
  const lsass = find(p => p.name.toLowerCase() === "lsass.exe");
  const rows = [
    `TCP   0.0.0.0:135     LISTENING   ${rpc ? `svchost.exe(${rpc.pid})` : "svchost.exe"}`,
    "TCP   0.0.0.0:445     LISTENING   System(4)",
    `TCP   0.0.0.0:49664   LISTENING   ${lsass ? `lsass.exe(${lsass.pid})` : "lsass.exe"}`,
  ];
  if (isServerHost(inv.host)) {
    const winrm = find(p => /WinRM/i.test(p.cmdline));
    rows.push(`TCP   0.0.0.0:5985    LISTENING   ${winrm ? `svchost.exe(${winrm.pid})` : "svchost.exe"}`);
  }
  return rows;
}

export function runRtrCommand(raw: string, st: RtrState): RtrResult | null {
  const cmd = raw.trim();
  if (!cmd) return null;
  const { inv, killed, isolated } = st;
  const [verbRaw, ...args] = cmd.split(/\s+/);
  const verb = verbRaw.toLowerCase();
  const linux = isLinuxHost(inv.host);
  const windowsOnly = () => ({ out: `rtr: '${verbRaw}' is a Windows command: ${inv.host.name} is a Linux host. Try ps, netstat, or cat /etc/crontab.` });

  switch (verb) {
    case "help":
      return { out: RTR_HELP };

    case "ps": {
      const procs = hostProcesses(inv, killed);
      const w = Math.min(30, Math.max(12, ...procs.map(p => p.user.length)));
      return { out: ["PID    PPID   " + "USER".padEnd(w) + "  IMAGE",
        ...procs.map(p => `${String(p.pid).padEnd(6)} ${String(p.ppid).padEnd(6)} ${p.user.padEnd(w)}  ${p.name}`)].join("\n") };
    }

    case "netstat": {
      // With switches (netstat -ano, -tulpn …): the OS's own table. Bare: the summary view.
      if (args.length) return { out: netstatWithSwitches(inv, hostProcesses(inv, killed), killed, isolated, linux, args) };
      if (isolated) return { out: "Host network-contained: only sensor traffic allowed. No analyst-visible connections." };
      const procs = hostProcesses(inv, killed);
      const live = inv.processes.filter(p => !killed.has(p.pid));
      const rows = live.flatMap(p => (p.network ?? []).map(c => {
        // A name lookup is a DNS event of the process, not a socket to a "resolver" (T3V-016).
        if (isDnsLookup(c)) return `DNS  ${p.name}(${p.pid}) query ${c.domain ?? "-"}  [${c.ts}]`;
        const arrow = c.direction === "inbound" ? "<-" : "->";
        const app = c.application ? `/${c.application}` : "";
        return `${(c.proto ?? "tcp").toUpperCase()}${app}  ${p.name}(${p.pid}) ${arrow} ${c.remote_ip}:${c.remote_port}${c.domain ? ` (${c.domain})` : ""}  ${c.direction.toUpperCase()}  [${c.ts}]`;
      }));
      // The same connection reported twice (the sensor and a correlated network row) prints once.
      const unique = [...new Set(rows)];
      return { out: [...(linux ? [] : listening(inv, procs)), ...(unique.length ? unique : ["(no established connections)"])].join("\n") };
    }

    case "kill": {
      const pid = Number(args[0]);
      const p = hostProcesses(inv, new Set()).find(x => x.pid === pid);
      if (!p) return { out: `No process with pid ${args[0] ?? "?"}.` };
      if (killed.has(pid)) return { out: `Process ${pid} (${p.name}) is already terminated: nothing to kill.` };
      if (CRITICAL.has(p.name.toLowerCase())) return { out: `Access is denied: ${p.name} (${pid}) is a critical system process; terminating it would bugcheck the host.` };
      return { out: `Process ${pid} (${p.name}) terminated. It no longer appears in ps/netstat.`, kill: pid };
    }

    case "get": {
      const path = args.join(" ");
      if (!path) return { out: "usage: get <full path>" };
      // E-07: accept the image path the console itself shows, not only a logged file op.
      // A loaded module or any file the host's rows name is on disk too (T3V-006: a load is not a write).
      const hit = inv.processes.some(p =>
        (p.path ?? "").toLowerCase() === path.toLowerCase() ||
        (p.files ?? []).some(f => f.path.toLowerCase() === path.toLowerCase()) ||
        (p.modules ?? []).some(m => m.path.toLowerCase() === path.toLowerCase()))
        || !!inv.fileFacts?.[path.toLowerCase()];
      // R1: what the shell itself answers. A path that is not on the host fails the way the OS says
      // so; a found file is uploaded and listed with the archive password RTR / Live Response use.
      if (!hit) return { out: linux ? `get: ${path}: No such file or directory` : `Cannot find path '${path}' because it does not exist.` };
      const sha = inv.fileFacts?.[path.toLowerCase()]?.sha256 ?? inv.processes.find(p => (p.path ?? "").toLowerCase() === path.toLowerCase())?.sha256;
      return { out: [`Uploading "${path}" to the cloud ...`, `Upload complete.${sha ? ` SHA256: ${sha}` : ""}`, "Retrieve it from the Files tab (7z archive, password: infected)."].join("\n") };
    }

    case "cat": {
      const path = args.join(" ");
      return { out: path ? `(binary content) ${path}: use 'get' to pull it to the cloud for analysis.` : "usage: cat <path>" };
    }

    case "reg": {
      if (linux) return windowsOnly();
      if ((args[0] ?? "").toLowerCase() !== "query") return { out: "usage: reg query <key>   e.g. reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" };
      const want = normKey(args.slice(1).join(" "));
      const entries = runKeys(inv);
      const hive = want.startsWith("HKEY_LOCAL_MACHINE") ? "HKEY_LOCAL_MACHINE" : want.startsWith("HKEY_CURRENT_USER") ? "HKEY_CURRENT_USER" : "";
      // `reg query Run` (or a bare hive) is the shorthand for both Run keys; any full key path
      // reads the host's registry: ASEPs and the settings attackers change (registry.ts).
      const aboutRun = !want || want === "RUN" || want === hive;
      if (!aboutRun) return { out: regQuery(inv, args.slice(1).join(" ")) };
      const shown = entries.filter(e => (!hive || normKey(e.key).startsWith(hive)) && asepCategory(e.key, e.name) === "Run key");
      const byKey = new Map<string, RunKeyEntry[]>();
      // One block per key however the telemetry spelled it (HKCU\Software vs …\SOFTWARE).
      for (const e of shown) { const k = canonicalKey(e.key); const l = byKey.get(k) ?? []; l.push(e); byKey.set(k, l); }
      if (byKey.size === 0) return { out: `${hive || RUN_HKLM}\n    (no values)` };
      return { out: [...byKey].map(([k, list]) => [k, ...list.map(e => `    ${e.name}    ${e.type}    ${e.data}`)].join("\n")).join("\n\n") };
    }

    case "schtasks": {
      if (linux) return windowsOnly();
      const verbose = args.some(a => /^\/v$/i.test(a));
      const list = tasks(inv);
      if (verbose) {
        return { out: list.map(t => [
          `TaskName:        ${t.name}`, `Next Run Time:   ${t.next}`, `Status:          ${t.status}`,
          `Author:          ${t.author ?? "Microsoft Corporation"}`, `Task To Run:     ${t.action ?? "N/A"}`,
        ].join("\n")).join("\n\n") };
      }
      const w = Math.max(40, ...list.map(t => t.name.length)) + 2;
      return { out: ["TaskName".padEnd(w) + "Next Run Time            Status", "=".repeat(w - 2) + "  ====================== ======",
        ...list.map(t => `${t.name.padEnd(w)}${t.next.padEnd(25)}${t.status}`)].join("\n") };
    }

    case "services":
    case "get-service":
    case "sc": {
      if (linux) return windowsOnly();
      const list = services(inv);
      if (verb === "sc" && (args[0] ?? "").toLowerCase() === "qc") {
        const s = list.find(x => x.name.toLowerCase() === (args[1] ?? "").toLowerCase());
        if (!s) return { out: `[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.` };
        const t = serviceTypeOf(s);
        const code = START_CODES[s.start] ?? 3;
        return { out: [`[SC] QueryServiceConfig SUCCESS`, ``, `SERVICE_NAME: ${s.name}`,
          `        TYPE               : ${t.code.toString(16)}  ${t.sc}`,
          `        START_TYPE         : ${code}   ${s.start}`,
          `        ERROR_CONTROL      : 1   NORMAL`,
          `        BINARY_PATH_NAME   : ${s.binPath}`, `        LOAD_ORDER_GROUP   : `, `        TAG                : 0`,
          `        DISPLAY_NAME       : ${s.display}`, `        DEPENDENCIES       : `, `        SERVICE_START_NAME : ${s.account}`].join("\n") };
      }
      if (verb === "sc" && !/^(query|queryex|)$/i.test(args[0] ?? "")) return { out: "usage: sc query [type= driver|service|all] [<service name>]  |  sc qc <service name>" };
      // `sc query` enumerates Win32 services by default; drivers need type= driver or type= all
      // (learn.microsoft.com/windows-server/administration/windows-commands/sc-query).
      const rest = args.slice(1).join(" ");
      const want = /type=\s*(driver|service|all)/i.exec(rest)?.[1]?.toLowerCase() ?? "service";
      const named = rest.replace(/type=\s*\S+|state=\s*\S+/gi, "").trim();
      const isDriver = (s: ServiceEntry) => serviceTypeOf(s).driver;
      const shownSvcs = named
        ? list.filter(s => s.name.toLowerCase() === named.toLowerCase())
        : list.filter(s => want === "all" || (want === "driver" ? isDriver(s) : !isDriver(s)));
      if (named && !shownSvcs.length) return { out: `[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.` };
      return { out: shownSvcs.map(s => `SERVICE_NAME: ${s.name}\nDISPLAY_NAME: ${s.display}\n        TYPE               : ${serviceTypeOf(s).code.toString(16)}  ${serviceTypeOf(s).sc}\n        STATE              : ${s.state === "RUNNING" ? "4  RUNNING" : "1  STOPPED"}`).join("\n\n") };
    }

    case "wmi":
    case "wmic":
    case "get-wmiobject":
    case "get-ciminstance": {
      if (linux) return windowsOnly();
      const list = wmi(inv);
      return { out: [`Namespace root\\subscription: ${list.length} event filter(s) / consumer binding(s)`, "",
        ...list.map(w => [`__EventFilter.Name   : ${w.filter}`, `  Query              : ${w.query}`, `  Consumer           : ${w.consumer}`, `  Action             : ${w.command}`].join("\n"))].join("\n") };
    }

    case "contain":
      if (isolated) return { out: "Host is already network-contained." };
      return { out: "Host network-contained. Only sensor traffic allowed.", contain: true };

    case "clear":
      return { out: "", clear: true };

    default:
      return { out: `rtr: unknown command '${verbRaw}'. Type 'help'.` };
  }
}

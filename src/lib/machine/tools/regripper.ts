/**
 * RegRipper 3.0 (`rip.pl`, packaged as `rip` and `regripper`) over a registry hive.
 *
 * An image stores a hive's keys structured on the file's `records` (RegHive below); the file's
 * bytes are only a "regf" header, like a copy whose cells this workstation never needs to walk.
 * Two NTUSER.DAT plugins are installed, and their output follows the plugin source line for line
 * (keydet89/RegRipper3.0, plugins/runmru.pl v.20200525 and plugins/typedpaths.pl v.20200526):
 *
 *   runmru      "runmru v.20200525" / "(NTUSER.DAT) Gets contents of user's RunMRU key" / blank /
 *               "RunMru" / the key path / "LastWrite Time yyyy-mm-dd hh:mm:ssZ" / "MRUList = ..." /
 *               every other value as NAME + three spaces + DATA, in `sort keys` (string) order.
 *   typedpaths  banner / the key path / LastWrite / blank / "url" + N left-justified to 8, a space,
 *               the path left-justified to 30 (`sprintf "%-8s %-30s"`), in numeric order.
 *
 * rip.pl itself prints nothing before the plugin; the plugin's logMsg ("Launching runmru
 * v.20200525") goes to STDERR. Times are UTC (getDateFromEpoch uses gmtime).
 */
import type { Tool } from "../context";

export interface RegValue { name: string; type: "REG_SZ" | "REG_EXPAND_SZ" | "REG_DWORD" | "REG_BINARY" | "REG_MULTI_SZ"; data: string }
export interface RegKey {
  /** Path from the hive root, backslash separated, e.g. Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU. */
  path: string;
  /** LastWrite time, ISO UTC. */
  lastWrite: string;
  values: RegValue[];
}
export interface RegHive { hive: "NTUSER.DAT" | "UsrClass.dat" | "SOFTWARE" | "SYSTEM"; keys: RegKey[] }

const PLUGIN_DIR = "/usr/share/regripper/plugins/";

/** rootLine: the plugin's source line of `$reg->get_root_key`, where perl dies on a file that is not a hive. */
interface Plugin { name: string; version: string; hive: string; descr: string; rootLine: number; run: (h: RegHive) => string }

const dateFromEpoch = (iso: string) => new Date(iso).toISOString().slice(0, 19).replace("T", " ");
const findKey = (h: RegHive, path: string) => h.keys.find(k => k.path.toLowerCase() === path.toLowerCase());

const PLUGINS: Plugin[] = [
  {
    name: "runmru", version: "20200525", hive: "NTUSER.DAT", descr: "Gets contents of user's RunMRU key", rootLine: 45,
    run: h => {
      const keyPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU";
      let out = "runmru v.20200525\n(NTUSER.DAT) Gets contents of user's RunMRU key\n\n";
      const key = findKey(h, keyPath);
      if (!key) return out + `${keyPath} not found.\n`;
      out += `RunMru\n${keyPath}\nLastWrite Time ${dateFromEpoch(key.lastWrite)}Z\n`;
      if (!key.values.length) return out + `${keyPath} has no values.\n`;
      let mru = "";
      const runvals: Record<string, string> = {};
      for (const v of key.values) {
        if (/^MRUList/i.test(v.name)) mru = v.data;
        else runvals[v.name] = v.data;
      }
      out += `MRUList = ${mru}\n`;
      for (const r of Object.keys(runvals).sort()) out += `${r}   ${runvals[r]}\n`;
      return out;
    },
  },
  {
    name: "typedpaths", version: "20200526", hive: "NTUSER.DAT", descr: "Gets contents of user's typedpaths key", rootLine: 42,
    run: h => {
      const keyPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths";
      let out = "typedpaths v.20200526\n(NTUSER.DAT) Gets contents of user's typedpaths key\n\n";
      const key = findKey(h, keyPath);
      if (!key) return out + `${keyPath} not found.\n`;
      out += `${keyPath}\nLastWrite Time ${dateFromEpoch(key.lastWrite)}Z\n`;
      if (!key.values.length) return out + `${keyPath} has no values.\n`;
      out += "\n";
      const paths: Record<string, string> = {};
      for (const v of key.values) paths[v.name.replace(/^url/, "")] = v.data;
      const num = (s: string) => { const n = parseFloat(s); return Number.isFinite(n) ? n : 0; };
      for (const p of Object.keys(paths).sort((a, b) => num(a) - num(b))) out += `${("url" + p).padEnd(8)} ${paths[p].padEnd(30)}\n`;
      return out;
    },
  },
];

const SYNTAX = `Rip v.3.0 - CLI RegRipper tool
Rip [-r Reg hive file] [-f profile] [-p plugin] [options]
Parse Windows Registry files, using either a single module, or a profile.

NOTE: This tool does NOT automatically process Registry transaction logs! The tool
does check to see if the hive is dirty, but does not automatically process the
transaction logs.  If you need to incorporate transaction logs, please consider
using yarp + registryFlush.py, or rla.exe from Eric Zimmerman.

  -r [hive] .........Registry hive file to parse
  -d ................Check to see if the hive is dirty
  -g ................Guess the hive file type
  -a ................Automatically run hive-specific plugins
  -aT ...............Automatically run hive-specific TLN plugins
  -f [profile].......use the profile
  -p [plugin]........use the plugin
  -l ................list all plugins
  -c ................Output plugin list in CSV format (use with -l)
  -s systemname......system name (TLN support)
  -u username........User name (TLN support)
  -uP ...............Update default profiles
  -h.................Help (print this information)

Ex: C:\\>rip -r c:\\case\\system -f system
    C:\\>rip -r c:\\case\\ntuser.dat -p userassist
    C:\\>rip -r c:\\case\\ntuser.dat -a
    C:\\>rip -l -c

All output goes to STDOUT; use redirection (ie, > or >>) to output to a file.

copyright 2020 Quantum Analytics Research, LLC
`;

export const regripper: Tool = (args, _stdin, ctx) => {
  let hive = "", plugin = "", list = false, csv = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h") return { out: SYNTAX };
    if (a === "-r") { hive = args[++i] ?? ""; continue; }
    if (a === "-p") { plugin = args[++i] ?? ""; continue; }
    if (a === "-l") { list = true; continue; }
    if (a === "-c") { csv = true; continue; }
    if (["-a", "-aT", "-f", "-g", "-d", "-uP"].includes(a)) return { out: "", err: `rip: ${a}: profiles and hive checks are not installed on this workstation; run one plugin with -p (rip -l lists them)\n`, code: 1 };
    if (a === "-s" || a === "-u") { i++; continue; }
    return { out: SYNTAX };
  }
  if (list) {
    if (csv) return { out: "Plugin,Version,Hive,Description\n" + PLUGINS.map(p => `${p.name},${p.version},${p.hive},${p.descr}`).join("\n") + "\n" };
    return { out: PLUGINS.map((p, i) => `${i + 1}. ${p.name} v.${p.version} [${p.hive}]\n   - ${p.descr}\n\n`).join("") };
  }
  if (!hive && !plugin) return { out: SYNTAX };
  if (!hive) return { out: "", err: "You must enter a hive file path/name.\n", code: 255 };
  if (!plugin) return { out: SYNTAX };
  const p = PLUGINS.find(x => x.name === plugin);
  const pluginFile = `${PLUGIN_DIR}${plugin}.pl`;
  if (!p) return { out: "", err: `${pluginFile} not found.\n`, code: 2 };
  const launch = `Launching ${p.name} v.${p.version}\n`;
  const abs = ctx.resolve(hive);
  const f = ctx.vfs.file(abs);
  const recs = f?.records as RegHive | undefined;
  if (!f || !recs || !Array.isArray(recs.keys)) {
    return { out: `${p.name} v.${p.version}\n(${p.hive}) ${p.descr}\n\n`, err: `${launch}Error in ${pluginFile}: Can't call method "get_root_key" on an undefined value at ${pluginFile} line ${p.rootLine}.\n\n`, code: 0 };
  }
  return { out: p.run(recs), err: launch };
};

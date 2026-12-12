/**
 * Attacker-artifact variation (VAR-004, 2026-12-12). variation.ts draws fresh attacker addresses and domains per
 * render; this layer does the same for the attacker's other values, so a learner who played a story once has
 * nothing to remember the next time:
 *
 *  - file hashes (SHA-256, SHA-1, MD5, imphash) of the attacker's files: minted from the render seed, one new
 *    value per authored value, so one file keeps one hash in every row, record, intel answer and EDR view;
 *  - lure and payload file names: the number in a lure name (Invoice_84421.iso), the build in a fake update's
 *    version (Chrome_Update_127.0.6533.js), and a dropped payload's name (update.dat, sysupd32.exe) drawn from
 *    a pool of the same kind; the lure's word (invoice, statement, shipment ...) changes only where every
 *    mention of it travels with the lure's number, so no sentence keeps the old word next to the new file;
 *  - the attacker's user agent: the browser major (and the build of a full version) near the authored one, a
 *    tool's version from that tool's real release line;
 *  - generated (DGA) domain names: the same word-list method, new words, the authored length and TLD;
 *  - encoded commands: every base64 command (PowerShell -EncodedCommand is UTF-16LE) is decoded, given the same
 *    swaps as the plain text (addresses, domains, names), and encoded again, so decoding it shows this render's
 *    values.
 *
 * Never varied: hashes in the real-sample database (hashDatabase.ts), a value the company's noise or a benign row
 * of the story also shows, a hash a row ties to a signed OS / application binary, OS and application image names,
 * named tools (mimikatz, rclone, PsExec ...), a masquerade name (svchost_update.exe, AdobeARMHelper.exe), a
 * trojanized installer named after its product, a file in Program Files (a vendor's binary), and identifiers.
 *
 * Pure and seeded: every new value is drawn from a stream keyed by the render key and the authored value, so the
 * same seed always gives the same render whatever the order, and two seeds differ. No Node API (the browser can
 * instantiate a story too).
 */
import type { TelemetryEvent } from "./types";
import { lookupHash } from "./hashDatabase";
import { osImagePath, OS_IMAGE_PATH } from "@/lib/logs/native/sources/_proc-identity";
import { streamOf } from "@/lib/team/variety";
import { DEFAULT_UA } from "@/lib/logs/native/sources/_identity-common";
import { CHROME_UA as ZIA_CHROME_UA } from "@/lib/logs/native/sources/zscaler_zia";

const isAttackRow = (e: TelemetryEvent) => !e.is_baseline && e.expected_verdict !== "fp" && !e.fp_explanation;
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const lc = (s: string) => s.toLowerCase();
/** Keys whose value is an identifier the engine joins on: never rewritten. */
const ID_KEY = /^(id|incident_id|story_id|inject_id|parent_id|chain_id)$/;

export interface ArtifactVariation {
  hashes: Record<string, string>;
  names: Record<string, string>;
  uas: Record<string, string>;
  /** Generated (DGA) names. */
  dga: Record<string, string>;
  /** Base64 commands re-encoded (old blob → new blob). */
  blobs: Record<string, string>;
}

// ── Walking ──────────────────────────────────────────────────────────────────

/** Every string of a value with its dotted key path. */
function eachString(v: unknown, fn: (s: string, key: string) => void, key = ""): void {
  if (typeof v === "string") { fn(v, key); return; }
  if (Array.isArray(v)) { for (const x of v) eachString(x, fn, key); return; }
  if (v && typeof v === "object") for (const [k, x] of Object.entries(v as Record<string, unknown>)) eachString(x, fn, key ? `${key}.${k}` : k);
}

/** A copy of a value with every string (identifier keys excepted) rewritten. */
export function mapStrings<T>(v: T, fn: (s: string) => string, key = ""): T {
  if (typeof v === "string") return (ID_KEY.test(key) ? v : fn(v)) as T;
  if (Array.isArray(v)) return v.map(x => mapStrings(x, fn, key)) as T;
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[k] = mapStrings(x, fn, k);
    return out as T;
  }
  return v;
}

/** One regex replacement for a whole map (longest key first, so a key inside another never wins). */
export function swapper(map: Map<string, string>, opts: { flags?: string; before?: string; after?: string; caseOf?: boolean } = {}): (s: string) => string {
  if (!map.size) return s => s;
  const keys = [...map.keys()].sort((a, b) => b.length - a.length);
  const re = new RegExp(`${opts.before ?? ""}(?:${keys.map(esc).join("|")})${opts.after ?? ""}`, opts.flags ?? "g");
  const ci = (opts.flags ?? "").includes("i");
  const get = (m: string) => map.get(m) ?? (ci ? map.get(lc(m)) : undefined);
  return s => s.replace(re, m => {
    const n = get(m);
    if (n === undefined) return m;
    return opts.caseOf ? caseLike(m, n) : n;
  });
}

/** `next` written in the letter case of `like` (all upper, all lower, else first letter upper or as drawn). */
function caseLike(like: string, next: string): string {
  const letters = like.replace(/[^A-Za-z]/g, "");
  if (letters && letters === letters.toUpperCase()) return next.toUpperCase();
  if (letters && letters === letters.toLowerCase()) return next.toLowerCase();
  return /^[A-Z]/.test(like) ? next.charAt(0).toUpperCase() + next.slice(1) : next;
}

// ── Hashes ───────────────────────────────────────────────────────────────────

const HEX_RE = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
const HASH_KEY = /sha|md5|hash|digest/i;

/** Signed OS and application binaries, script hosts and runtimes: their hash is the vendor's build, a world value. */
const LEGIT_IMAGE = /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|svchost|explorer|msiexec|wmic|reg|net1?|sc|curl|conhost|taskhostw|dllhost|winword|excel|powerpnt|outlook|onenote|teams|ms-teams|onedrive|chrome|msedge|firefox|iexplore|acrord32|acrobat|7z|7zg|7zfm|winrar|putty|java|javaw|python[0-9.]*|node|docker|sqlservr|sqlcmd|w3wp|code|slack|zoom|bash|sh|zsh|dash|perl|ruby|osascript|robocopy|tar|lsass|services|wininit|winlogon|csrss|smss|userinit|sihost|runtimebroker|searchindexer|spoolsv|mstsc|msbuild|installutil|regasm|odbcconf|wsmprovhost|wmiprvse|vssadmin|wevtutil|ntdsutil|nltest|whoami|systeminfo|ipconfig|nslookup|dsacls|klist|netsh|fodhelper|psexesvc|tasklist|taskkill|bcdedit|wbadmin|icacls|takeown|findstr|ping|arp|route|hostname|quser|query|esentutl|makecab|expand|forfiles|cmstp|consent|wuauclt|gpupdate|notepad|calc|eventvwr|sdclt|computerdefaults|msdt|nc|ncat)(\.exe)?$/i;
/** Real tools an attacker runs under their own name: the name stays (the hash of a rebuilt copy still varies). */
const NAMED_TOOL = /^(mimikatz|rclone|psexec|psexec64|inveigh|rubeus|sharphound|bloodhound|adfind|adfsdump|procdump|procdump64|plink|chisel|ngrok|anydesk|teamviewer\w*|screenconnect[\w.]*|impacket|secretsdump|wmiexec|lazagne|nanodump|certify|seatbelt|winpeas|linpeas|pspy|kerbrute|crackmapexec|netexec|cobaltstrike|beacon|sliver|metasploit|meterpreter)(\.\w+)?$/i;
/** Windows' own libraries and service binaries a story names (a LOLBin DLL, a module in a stack): never an attacker's. */
const OS_LIBRARY = /^(comsvcs|ntdll|kernel32|kernelbase|advapi32|user32|gdi32|scrobj|webengine4|vaultcli|samlib|samsrv|wdigest|dbghelp|dbgcore|mscoree|clr|clrjit|amsi|wininet|winhttp|urlmon|shell32|ole32|oleaut32|combase|rpcrt4|sechost|bcrypt|bcryptprimitives|crypt32|cryptbase|cryptdll|netapi32|wtsapi32|msvcrt|ucrtbase|vcruntime140|msvcp140|jscript|jscript9|vbscript|mshtml|ieframe|version|uxtheme|dwrite|ws2_32|mswsock|dnsapi|iphlpapi|winsta|secur32|sspicli|lsasrv|kerberos|msv1_0|ntdsai|ntdsa|w3wphost|iiscore|inetinfo|aspnet_isapi|runcommandextension|waappagent|windowsazureguestagent|mscorsvw|ngen|wermgr|werfault|dllhost|mmc|lsaiso|ntoskrnl|hal|win32k|win32kfull|ci|cng|fltmgr|tcpip|srv2|mrxsmb|rdpclip|tstheme|termsrv|wbemcomn|wmiutils|fastprox)(\.(dll|exe|sys))?$/i;
const isLegitImage = (name: string) => !!osImagePath(name) || LEGIT_IMAGE.test(name) || LEGIT_IMAGE.test(name.replace(/\.exe$/i, "")) || OS_LIBRARY.test(name);
/** A folder an attacker does not write a payload of its own name into: the OS's, a vendor's install, an agent's plug-ins. */
const VENDOR_DIR = /\\windows\\(system32|syswow64|winsxs|microsoft\.net|servicing|inf)\\|\\inetsrv\\|program files|\\packages\\plugins\\|\\windowsazure\\|\/usr\/(lib|bin|sbin)\//i;

const baseOf = (p: string) => p.split(/[\\/]/).pop() ?? p;

/** The image a hash key names in its own record: `process.hash.sha256` → process.name, `InitiatingProcessSHA256` → InitiatingProcessFileName. */
function pairedNames(flat: Map<string, string>, key: string): string[] {
  const prefix = key.replace(/(\.?hash(es)?)?\.?(sha256|sha1|md5|imphash)(hashdata)?$/i, "");
  const out: string[] = [];
  for (const leaf of ["name", "FileName", "executable", "path", "ImageFileName", "Image", "image", "file.name", "file.path", "FilePath", "TargetFilename", "ImageLoaded"]) {
    for (const k of prefix ? [`${prefix}.${leaf}`, `${prefix}${leaf}`] : [leaf]) {
      const v = flat.get(k);
      if (v) out.push(baseOf(v));
    }
  }
  return out;
}

function flatten(v: unknown, out = new Map<string, string>(), key = ""): Map<string, string> {
  eachString(v, (s, k) => out.set(k, s), key);
  return out;
}

/** Attacker hashes of the story: in a hash field of an attack row, not a real sample, not benign, not a signed binary's. */
function attackerHashes(events: TelemetryEvent[], benign: string): Set<string> {
  const found = new Set<string>(), legit = new Set<string>();
  for (const e of events) {
    if (!isAttackRow(e)) continue;
    const flat = flatten(e);
    for (const [k, v] of flat) {
      if (!HASH_KEY.test(k.split(".").pop() ?? k) && !/hash/i.test(k)) continue;
      for (const m of v.matchAll(HEX_RE)) {
        const h = lc(m[0]);
        // The record names the binary the hash is of: a signed OS / application image keeps its build's hash.
        const names = k.startsWith("process.hash") ? [e.process?.name ?? "", baseOf(e.process?.path ?? "")]
          : k.startsWith("file.") ? [e.file?.name ?? "", baseOf(e.file?.path ?? "")] : pairedNames(flat, k);
        if (names.some(n => n && isLegitImage(n))) legit.add(h);
        found.add(h);
      }
    }
  }
  return new Set([...found].filter(h => !legit.has(h) && !lookupHash(h) && !benign.includes(h)));
}

function mintHex(key: string, len: number): string {
  const r = streamOf(key, "hex");
  let out = "";
  while (out.length < len) out += Math.floor(r() * 0x100000000).toString(16).padStart(8, "0");
  return out.slice(0, len);
}

// ── File names ───────────────────────────────────────────────────────────────

const NAME_RE = /(?<![A-Za-z0-9_.\-$%])([A-Za-z0-9][A-Za-z0-9_.\-]*?)\.(exe|dll|dat|bin|tmp|iso|img|vhdx?|lnk|js|jse|vbs|hta|ps1|bat|cmd|scr|pif|msi|docm|xlsm|zip|rar|7z|bak|sh)(?![A-Za-z0-9_])/gi;
const PAYLOAD_EXT = /^(exe|scr|dll|dat|bin|tmp|ps1|bat|cmd|vbs|js|jse|hta|sh)$/i;
/** A name that imitates a real binary or brand on purpose: the imitation is the point, it stays. */
const MASQUERADE = /svchost|lsass|explorer|chrome|edge|firefox|adobe|acro|office|outlook|teams|onedrive|google|microsoft|msft|defender|windows|java|zoom|slack|intel|nvidia|realtek|dropbox|vmware|citrix|cisco|setup|install|activator|crack|keygen|patch|portable|bootstrap|jquery|w3wp|iis|sql|backup|restore|readme|decrypt|ransom|note/i;
const YEAR = /^(19|20)\d\d$/;
/** A name built on an OS image's own (taskhost.exe, an old Windows name; lsass_dump): imitation, so it stays. */
const OS_STEMS = [...new Set([...Object.keys(OS_IMAGE_PATH).map(n => n.replace(/\.exe$/, "")), "taskhost", "csrss", "lsm", "wininit"])].filter(n => n.length >= 5);
const imitatesOs = (stem: string) => OS_STEMS.some(n => lc(stem).includes(n));

const POOLS: Record<string, string[]> = {
  exe: ["svchelper", "winupd_helper", "sysupd32", "msupdsvc", "winupdsvc", "svcupd64", "wuhelper", "updsvc", "syncagent", "netsvc32", "sysdiag", "hostupd",
    "drvsync", "rtkhelper", "secupd", "mscache", "wincfg32", "cfgsync", "taskagent", "devmgrsvc", "perfhost32", "sysevt", "nethelper", "updmgr"],
  dll: ["core", "libupd", "winhttpx", "msvcx64", "cryptx", "modsync", "appcore", "netcore32", "helper64", "ldr", "uxcore", "dataproc", "sysmod", "wincomx"],
  dat: ["update", "cache", "data", "blob", "pack", "cfg", "ib", "mod", "res", "x64", "chunk", "state", "index", "store", "temp1", "dl"],
  ps1: ["init", "setup", "run", "upd", "loader", "check", "sync", "task", "boot", "stage", "cfg", "agent"],
  sh: ["init", "run", "upd", "agent", "sync", "check", "boot", "x"],
};
const poolOf = (ext: string) => {
  const e = lc(ext);
  if (e === "exe" || e === "scr") return POOLS.exe;
  if (e === "dll") return POOLS.dll;
  if (e === "dat" || e === "bin" || e === "tmp") return POOLS.dat;
  if (e === "sh") return POOLS.sh;
  return POOLS.ps1;
};

/** Lure words that read alike in a subject line; a word changes only inside its group. */
const LURE_GROUPS: string[][] = [
  ["invoice", "statement", "bill"],
  ["remittance", "payment"],
  ["delivery", "shipment", "parcel", "consignment"],
  ["order", "quote"],
  ["payslip", "payroll"],
];
const groupOf = (w: string) => LURE_GROUPS.find(g => g.includes(lc(w)));

interface NamePlan {
  /** stem.ext (lower) → new stem.ext */
  files: Map<string, string>;
  /** bare stem (lower) → new stem: replaced as a whole token (digits stems) or a folder segment (pool stems) */
  stems: Map<string, string>;
  folderStems: Map<string, string>;
  /** lure number → new number, rewritten only in strings that name the lure's word */
  numbers: { word: string; from: string; to: string }[];
  /** lure word (lower) → new word, rewritten only in strings that carry its number */
  words: { word: string; to: string; number: string }[];
}

function drawDigits(r: () => number, d: string): string {
  for (let t = 0; t < 20; t++) {
    let s = "";
    for (let i = 0; i < d.length; i++) s += String(i === 0 && d.length > 1 ? 1 + Math.floor(r() * 9) : Math.floor(r() * 10));
    if (s !== d) return s;
  }
  return d;
}

function planNames(events: TelemetryEvent[], benign: string, storyText: string, key: string, used: Set<string>, attackerHosts: Set<string>, extraText: string[] = []): NamePlan {
  const plan: NamePlan = { files: new Map(), stems: new Map(), folderStems: new Map(), numbers: [], words: [] };
  const seen = new Map<string, { stem: string; ext: string }>();
  const inProgramFiles = new Set<string>(), worldServed = new Set<string>(), onDisk = new Set<string>();
  for (const e of events) {
    if (!isAttackRow(e)) continue;
    eachString(e, (s, k) => {
      if (/^(description|title|hint|explanation|blend_note|it_context)/.test(k)) return;
      for (const m of s.matchAll(NAME_RE)) {
        const stem = m[1], ext = m[2];
        const name = lc(`${stem}.${ext}`);
        if (!seen.has(name)) seen.set(name, { stem, ext });
        const at = m.index ?? 0;
        const before = s.slice(Math.max(0, at - 160), at);
        // Only the path that leads to this name counts (the last path start before it).
        const path = before.slice(Math.max(before.lastIndexOf(" "), before.lastIndexOf('"'), -1) + 1);
        if (VENDOR_DIR.test(path) || /program files/i.test(before)) inProgramFiles.add(name);
        // Served by a web host (https://host/.../name): the attacker's file only when the host is the attacker's.
        // (Zscaler and other proxies log the URL without its scheme: "challenges.cloudflare.com/turnstile/v0/api.js".)
        const url = /(?:(?:https?|ftp):\/\/|^|[\s"'=])((?:[a-z0-9-]+\.)+[a-z]{2,12}(?::\d+)?)\/[^\s"']*$/i.exec(before);
        if (url && !/\s/.test(before.slice(url.index))) {
          const host = url[1].toLowerCase().replace(/:\d+$/, "");
          if (!attackerHosts.has(host) && !attackerHosts.has(host.split(".").slice(-2).join("."))) worldServed.add(name);
        } else onDisk.add(name);
      }
    });
  }
  const lowerStory = lc(storyText);
  const chosen = new Map<string, string>();
  const numberMap = new Map<string, string>();
  const taken = (cand: string) => used.has(lc(cand)) || benign.includes(lc(cand)) || lowerStory.includes(lc(cand));
  // A product name (SwiftPDF, NoteSnap, SpeedBoost: an inner capital) is the story's app, real or trojanized, and a name
  // that shares its stem with a kept installer (SwiftPDF.exe beside SwiftPDF_Setup.exe) is that app: both stay.
  const product = (stem: string) => /[a-z][A-Z]/.test(stem);
  const kept = [...seen.values()].filter(({ stem }) => product(stem) || MASQUERADE.test(stem)).map(({ stem }) => lc(stem));
  for (const [name, { stem, ext }] of [...seen].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (isLegitImage(name) || NAMED_TOOL.test(name) || NAMED_TOOL.test(stem) || inProgramFiles.has(name)) continue;
    // A file only ever seen as a path on a service's own host (Cloudflare's turnstile api.js) is that service's.
    if (worldServed.has(name) && !onDisk.has(name)) continue;
    if (product(stem) || imitatesOs(stem) || kept.some(k => k !== lc(stem) && lc(stem).length >= 5 && k.includes(lc(stem)))) continue;
    if (benign.includes(name)) continue;
    const lstem = lc(stem);
    if (plan.stems.has(lstem)) { plan.files.set(name, `${plan.stems.get(lstem)}.${ext}`); continue; }
    if (chosen.has(lstem)) { plan.files.set(name, `${chosen.get(lstem)}.${ext}`); continue; }
    const r = streamOf(key, `name:${lstem}`);
    const version = /(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?/.exec(stem);
    const runs = [...stem.matchAll(/\d+/g)].map(m => m[0]).filter(d => d.length >= 3 && !YEAR.test(d));
    if (version) {
      // A fake update's version: the major stays (it names the browser it imitates), the build changes.
      const [all, major, minor, build, patch] = version;
      const next = `${major}.${minor}.${drawDigits(r, build)}${patch !== undefined ? `.${drawDigits(r, patch)}` : ""}`;
      const ns = stem.replace(all, next);
      if (!taken(ns)) { plan.stems.set(lstem, ns); plan.files.set(name, `${ns}.${ext}`); }
      continue;
    }
    if (runs.length && !MASQUERADE.test(stem.replace(/\d+/g, ""))) {
      // A lure's number: a new one; its word changes too where every mention of the word travels with the number.
      let ns = stem;
      const numbers: NamePlan["numbers"] = [], words: NamePlan["words"] = [];
      for (const d of runs) {
        // One number, one new number across the story: the ZIP and the .pdf.exe inside it keep sharing it.
        const to = numberMap.get(d) ?? drawDigits(streamOf(key, `num:${d}`), d);
        numberMap.set(d, to);
        ns = ns.replace(new RegExp(`(?<!\\d)${d}(?!\\d)`), to);
        const word = /[A-Za-z]{3,}/.exec(stem)?.[0];
        if (word) numbers.push({ word: lc(word), from: d, to });
      }
      const word = /^[A-Za-z]{2,}/.exec(stem)?.[0];
      const group = word ? groupOf(word) : undefined;
      if (word && group && runs.length === 1) {
        // Every mention of the word sits in a string that also carries the lure number (or the file name itself).
        const wre = new RegExp(`(?<![A-Za-z])${esc(word)}(?![A-Za-z])`, "i");
        const lonely = storyStrings(events).concat(extraText).some(s => wre.test(s) && !s.includes(runs[0]));
        const others = group.filter(w => w !== lc(word));
        if (!lonely && others.length) {
          const to = others[Math.floor(r() * others.length) % others.length];
          words.push({ word: lc(word), to, number: runs[0] });
          ns = caseLike(word, to) + ns.slice(word.length);
        }
      }
      if (ns !== stem && !taken(ns)) { plan.stems.set(lstem, ns); plan.files.set(name, `${ns}.${ext}`); plan.numbers.push(...numbers); plan.words.push(...words); }
      continue;
    }
    // A dropped payload with a plain name: another name of its kind.
    if (!PAYLOAD_EXT.test(ext) || MASQUERADE.test(stem) || stem.length > 24 || /\s/.test(stem)) continue;
    const pool = poolOf(ext).filter(p => lc(p) !== lstem && !taken(`${p}.${ext}`) && !used.has(lc(p)));
    if (!pool.length) continue;
    const pick = caseLike(stem, pool[Math.floor(r() * pool.length) % pool.length]);
    used.add(lc(pick));
    // Its folder of the same name (C:\ProgramData\MsUpdSvc\msupdsvc.exe) goes with it, when no benign path has one.
    if (lstem.length >= 5 && !benign.includes(lstem)) plan.folderStems.set(lstem, pick);
    chosen.set(lstem, pick);
    plan.files.set(name, `${pick}.${ext}`);
  }
  return plan;
}

function storyStrings(events: TelemetryEvent[]): string[] {
  const out: string[] = [];
  for (const e of events) eachString(e, (s, k) => { if (!ID_KEY.test(k.split(".").pop() ?? "")) out.push(s); });
  return out;
}

function nameSwapper(plan: NamePlan): (s: string) => string {
  const files = swapper(plan.files, { flags: "gi", before: "(?<![A-Za-z0-9_\\-])", after: "(?![A-Za-z0-9_])", caseOf: true });
  const stems = swapper(plan.stems, { flags: "gi", before: "(?<![A-Za-z0-9_\\-])", after: "(?![A-Za-z0-9_])", caseOf: true });
  const folders = swapper(plan.folderStems, { flags: "gi", before: "(?<=[\\\\/])", after: "(?=[\\\\/])", caseOf: true });
  return s => {
    let out = folders(stems(files(s)));
    for (const w of plan.words) {
      if (!out.includes(w.number)) continue;
      out = out.replace(new RegExp(`(?<![A-Za-z])${esc(w.word)}(?![A-Za-z])`, "gi"), m => caseLike(m, w.to));
    }
    for (const n of plan.numbers) {
      if (!new RegExp(`(?<![A-Za-z])${esc(n.word)}|${esc(plan.words.find(w => w.word === n.word)?.to ?? "\u0000")}`, "i").test(out)) continue;
      out = out.replace(new RegExp(`(?<!\\d)${n.from}(?!\\d)`, "g"), n.to);
    }
    return out;
  };
}

// ── User agents ──────────────────────────────────────────────────────────────

const UA_KEY = /user.?agent|^ua$|useragent/i;
const PRIVATE_V4 = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/;
/** The agents the native layer prints for a row that names none (the fleet's browser): never an attacker's. */
const WORLD_UAS = new Set([DEFAULT_UA, ZIA_CHROME_UA]);
/** Real release lines of the tools attackers script with (each a published version). */
const TOOL_VERSIONS: [RegExp, string[]][] = [
  [/^python-requests\/[\d.]+$/, ["2.28.2", "2.31.0", "2.32.2", "2.32.3", "2.29.0", "2.30.0"]],
  [/^python-httpx\/[\d.]+$/, ["0.25.2", "0.26.0", "0.27.0", "0.27.2", "0.28.1"]],
  [/^curl\/[\d.]+$/, ["7.81.0", "7.88.1", "8.4.0", "8.5.0", "8.7.1", "8.9.1"]],
  [/^Java\/[\d._]+$/, ["11.0.18", "11.0.19", "11.0.20", "11.0.21", "11.0.22", "17.0.8", "17.0.9"]],
  [/^node-fetch\/[\d.]+$/, ["2.6.9", "2.7.0", "3.3.1", "3.3.2"]],
  [/^Wget\/[\d.]+/i, ["1.20.3", "1.21.2", "1.21.4"]],
  [/^aws-cli\/[\d.]+/, ["2.13.25", "2.15.30", "2.17.18", "2.18.4"]],
];

function mutateUa(quoted: string, r: () => number): string {
  // A log that quotes the header (Azure Storage's UserAgentHeader "\"python-requests/2.32.3\"") keeps its quotes.
  const q = /^"(.*)"$/.exec(quoted);
  if (q) return `"${mutateUa(q[1], r)}"`;
  const ua = quoted;
  const tool = TOOL_VERSIONS.find(([re]) => re.test(ua));
  if (tool) {
    const vs = tool[1].filter(v => !ua.endsWith(`/${v}`));
    return ua.replace(/\/[\d._]+$/, `/${vs[Math.floor(r() * vs.length) % vs.length]}`);
  }
  // Windows PowerShell's agent carries the OS build (22621 is Windows 11 22H2): only the revision moves.
  const wps = /WindowsPowerShell\/5\.1\.(\d+)\.(\d+)/.exec(ua);
  if (wps) return ua.replace(wps[0], `WindowsPowerShell/5.1.${wps[1]}.${drawDigits(r, wps[2])}`);
  // A browser: one new major for Chrome / Edge (they ship together) and one for Firefox, near the authored one.
  const step = () => [-3, -2, -1, 1, 2][Math.floor(r() * 5) % 5];
  let out = ua;
  const chrome = /Chrome\/(\d+)\./.exec(ua);
  if (chrome) {
    const m = Number(chrome[1]), n = m + step();
    out = out.replace(/Chrome\/\d+\.0\.(\d+)\.(\d+)/, (all, b: string, p: string) => b === "0" ? `Chrome/${n}.0.0.0` : `Chrome/${n}.0.${drawDigits(r, b)}.${drawDigits(r, p)}`)
      .replace(/Edg\/(\d+)\.0\.(\d+)\.(\d+)/, (all, _m: string, b: string, p: string) => b === "0" ? `Edg/${n}.0.0.0` : `Edg/${n}.0.${drawDigits(r, b)}.${drawDigits(r, p)}`);
  }
  const ff = /Firefox\/(\d+)\.0/.exec(ua);
  if (ff) {
    const n = Number(ff[1]) + step();
    out = out.replace(/rv:\d+\.0/, `rv:${n}.0`).replace(/Firefox\/\d+\.0/, `Firefox/${n}.0`);
  }
  if (out !== ua) return out;
  // Any other product/version token (a CLI, an SDK, an agent): the last number moves.
  return ua.replace(/(\/v?\d+\.\d+\.)(\d+)(?!.*\/v?\d+\.\d+\.\d)/, (all, head: string, last: string) => `${head}${Math.max(0, Number(last) + 1 + Math.floor(r() * 6))}`);
}

/** The browser field a record derives from its user agent ("Chrome 151.0.0"): follows the UA in that row. */
function browserFieldSwap(oldUa: string, newUa: string): ((s: string) => string) | null {
  const o = /(?:Chrome|Firefox)\/(\d+)/.exec(oldUa)?.[1], n = /(?:Chrome|Firefox)\/(\d+)/.exec(newUa)?.[1];
  if (!o || !n || o === n) return null;
  const re = new RegExp(`\\b(Chrome|Edge|Firefox|Microsoft Edge) ${o}(?=[.\\s"]|$)`, "g");
  return s => s.replace(re, (_m, b: string) => `${b} ${n}`);
}

// ── Generated (DGA) domains ──────────────────────────────────────────────────

const DGA_WORDS = ["harbor", "lantern", "quiet", "meadow", "signal", "carrier", "copper", "orchard", "winter", "velvet", "river", "honest", "silent", "harvest",
  "marble", "amber", "field", "north", "gentle", "stone", "bridge", "lock", "paper", "hollow", "pine", "castle", "garden", "quill", "bright", "canvas",
  "silver", "maple", "falcon", "ember", "cedar", "willow", "summit", "coral", "frost", "meadow", "rapid", "golden", "hidden", "lunar", "polar", "rustic",
  "shadow", "timber", "violet", "breeze", "cobalt", "dawn", "echo", "forest", "glacier", "island", "jasper", "kettle", "linen", "mosaic", "nectar", "olive"];

/** A story's generated names: ≥5 distinct long letters-only names its attack rows look up. */
function dgaNames(events: TelemetryEvent[], benign: string): string[] {
  const names = new Set<string>();
  for (const e of events) {
    if (!isAttackRow(e)) continue;
    const q = lc(e.dns?.query ?? "");
    if (/^[a-z]{14,24}\.(com|net|org|info|biz)$/.test(q) && !benign.includes(q)) names.add(q);
  }
  return names.size >= 5 ? [...names].sort() : [];
}

// ── Encoded commands ─────────────────────────────────────────────────────────

const B64_RE = /[A-Za-z0-9+/]{24,}={0,2}/g;
function decode(blob: string): { text: string; wide: boolean } | null {
  let bin: string;
  try { bin = atob(blob.length % 4 ? blob + "=".repeat(4 - (blob.length % 4)) : blob); } catch { return null; }
  let wide = "";
  for (let i = 0; i + 1 < bin.length; i += 2) wide += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
  const printable = (t: string) => /^[\x20-\x7e\r\n\t]{8,}$/.test(t);
  if (bin.length % 2 === 0 && printable(wide)) return { text: wide, wide: true };
  if (printable(bin)) return { text: bin, wide: false };
  return null;
}
function encode(text: string, wide: boolean, padded: boolean): string {
  let bin = "";
  for (const ch of text) { const c = ch.charCodeAt(0); bin += wide ? String.fromCharCode(c & 0xff, (c >> 8) & 0xff) : String.fromCharCode(c & 0xff); }
  const out = btoa(bin);
  return padded ? out : out.replace(/=+$/, "");
}

/**
 * Every base64 command of the story decoded, rewritten with `fn` (the render's swaps) and encoded again; the
 * new blob replaces the old one everywhere it is quoted.
 */
export function reencodeCommands<S extends { id: string; events: TelemetryEvent[] }>(story: S, fn: (s: string) => string): { story: S; blobs: Record<string, string> } {
  const map = new Map<string, string>();
  for (const s of storyStrings(story.events)) {
    for (const m of s.matchAll(B64_RE)) {
      const blob = m[0];
      if (map.has(blob) || /^[A-Fa-f0-9]+$/.test(blob)) continue;
      const d = decode(blob);
      if (!d) continue;
      const next = fn(d.text);
      if (next !== d.text) map.set(blob, encode(next, d.wide, blob.endsWith("=")));
    }
  }
  if (!map.size) return { story, blobs: {} };
  const swap = swapper(map, { before: "(?<![A-Za-z0-9+/])", after: "(?![A-Za-z0-9+/=])" });
  const out = mapStrings({ ...story, id: "\u0000" } as S, swap);
  return { story: { ...out, id: story.id }, blobs: Object.fromEntries(map) };
}

// ── The layer ────────────────────────────────────────────────────────────────

/**
 * This render's attacker artifacts. `key` seeds every draw (render seed + company + story); `used` keeps two
 * storylines of one render from drawing the same payload name.
 */
export function varyAttackerArtifacts<S extends { id: string; events: TelemetryEvent[] }>(
  story: S, companyPool: TelemetryEvent[], key: string, opts: { used?: Set<string>; attackerHosts?: Iterable<string> } = {},
): { story: S; variation: Omit<ArtifactVariation, "blobs"> } {
  const benignRows = companyPool.concat(story.events.filter(e => !isAttackRow(e)));
  const benign = lc(JSON.stringify(benignRows));
  const storyText = JSON.stringify(story.events);

  // Hashes.
  const hashes = new Map<string, string>();
  for (const h of [...attackerHashes(story.events, benign)].sort()) hashes.set(h, mintHex(`${key}:hash:${h}`, h.length));
  const hashSwap = swapper(hashes, { flags: "gi", before: "(?<![A-Fa-f0-9])", after: "(?![A-Fa-f0-9])", caseOf: true });

  // File names.
  const plan = planNames(story.events, benign, storyText, key, opts.used ?? new Set(), new Set([...(opts.attackerHosts ?? [])].map(lc)),
    // The story's own text outside its rows (title, hints, debrief) counts too: "Invoice.iso" in a title keeps the word.
    (() => { const out: string[] = []; eachString({ ...story, events: [], id: "" }, s => out.push(s)); return out; })());
  const nameSwap = nameSwapper(plan);

  // User agents: the attacker's. A browser (or Windows PowerShell) agent on a row from inside the company is the
  // victim's own managed client, and the native layer's default agents are the fleet's: both are world values.
  const uas = new Map<string, string>();
  for (const e of story.events) {
    if (!isAttackRow(e)) continue;
    const inside = !!e.src_ip && (PRIVATE_V4.test(e.src_ip) || benign.includes(`"${e.src_ip}"`));
    eachString(e, (s, k) => {
      if (!UA_KEY.test(k.split(".").pop() ?? k) || uas.has(s) || s.length < 6 || benign.includes(lc(s))) return;
      const bare = s.replace(/^"(.*)"$/, "$1");
      if (WORLD_UAS.has(bare) || (inside && /^Mozilla\//.test(bare))) return;
      const n = mutateUa(s, streamOf(key, `ua:${s}`));
      if (n !== s) uas.set(s, n);
    });
  }
  const uaSwap = swapper(uas, { after: "(?! ?[A-Za-z]+/)" });
  const browserSwaps = [...uas].map(([o, n]) => ({ o, n, fn: browserFieldSwap(o, n) })).filter(x => x.fn);

  // Generated domains.
  const dga = new Map<string, string>();
  const dgaUsed = new Set<string>();
  for (const d of dgaNames(story.events, benign)) {
    const [name, tld] = d.split(".");
    const r = streamOf(key, `dga:${d}`);
    for (let t = 0; t < 20; t++) {
      let s = "";
      let last = "";
      while (s.length < name.length) {
        // Never the same word twice in a row ("maplemaple..."): a wordlist DGA joins different words.
        let w = DGA_WORDS[Math.floor(r() * DGA_WORDS.length) % DGA_WORDS.length];
        if (w === last) w = DGA_WORDS[(DGA_WORDS.indexOf(w) + 1) % DGA_WORDS.length];
        s += w; last = w;
      }
      const cand = `${s.slice(0, name.length)}.${tld}`;
      if (cand !== d && !dgaUsed.has(cand) && !benign.includes(cand) && !storyText.toLowerCase().includes(cand)) { dga.set(d, cand); dgaUsed.add(cand); break; }
    }
  }
  const dgaSwap = swapper(dga, { flags: "gi", before: "(?<![A-Za-z0-9-])", after: "(?![A-Za-z0-9-])" });

  const text = (s: string) => dgaSwap(uaSwap(nameSwap(hashSwap(s))));
  const events = story.events.map(e => {
    let row = mapStrings(e, text);
    // A record's browser field follows the agent its row carries.
    for (const b of browserSwaps) if (JSON.stringify(e).includes(b.o)) row = mapStrings(row, b.fn!);
    return row;
  });
  const rest = mapStrings({ ...story, events: [], id: "\u0000" } as S, text);
  return {
    story: { ...rest, id: story.id, events },
    variation: { hashes: Object.fromEntries(hashes), names: Object.fromEntries(plan.files), uas: Object.fromEntries(uas), dga: Object.fromEntries(dga) },
  };
}

/** The plain-text swaps of a render as one function (for encoded commands): addresses, domains, then artifacts. */
export function composeSwaps(ips: Record<string, string>, domains: Record<string, string>, art: Omit<ArtifactVariation, "blobs">): (s: string) => string {
  const ipMap = new Map(Object.entries(ips));
  const dashed = new Map([...ipMap].map(([a, b]) => [a.replace(/\./g, "-"), b.replace(/\./g, "-")]));
  const ip = swapper(ipMap, { before: "(?<![\\d.])", after: "(?![\\d])" });
  const ipd = swapper(dashed, { before: "(?<![\\d-])", after: "(?![\\d])" });
  const dom = swapper(new Map(Object.entries({ ...domains, ...art.dga })), { flags: "gi", before: "(?<![a-z0-9-])", after: "(?![a-z0-9-])" });
  const names = swapper(new Map(Object.entries(art.names)), { flags: "gi", before: "(?<![A-Za-z0-9_\\-])", after: "(?![A-Za-z0-9_])" });
  const hashes = swapper(new Map(Object.entries(art.hashes)), { flags: "gi", before: "(?<![A-Fa-f0-9])", after: "(?![A-Fa-f0-9])", caseOf: true });
  return s => hashes(names(dom(ipd(ip(s)))));
}

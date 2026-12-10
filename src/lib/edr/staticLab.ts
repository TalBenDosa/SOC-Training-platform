/**
 * Static Analysis Lab — what an analyst sees after pulling a suspect file off a host with
 * RTR `get` and opening it on an isolated analysis VM. The views reproduce the real tools'
 * output format (PE triage / Sysinternals Strings / Mandiant FLOSS / Mandiant capa), built
 * DETERMINISTICALLY from the case's own telemetry. Nothing here is a real binary, a real
 * address or a real hash of a real sample: it is simulated, realistic tool output.
 *
 * The teaching points the format is designed to carry:
 *  - A signed, legitimate file still shows CRL/OCSP URLs and ASN.1 OIDs; those are PKI noise,
 *    not IOCs. Precision matters more than recall.
 *  - `strings` misses what is built or decoded at runtime; FLOSS recovers stack / tight /
 *    decoded strings that `strings` cannot see.
 *  - capa answers "what is this capable of" (mapped to ATT&CK), not "is this malicious".
 *  - Every network IOC pulled from a sample must be pivoted in the SIEM before it is acted on.
 */
import type { EdrInvestigation, EdrProcess } from "./investigations";
import type { TelemetryEvent } from "@/lib/sim/types";
import { knownPublisher, UNKNOWN_PUBLISHER } from "./publisher";
import { hashIntel, ipIntel, domainIntel, hostnameOf, type HashIntel, type IpIntel, type DomainIntel } from "./iocIntel";

export interface SampleRef {
  name: string;            // update.dll
  path: string;            // full on-host path
  sha256: string;
  signed: boolean;
  signer?: string;
  sizeBytes: number;
  isPe: boolean;
  isDll: boolean;
  /** Export names rundll32/regsvr32 reveal from the command line (Start, DllRegisterServer…). */
  exports: string[];
  originalFileName?: string;
  /** A 32-bit (PE32) image: only a file of the SysWOW64 tree or one a 32-bit (WOW64) process
   *  loaded. Every other image on these 64-bit hosts is PE32+, so a DLL always matches the
   *  bitness of the process that loaded it (a 64-bit process cannot map a PE32 DLL). */
  x86?: boolean;
  /** Network indicators this file was observed using (the real C2 among the strings). */
  net: { ts?: string; domain?: string; ip?: string; port?: number; application?: string }[];
  /** Files it touched — a browser credential store read is a strong capability tell. */
  touched: string[];
  wroteRunKey: boolean;
}

export interface SampleEvidence {
  id: string;              // SMP-001
  collectedAt: string;     // HH:MM:SS
  host: string;
  sample: SampleRef;
}

function fnv(s: string): number {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}
/** Deterministic lowercase hex of n chars seeded by s (fake but stable; labelled as simulated). */
function hex(s: string, n: number): string {
  let out = "", i = 0;
  while (out.length < n) { out += (fnv(s + "#" + i) >>> 0).toString(16).padStart(8, "0"); i++; }
  return out.slice(0, n);
}
const baseName = (p: string) => p.split("\\").pop() ?? p;

/** Resolve the file RTR `get <path>` collected into a static-analysis sample, from the case. */
export function sampleFromPath(inv: EdrInvestigation, rawPath: string): SampleRef | null {
  const path = rawPath.trim().replace(/^"|"$/g, "");
  const lc = path.toLowerCase();
  // The process whose own image is this file, or that wrote/loaded it.
  const proc = inv.processes.find(p => (p.path ?? "").toLowerCase() === lc)
    ?? inv.processes.find(p => (p.files ?? []).some(f => f.path.toLowerCase() === lc && f.action === "write"))
    ?? inv.processes.find(p => (p.modules ?? []).some(m => m.path.toLowerCase() === lc));
  // T3V-002: what the host's logs say about THIS file (hash, size, signature), when they say it.
  const facts = inv.fileFacts?.[lc];
  if (!proc && !facts) return null;
  const name = baseName(path);
  const isPe = /\.(exe|dll|sys|scr|ocx|cpl)$/i.test(name);
  const isDll = /\.(dll|ocx|cpl)$/i.test(name);

  // Exports an analyst can infer from how the file is invoked.
  const exports: string[] = [];
  for (const p of inv.processes) {
    const cl = p.cmdline ?? "";
    if (p.path?.toLowerCase() === lc || cl.toLowerCase().includes(lc)) {
      const rd = cl.match(/rundll32(?:\.exe)?\s+[^,]+,\s*([#@\w]+)/i);
      if (rd) exports.push(rd[1]);
      if (/regsvr32/i.test(cl)) exports.push("DllRegisterServer", "DllInstall");
    }
  }
  if (isDll && !exports.length) exports.push("DllMain");

  // The sample's identity, in order: the logs' record of this file (T3V-002), the process that IS
  // this image, and only then a synthesized value. A writer's or loader's own hash is never the
  // file's hash (the side-loaded DLL used to carry its host EXE's hash).
  const imageProc = inv.processes.find(p => (p.path ?? "").toLowerCase() === lc);
  const loadedAs = inv.processes.flatMap(p => p.modules ?? []).find(m => m.path.toLowerCase() === lc);
  const sha256 = (facts?.sha256 ?? imageProc?.sha256 ?? hex("sha|" + lc, 64)).toLowerCase();
  const twin = inv.processes.find(p => (p.sha256 ?? "").toLowerCase() === sha256);
  const signed = facts?.signed ?? imageProc?.signed ?? loadedAs?.signed ?? twin?.signed ?? /^[a-z]:\\(windows|program files( \(x86\))?)\\/i.test(path);
  // The signer is the one the logs name for this file or a copy of its bytes, else the well-known
  // publisher of its install folder (publisher.ts), else unknown ("n/a" in the views). Never a
  // Microsoft signer guessed for a file outside Windows' and Microsoft's own folders.
  const twinSigner = Object.values(inv.fileFacts ?? {}).find(f => f.signer && f.sha256?.toLowerCase() === sha256)?.signer;
  const signer = !signed ? undefined
    : facts?.signer ?? loadedAs?.signer ?? twinSigner ?? knownPublisher(path);

  // T3V-003: behaviour belongs to the file that carries the payload. For a signed process that
  // loaded an unsigned module from outside Windows (DLL side-loading), that is the module: its C2,
  // its writes and its Run key; the signed host EXE itself gets nothing but its normal imports.
  // Matched by path or by hash, so a copy of the same bytes reads the same in the lab.
  const factOf = (p: string) => inv.fileFacts?.[p.toLowerCase()];
  const carrierOf = (p: EdrProcess): { path: string; sha?: string } => {
    const side = p.signed ? (p.modules ?? []).find(m => !m.signed && !/^[a-z]:\\windows\\/i.test(m.path)) : undefined;
    return side ? { path: side.path, sha: factOf(side.path)?.sha256 } : { path: p.path ?? "", sha: p.sha256 ?? factOf(p.path ?? "")?.sha256 };
  };
  const actors = inv.processes.filter(p => {
    const c = carrierOf(p);
    return c.path.toLowerCase() === lc || (!!c.sha && c.sha.toLowerCase() === sha256);
  });
  const net = actors.flatMap(p => p.network ?? []).map(c => ({ ts: c.ts, domain: c.domain, ip: c.remote_ip, port: c.remote_port, application: c.application ?? c.proto }));
  // What the code touched: never its own path or a copy of its own bytes (the same sample reads the
  // same from any folder), nor a module its host process merely loaded.
  const loadedPaths = new Set(actors.flatMap(p => (p.modules ?? []).map(m => m.path.toLowerCase())));
  const touched = [...new Set(actors.flatMap(p => (p.files ?? []).map(f => f.path)))].filter(f => f.toLowerCase() !== lc && !loadedPaths.has(f.toLowerCase()) && factOf(f)?.sha256?.toLowerCase() !== sha256);
  const wroteRunKey = actors.some(p => (p.registry ?? []).some(r => /\\Run(Once)?(\\|$)/i.test(r.path)));
  // Size must agree with the logs: the file's own logged size, else the download the writer process
  // made just before it wrote this file (e.g. 207,872 bytes over HTTP). Otherwise a stable value.
  const writer = inv.processes.find(p => (p.files ?? []).some(f => f.path.toLowerCase() === lc && f.action === "write"));
  const dl = Math.max(0, ...(writer?.network ?? []).map(c => c.bytes ?? 0));
  const sizeBytes = facts?.size ?? (dl > 4096 ? dl : 24_576 + (fnv("sz|" + sha256) % 900) * 1024);

  const wow = (q?: string) => /\\syswow64\\/i.test(q ?? "");
  const x86 = wow(path) || inv.processes.some(p => wow(p.path) && (p.modules ?? []).some(m => m.path.toLowerCase() === lc));
  return {
    name, path, sha256, signed, signer, x86,
    sizeBytes, isPe, isDll, exports: [...new Set(exports)], originalFileName: imageProc?.originalFileName ?? twin?.originalFileName,
    net, touched, wroteRunKey,
  };
}

const n = (x: number) => x.toLocaleString("en-US");

/** 1. PE triage (pestudio / Detect It Easy / Defender `fileinfo` style). */
export function peInfo(s: SampleRef): string {
  if (!s.isPe) return `${s.name} is not a PE file. Static PE triage expects a PE (.exe/.dll). SHA-256: ${s.sha256}`;
  const arch = s.x86 ? "PE32 (x86)" : "PE32+ (x64)";
  const y = 2025 + (fnv("yr" + s.sha256) % 2), mo = 1 + fnv("mo" + s.sha256) % 12, d = 1 + fnv("dy" + s.sha256) % 27;
  const compiled = `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} ${String(fnv("h" + s.sha256) % 24).padStart(2, "0")}:${String(fnv("mi" + s.sha256) % 60).padStart(2, "0")} UTC`;
  // Entropy: normal here (not packed). A packed sample in a harder case would read >7.2.
  const ent = (seed: string, lo: number, hi: number) => (lo + (fnv(seed + s.sha256) % Math.round((hi - lo) * 100)) / 100).toFixed(2);
  // Section layout that adds up: raw sizes are multiples of FileAlignment (0x200) and fill the
  // file after the 0x400-byte headers; virtual addresses start at 0x1000 and each next one is
  // the previous rounded up to SectionAlignment (0x1000), as the PE loader lays them out.
  const body = Math.max(0x800, s.sizeBytes - 0x400);
  const share: [string, number, string][] = [
    [".text", 0.62, ent("t", 6.1, 6.7)], [".rdata", 0.24, ent("r", 4.8, 5.6)],
    [".data", 0.06, ent("d", 3.2, 4.4)], [".reloc", 0.08, ent("x", 4.0, 5.0)],
  ];
  const align = (v: number, a: number) => Math.ceil(v / a) * a;
  let used = 0, va = 0x1000;
  const sections = share.map(([nm, f, e], i) => {
    const raw = i === share.length - 1 ? Math.max(0x200, align(body - used, 0x200)) : align(Math.floor(body * f), 0x200);
    const row = { nm, va, raw, e };
    used += raw; va += align(raw, 0x1000);
    return row;
  });
  // Imports an analyst would read as the file's "reach": network, crypto, process, files.
  const imports = ["KERNEL32.dll", "ADVAPI32.dll"];
  if (s.net.length) imports.push("WININET.dll", "WS2_32.dll");
  if (s.touched.some(f => /login data|cookies|crypt/i.test(f)) || s.net.length) imports.push("CRYPT32.dll");
  imports.push("USER32.dll");
  return [
    `File:         ${s.name}`,
    `Size:         ${n(s.sizeBytes)} bytes`,
    `Type:         ${arch} ${s.isDll ? "DLL" : "executable"}`,
    `MD5:          ${sampleMd5(s)}`,
    `SHA-256:      ${s.sha256}`,
    `Imphash:      ${hex("imp" + imports.join(","), 32)}`,
    `Compiled:     ${compiled}`,
    `Signature:    ${s.signed ? "signed" : "UNSIGNED  <- no Authenticode signature"}`,
    // sigcheck's Publisher line: the logged or well-known signer, else "n/a" (never an empty name).
    s.signed ? `Publisher:    ${s.signer || UNKNOWN_PUBLISHER}` : "",
    s.originalFileName ? `OriginalName: ${s.originalFileName}${s.originalFileName.toLowerCase() !== s.name.toLowerCase() ? "  <- differs from on-disk name (rename tell)" : ""}` : "",
    "",
    "Sections      VirtAddr    RawSize     Entropy",
    ...sections.map(({ nm, va, raw, e }) => `  ${nm.padEnd(10)}0x${va.toString(16).padStart(8, "0")}  ${n(raw).padStart(9)}   ${e}`),
    "",
    `Imports:      ${[...new Set(imports)].join(", ")}`,
    `Exports:      ${s.isDll ? (s.exports.join(", ") || "(none)") : "(not a DLL)"}`,
  ].filter(Boolean).join("\n");
}

/** The visible-string lines: PKI/runtime decoys mixed with the case's real indicators. */
function stringLines(s: SampleRef): string[] {
  const decoys = [
    "!This program cannot be run in DOS mode.",
    ".text", ".rdata", ".data", ".reloc", "Rich",
    "mscoree.dll", "KERNEL32.dll", "ADVAPI32.dll",
    "http://www.microsoft.com/pkiops/certs/",
    "http://crl.microsoft.com/pki/crl/products/",
    "http://ocsp.digicert.com",
    "1.3.6.1.5.5.7.3.3", "2.5.29.19", "1.2.840.113549.1.1.11",
    "GetProcAddress", "LoadLibraryW", "VirtualAlloc",
  ];
  const real: string[] = [];
  for (const c of s.net) {
    if (c.domain) real.push(c.domain, `https://${c.domain}/${hex("uri" + c.domain, 6)}`);
    else if (c.ip && isIp(c.ip)) real.push(`${c.ip}`);
  }
  if (s.net.length) real.push("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
  for (const f of s.touched) if (/login data|cookies/i.test(f)) real.push(baseName(f));
  if (s.exports.length && s.isDll) real.push(...s.exports);
  if (s.wroteRunKey) real.push("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
  // Interleave deterministically so the real ones are not simply at the end; each string once.
  const mix = [...decoys];
  [...new Set(real)].forEach((r, i) => mix.splice(Math.min(mix.length, 2 + i * 3), 0, r));
  // The view is `strings -n 6`: anything shorter than six characters is not printed.
  return [...new Set(mix)].filter(l => l.length >= 6);
}

/** 2. Sysinternals-style `strings -n 6` (ASCII + UTF-16LE). */
export function stringsOutput(s: SampleRef): string {
  return stringLines(s).join("\n");
}

/** 3. Mandiant FLOSS — static strings plus what `strings` cannot see (stack / decoded). */
export function flossOutput(s: SampleRef): string {
  const statics = stringLines(s).filter(l => !/DOS mode/.test(l));
  // Stack strings: only what the case's own telemetry shows the file touching (a path it read
  // or a file it wrote), never invented fragments.
  const stack = [...new Set(s.touched.map(f => f.replace(/^[A-Z]:\\Users\\[^\\]+\\AppData\\(Local|Roaming)\\/i, "")))];
  // Decoded strings: the C2 endpoint(s) once each, plus the beacon interval the logs imply
  // (the gap between repeated connections to the same destination).
  // A DNS lookup is the name the code carries, not an endpoint on port 53 (T3V-016): it shows as the
  // bare domain unless the code also connects to that name.
  const dns = (c: SampleRef["net"][number]) => /^dns$/i.test(c.application ?? "") || (c.port === 53 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(c.ip ?? ""));
  const conns = s.net.filter(c => !dns(c));
  const connected = new Set(conns.map(c => (c.domain ?? "").toLowerCase()));
  const ends = [...new Set([
    ...conns.map(c => `${c.domain ?? c.ip}:${c.port ?? 443}`),
    ...s.net.filter(c => dns(c) && c.domain && !connected.has(c.domain.toLowerCase())).map(c => c.domain!),
  ])];
  const secs = (t?: string) => { const m = t?.match(/^(\d{2}):(\d{2}):(\d{2})$/); return m ? +m[1] * 3600 + +m[2] * 60 + +m[3] : null; };
  const times = (conns.length ? conns : s.net).map(c => secs(c.ts)).filter((x): x is number => x != null).sort((a, b) => a - b);
  const gap = times.length > 1 ? times[1] - times[0] : 0;
  const decoded = [...ends, ...(gap > 0 ? [`sleep ${gap * 1000}`] : [])];
  return [
    `FLARE FLOSS RESULTS (simulated)`,
    ` file path: ${s.name}`,
    ` sha256:    ${s.sha256}`,
    "",
    `FLOSS STATIC STRINGS (${statics.length})`,
    ...statics,
    "",
    `------------------------------ stack strings ------------------------------`,
    ...(stack.length ? stack : ["(none)"]),
    "",
    `----------------------------- decoded strings -----------------------------`,
    ...(decoded.length ? decoded : ["(none recovered)"]),
  ].join("\n");
}

/** 4. Mandiant capa — capabilities mapped to ATT&CK (what it CAN do, not a verdict). */
/**
 * T3V-022: rules from the public mandiant/capa-rules set, with the name, namespace and the
 * ATT&CK / MBC mappings each rule's own meta carries (verified 2026-12-09 against
 * github.com/mandiant/capa-rules: connect-to-http-server.yml, send-http-request.yml,
 * send-data-on-socket.yml, receive-data-on-socket.yml, read-file-on-windows.yml,
 * write-file-on-windows.yml, gather-chrome-based-browser-login-information.yml,
 * persist-via-run-registry-key.yml, parse-pe-header.yml, link-function-at-runtime-on-windows.yml).
 * The ATT&CK and MBC tables list only what the matched rules map to, as capa does.
 */
interface CapaRule { name: string; ns: string; attack?: [string, string]; mbc?: [string, string] }
const CAPA: Record<string, CapaRule> = {
  httpConnect: { name: "connect to HTTP server", ns: "communication/http/client", mbc: ["COMMUNICATION", "HTTP Communication::Connect to Server [C0002.009]"] },
  httpSend: { name: "send HTTP request", ns: "communication/http/client", mbc: ["COMMUNICATION", "HTTP Communication::Send Request [C0002.003]"] },
  sockSend: { name: "send data on socket", ns: "communication/socket/send", mbc: ["COMMUNICATION", "Socket Communication::Send Data [C0001.007]"] },
  sockRecv: { name: "receive data on socket", ns: "communication/socket/receive", mbc: ["COMMUNICATION", "Socket Communication::Receive Data [C0001.006]"] },
  browser: { name: "gather chrome based browser login information", ns: "collection/browser", attack: ["CREDENTIAL ACCESS", "Credentials from Password Stores::Credentials from Web Browsers T1555.003"] },
  readFile: { name: "read file on Windows", ns: "host-interaction/file-system/read", mbc: ["FILE SYSTEM", "Read File [C0051]"] },
  writeFile: { name: "write file on Windows", ns: "host-interaction/file-system/write", mbc: ["FILE SYSTEM", "Writes File [C0052]"] },
  runKey: { name: "persist via Run registry key", ns: "persistence/registry/run", attack: ["PERSISTENCE", "Boot or Logon Autostart Execution::Registry Run Keys / Startup Folder T1547.001"], mbc: ["PERSISTENCE", "Registry Run Keys / Startup Folder [F0012]"] },
  parsePe: { name: "parse PE header", ns: "load-code/pe", attack: ["EXECUTION", "Shared Modules T1129"] },
  linkRuntime: { name: "link function at runtime on Windows", ns: "linking/runtime-linking", attack: ["EXECUTION", "Shared Modules T1129"] },
};

export function capaOutput(s: SampleRef): string {
  const hit: CapaRule[] = [];
  const conns = s.net.filter(c => !/^dns$/i.test(c.application ?? "") && c.port !== 53);
  if (conns.some(c => /^(https?|tls)$/i.test(c.application ?? "") || c.port === 80 || c.port === 443 || c.port === 8080)) hit.push(CAPA.httpConnect, CAPA.httpSend);
  if (conns.some(c => !/^(https?|tls)$/i.test(c.application ?? "") && c.port !== 80 && c.port !== 443 && c.port !== 8080)) hit.push(CAPA.sockSend, CAPA.sockRecv);
  if (s.touched.some(f => /login data|cookies/i.test(f))) hit.push(CAPA.browser);
  if (s.touched.length) hit.push(CAPA.readFile, CAPA.writeFile);
  if (s.wroteRunKey) hit.push(CAPA.runKey);
  if (s.isPe) hit.push(CAPA.linkRuntime, CAPA.parsePe);
  const uniq = (rows: [string, string][]) => [...new Map(rows.map(r => [r.join("|"), r])).values()];
  const attack = uniq(hit.flatMap(r => r.attack ? [r.attack] : []));
  const mbc = uniq(hit.flatMap(r => r.mbc ? [r.mbc] : []));
  const caps: [string, string][] = hit.map(r => [r.name, r.ns]);
  const col = (rows: [string, string][], a: string, b: string) => {
    const w = Math.max(a.length, ...rows.map(r => r[0].length)) + 2;
    return [`${a.padEnd(w)}${b}`, "-".repeat(w + b.length), ...rows.map(r => `${r[0].padEnd(w)}${r[1]}`)];
  };
  return [
    `capa (simulated)   sha256 ${s.sha256}`,
    s.signed ? "" : "WARNING: file is unsigned.",
    "",
    ...col(attack.length ? attack : [["(none identified)", ""]], "ATT&CK Tactic", "ATT&CK Technique"),
    "",
    ...col(mbc.length ? mbc : [["(none identified)", ""]], "MBC Objective", "MBC Behavior"),
    "",
    ...col(caps, "Capability", "Namespace"),
    "",
    "capa reports what the file is CAPABLE of, not whether it is malicious. A benign tool can",
    "match many of these. Weigh them with the file's origin, signature and where it ran.",
  ].filter(Boolean).join("\n");
}

const isIp = (v: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(v);

/** Network indicators worth pivoting on in the SIEM (extraction only, no verdict). */
export function candidateIocs(s: SampleRef): { value: string; type: "domain" | "ip" }[] {
  const out: { value: string; type: "domain" | "ip" }[] = [];
  const seen = new Set<string>();
  for (const c of s.net) {
    if (c.domain && !seen.has(c.domain)) { seen.add(c.domain); out.push({ value: c.domain, type: "domain" }); }
    // Only a real address is an IP indicator: a placeholder ("-") or the resolver is not (T3V-005).
    if (c.ip && isIp(c.ip) && !seen.has(c.ip)) { seen.add(c.ip); out.push({ value: c.ip, type: "ip" }); }
  }
  return out;
}

/** The sample's MD5 as the File info view prints it (simulated, stable per SHA-256). */
export function sampleMd5(s: SampleRef): string {
  return hex("md5" + s.sha256, 32);
}

// ── Threat-intel lookup from the lab ─────────────────────────────────────────────
// Every value the analyst finds (a hash, an IP, a domain or URL from strings/FLOSS) can be
// checked. The verdict comes from the SAME resolvers as every other surface (iocIntel.ts):
// the real-sample hash database, the scenario truth table, then the case's own telemetry.
// So the DLL's hash reads exactly as "Look up hash" on its process does, and an indicator
// the flagged process beaconed to reads the way the SIEM drawer reads it. A PKI host or
// an OID pulled from strings comes back clean: that is the precision lesson.

export type LabIntel =
  | { type: "hash"; value: string; data: HashIntel }
  | { type: "ip"; value: string; data: IpIntel }
  | { type: "domain"; value: string; data: DomainIntel };

/** What kind of indicator a pasted value is, or null when it is not one we can look up. */
export function classifyIndicator(raw: string, s?: SampleRef): { type: "hash" | "ip" | "domain"; value: string } | null {
  const v = raw.trim().replace(/^"|"$/g, "");
  if (!v) return null;
  if (/^[a-f0-9]{64}$/i.test(v)) return { type: "hash", value: v.toLowerCase() };
  // The MD5 the File info view shows names the same file: look up its SHA-256.
  if (s && /^[a-f0-9]{32}$/i.test(v) && v.toLowerCase() === sampleMd5(s)) return { type: "hash", value: s.sha256 };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return { type: "ip", value: v };
  const host = hostnameOf(v);
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host) && /[a-z]/i.test(host)) return { type: "domain", value: host.toLowerCase() };
  return null;
}

function flaggedProc(inv: EdrInvestigation, p: EdrProcess): boolean {
  return p.verdict === "malicious" || p.verdict === "suspicious" || inv.detections.some(d => d.pid === p.pid);
}

/** The EDR's own record of a connection to `value` (the context a lookup reads), if any. */
function connectionEvent(inv: EdrInvestigation, type: "ip" | "domain", value: string): TelemetryEvent | undefined {
  for (const p of inv.processes) {
    const c = (p.network ?? []).find(x => type === "ip" ? x.remote_ip === value : (x.domain ?? "").toLowerCase() === value);
    if (!c) continue;
    const flagged = flaggedProc(inv, p);
    const sev = inv.detections.filter(d => d.pid === p.pid).map(d => d.severity);
    const web = /^(tls|https?|ssl)$/i.test(c.application ?? c.proto ?? "");
    return {
      id: `edr-net-${p.pid}-${c.remote_ip}`,
      // The connection's own instant (R4); a hand-built case with only a clock keeps the old placeholder day.
      ts: c.atMs !== undefined ? new Date(c.atMs).toISOString() : `2026-09-01T${/^\d{2}:\d{2}:\d{2}$/.test(c.ts) ? c.ts : "00:00:00"}Z`,
      source: "edr", event_type: "net_connection", hostname: inv.host.name,
      severity: sev.includes("critical") ? "critical" : sev.includes("high") ? "high" : flagged ? "medium" : "low",
      is_detection: flagged, expected_verdict: flagged ? "tp" : undefined,
      mitre_technique: flagged && web ? "T1071.001" : undefined,
      dst_ip: c.remote_ip,
      process: { name: p.name, pid: p.pid, path: p.path },
      description: `${p.name} (pid ${p.pid}) connected to ${c.remote_ip}:${c.remote_port}${c.domain ? ` (${c.domain})` : ""}`,
    } as TelemetryEvent;
  }
  return undefined;
}

/** Look up an indicator found in the lab, with the same answer every other surface gives. */
export function labLookup(inv: EdrInvestigation, s: SampleRef, type: "hash" | "ip" | "domain", value: string): LabIntel {
  if (type === "hash") {
    // Exactly the call the process panel's "Look up hash" makes, so both always agree.
    const p = inv.processes.find(x => (x.sha256 ?? "").toLowerCase() === value.toLowerCase())
      ?? inv.processes.find(x => (x.path ?? "").toLowerCase() === s.path.toLowerCase());
    // A side-loaded module has no process of its own: its loader's flag and the module's own
    // signature (from the logs) are the hint, as for a process image (T3V-002).
    const own0 = value.toLowerCase() === s.sha256.toLowerCase();
    const sameBytes = (m: { path: string }) => m.path.toLowerCase() === s.path.toLowerCase()
      || inv.fileFacts?.[m.path.toLowerCase()]?.sha256?.toLowerCase() === value.toLowerCase();
    const loader = !p && own0 ? inv.processes.find(x => (x.modules ?? []).some(sameBytes)) : undefined;
    const hint = p && (p.sha256 ?? "").toLowerCase() === value.toLowerCase() ? { signed: p.signed, flagged: flaggedProc(inv, p) }
      : loader ? { signed: s.signed, flagged: flaggedProc(inv, loader) } : undefined;
    const data = hashIntel(value, { truth: inv.iocTruth, process: hint });
    // The file type and name must agree with the File info view for the collected sample.
    const own = value.toLowerCase() === s.sha256.toLowerCase();
    return { type, value, data: own ? { ...data, fileType: s.isDll ? "Win32 DLL" : "Win32 EXE", fileName: data.fileName ?? s.name } : data };
  }
  const event = connectionEvent(inv, type, value);
  if (type === "ip") return { type, value, data: ipIntel(value, { truth: inv.iocTruth, event }) };
  return { type, value, data: domainIntel(value, { truth: inv.iocTruth, event }) };
}

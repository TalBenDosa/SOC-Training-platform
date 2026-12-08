/**
 * A capture file and the tools that read it: `tshark` (TShark 3.6, Ubuntu 22.04's
 * package) and `capinfos`, over STRUCTURED packet records instead of raw bytes.
 *
 * An image stores the packets compactly on the file's `records` (PcapRecords); each
 * packet expands into the flat Wireshark field map (frame.*, eth.*, ip.*, udp.*,
 * tcp.*, then the application fields the generator wrote: dns.*, nbns.*, dhcp.*,
 * http.*, smb2.*, ntlmssp.*), so display filters, `-T fields -e` and the statistics
 * all run on the same values. Pure and deterministic: (args, stdin, ctx) => output.
 */
import type { Ctx, Tool } from "../context";
import type { CmdResult } from "../types";
import { fileBytes, ripemd160, sha1, sha256 } from "../bytes";
import { strftime } from "../time";

// ─── Records ─────────────────────────────────────────────────────────────────

export type FieldValue = string | number | (string | number)[];

/** One captured frame. */
export interface PcapPacket {
  /** Capture time, epoch microseconds. */
  us: number;
  /** Frame length on the wire (= captured length). */
  len: number;
  /** Ethernet source and destination MAC. */
  eth: [string, string];
  /** IPv4 source, destination, TTL. */
  ip?: [string, string, number];
  /** UDP source and destination port. */
  udp?: [number, number];
  /** TCP: source port, destination port, flags ("S", "SA", "A", "PA", "FA", "R", "RA"), relative seq, relative ack, payload length. */
  tcp?: [number, number, string, number, number, number];
  /** ARP: opcode, sender MAC, sender IP, target MAC, target IP. */
  arp?: [1 | 2, string, string, string, string];
  /** Application protocols above the transport, outermost first, e.g. ["smb2", "gss-api", "ntlmssp"]. */
  app?: string[];
  /** Protocol column (what Wireshark shows), e.g. "LLMNR", "SMB2", "TLSv1.3". */
  col: string;
  /** Info column. */
  info: string;
  /** Application-layer fields by their Wireshark names. */
  f?: Record<string, FieldValue>;
}

export interface PcapRecords {
  /** Link-layer type; this workstation only knows Ethernet. */
  linktype: "EN10MB";
  snaplen: number;
  packets: PcapPacket[];
}

/** The 24-byte pcap global header (little-endian, microsecond, v2.4, Ethernet), as latin1. */
export function pcapHeaderBytes(snaplen = 262144): string {
  const b = new Uint8Array(24);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, snaplen, true);
  dv.setUint32(20, 1, true);
  return String.fromCharCode(...b);
}

/** Size of the file on disk: global header, then a 16-byte record header per frame. */
export const pcapFileSize = (r: PcapRecords) => 24 + r.packets.reduce((a, p) => a + 16 + p.len, 0);

// ─── Field registry ──────────────────────────────────────────────────────────

const PROTOCOLS = new Set(["frame", "eth", "ethertype", "ip", "udp", "tcp", "arp", "nbss", "dns", "llmnr", "mdns", "nbns", "dhcp", "bootp", "http", "smb2", "smb", "gss-api", "ntlmssp", "spnego", "tls", "ssl", "kerberos", "ldap", "cldap", "ntp", "data", "pjl"]);

/** Fields this tshark knows. Typing a name outside this list is an error, like the real one. */
const FIELDS = new Set([
  "frame.number", "frame.len", "frame.cap_len", "frame.time", "frame.time_utc", "frame.time_epoch", "frame.time_relative", "frame.time_delta", "frame.protocols",
  "eth.src", "eth.dst", "eth.addr", "eth.type",
  "ip.src", "ip.dst", "ip.addr", "ip.ttl", "ip.proto", "ip.len",
  "udp.srcport", "udp.dstport", "udp.port", "udp.length", "udp.stream",
  "tcp.srcport", "tcp.dstport", "tcp.port", "tcp.stream", "tcp.seq", "tcp.ack", "tcp.len", "tcp.flags", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.reset", "tcp.flags.push",
  "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.hw_mac", "arp.dst.proto_ipv4",
  "dns.id", "dns.flags.response", "dns.flags.opcode", "dns.flags.authoritative", "dns.flags.rcode", "dns.qry.name", "dns.qry.type", "dns.qry.class", "dns.count.queries", "dns.count.answers", "dns.resp.name", "dns.resp.type", "dns.resp.ttl", "dns.a", "dns.ptr.domain_name", "dns.srv.target",
  "nbns.id", "nbns.flags.response", "nbns.flags.opcode", "nbns.flags.broadcast", "nbns.flags.rcode", "nbns.name", "nbns.type", "nbns.count.queries", "nbns.count.answers", "nbns.addr", "nbns.ttl",
  "dhcp.type", "dhcp.id", "dhcp.hw.mac_addr", "dhcp.ip.client", "dhcp.ip.your", "dhcp.ip.server", "dhcp.option.dhcp", "dhcp.option.hostname", "dhcp.option.vendor_class_id", "dhcp.option.requested_ip_address", "dhcp.option.dhcp_server_id", "dhcp.option.domain_name", "dhcp.option.ip_address_lease_time", "dhcp.option.router", "dhcp.option.domain_name_server",
  "http.request", "http.response", "http.request.method", "http.request.uri", "http.request.version", "http.host", "http.user_agent", "http.response.code", "http.response.phrase", "http.authorization", "http.www_authenticate", "http.proxy_authenticate", "http.proxy_authorization", "http.content_length", "http.content_type",
  "smb2.cmd", "smb2.flags.response", "smb2.nt_status", "smb2.tree", "smb2.filename", "smb2.sesid", "smb2.dialect", "smb2.sec_mode.sign_required", "smb2.sec_mode.sign_enabled",
  "ntlmssp.messagetype", "ntlmssp.auth.username", "ntlmssp.auth.domain", "ntlmssp.auth.hostname", "ntlmssp.ntlmserverchallenge", "ntlmssp.challenge.target_name",
  "tls.handshake.type", "tls.handshake.extensions_server_name", "tls.record.content_type",
  "kerberos.msg_type", "kerberos.CNameString", "kerberos.realm", "kerberos.SNameString",
  "ldap.protocolOp", "ntp.flags.mode",
  "_ws.col.Protocol", "_ws.col.Info", "_ws.col.Source", "_ws.col.Destination",
]);

const IP_FIELDS = new Set(["ip.src", "ip.dst", "ip.addr", "dns.a", "nbns.addr", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "dhcp.ip.client", "dhcp.ip.your", "dhcp.ip.server", "dhcp.option.requested_ip_address", "dhcp.option.dhcp_server_id", "dhcp.option.router", "dhcp.option.domain_name_server"]);
const MAC_FIELDS = new Set(["eth.src", "eth.dst", "eth.addr", "arp.src.hw_mac", "arp.dst.hw_mac", "dhcp.hw.mac_addr"]);

// ─── Expansion ───────────────────────────────────────────────────────────────

interface Frame {
  n: number;
  p: PcapPacket;
  fields: Map<string, (string | number)[]>;
  protos: Set<string>;
  chain: string[];
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const us6 = (us: number) => String(((us % 1_000_000) + 1_000_000) % 1_000_000).padStart(6, "0");
function frameTime(us: number): string {
  const d = new Date(Math.floor(us / 1000));
  return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")}, ${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}.${us6(us)}000 UTC`;
}
const secs = (us: number, digits = 9) => {
  const neg = us < 0; const a = Math.abs(us);
  const s = `${Math.floor(a / 1_000_000)}.${us6(a)}${"000".slice(0, Math.max(0, digits - 6))}`;
  return (neg ? "-" : "") + s.slice(0, s.indexOf(".") + 1 + digits);
};

const TCP_FLAG_BITS: Record<string, number> = { F: 0x01, S: 0x02, R: 0x04, P: 0x08, A: 0x10 };

function expand(rec: PcapRecords): Frame[] {
  const first = rec.packets.length ? rec.packets[0].us : 0;
  const tcpStreams = new Map<string, number>(), udpStreams = new Map<string, number>();
  const key = (a: string, ap: number, b: string, bp: number) => (a + ":" + ap < b + ":" + bp ? `${a}:${ap}|${b}:${bp}` : `${b}:${bp}|${a}:${ap}`);
  let prev = first;
  return rec.packets.map((p, i) => {
    const m = new Map<string, (string | number)[]>();
    const set = (k: string, v: FieldValue | undefined) => { if (v === undefined) return; m.set(k, Array.isArray(v) ? v : [v]); };
    const chain = ["eth", "ethertype"];
    set("frame.number", i + 1);
    set("frame.len", p.len);
    set("frame.cap_len", p.len);
    set("frame.time", frameTime(p.us));
    set("frame.time_utc", frameTime(p.us));
    set("frame.time_epoch", secs(p.us));
    set("frame.time_relative", secs(p.us - first));
    set("frame.time_delta", secs(p.us - prev));
    prev = p.us;
    set("eth.src", p.eth[0]);
    set("eth.dst", p.eth[1]);
    set("eth.addr", [p.eth[0], p.eth[1]]);
    set("eth.type", p.arp ? "0x0806" : "0x0800");
    if (p.arp) {
      chain.push("arp");
      set("arp.opcode", p.arp[0]);
      set("arp.src.hw_mac", p.arp[1]); set("arp.src.proto_ipv4", p.arp[2]);
      set("arp.dst.hw_mac", p.arp[3]); set("arp.dst.proto_ipv4", p.arp[4]);
    }
    if (p.ip) {
      chain.push("ip");
      set("ip.src", p.ip[0]); set("ip.dst", p.ip[1]); set("ip.addr", [p.ip[0], p.ip[1]]);
      set("ip.ttl", p.ip[2]); set("ip.len", p.len - 14);
      set("ip.proto", p.tcp ? 6 : p.udp ? 17 : 0);
    }
    if (p.udp && p.ip) {
      chain.push("udp");
      set("udp.srcport", p.udp[0]); set("udp.dstport", p.udp[1]); set("udp.port", [p.udp[0], p.udp[1]]);
      set("udp.length", p.len - 14 - 20);
      const k = key(p.ip[0], p.udp[0], p.ip[1], p.udp[1]);
      if (!udpStreams.has(k)) udpStreams.set(k, udpStreams.size);
      set("udp.stream", udpStreams.get(k)!);
    }
    if (p.tcp && p.ip) {
      chain.push("tcp");
      const [sp, dp, fl, seq, ack, plen] = p.tcp;
      set("tcp.srcport", sp); set("tcp.dstport", dp); set("tcp.port", [sp, dp]);
      const k = key(p.ip[0], sp, p.ip[1], dp);
      if (!tcpStreams.has(k)) tcpStreams.set(k, tcpStreams.size);
      set("tcp.stream", tcpStreams.get(k)!);
      set("tcp.seq", seq); set("tcp.ack", ack); set("tcp.len", plen);
      let bits = 0;
      for (const c of fl) bits |= TCP_FLAG_BITS[c] ?? 0;
      set("tcp.flags", "0x" + bits.toString(16).padStart(3, "0"));
      set("tcp.flags.syn", bits & 2 ? 1 : 0); set("tcp.flags.ack", bits & 0x10 ? 1 : 0); set("tcp.flags.fin", bits & 1 ? 1 : 0);
      set("tcp.flags.reset", bits & 4 ? 1 : 0); set("tcp.flags.push", bits & 8 ? 1 : 0);
    }
    for (const a of p.app ?? []) {
      if (a === "smb2" && p.tcp) chain.push("nbss");
      chain.push(a);
      if (a === "gss-api") chain.push("spnego");
    }
    for (const [k, v] of Object.entries(p.f ?? {})) set(k, v);
    if (p.app?.includes("http")) {
      if (m.has("http.request.method")) set("http.request", 1);
      if (m.has("http.response.code")) set("http.response", 1);
    }
    const src = p.ip ? p.ip[0] : p.eth[0];
    const dst = p.ip ? p.ip[1] : p.eth[1] === "ff:ff:ff:ff:ff:ff" ? "Broadcast" : p.eth[1];
    set("_ws.col.Protocol", p.col); set("_ws.col.Info", p.info); set("_ws.col.Source", src); set("_ws.col.Destination", dst);
    set("frame.protocols", chain.join(":"));
    const protos = new Set<string>(["frame", ...chain]);
    if (protos.has("dhcp")) protos.add("bootp");
    if (protos.has("tls")) protos.add("ssl");
    if (protos.has("ntlmssp") || protos.has("gss-api")) protos.add("spnego");
    return { n: i + 1, p, fields: m, protos, chain };
  });
}

// ─── Display filters ─────────────────────────────────────────────────────────

type Tok = { t: "id" | "str" | "op" | "lp" | "rp" | "lb" | "rb" | "comma"; v: string };

class FilterError extends Error {}

function lex(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(") { out.push({ t: "lp", v: c }); i++; continue; }
    if (c === ")") { out.push({ t: "rp", v: c }); i++; continue; }
    if (c === "{") { out.push({ t: "lb", v: c }); i++; continue; }
    if (c === "}") { out.push({ t: "rb", v: c }); i++; continue; }
    if (c === ",") { out.push({ t: "comma", v: c }); i++; continue; }
    if (c === "\"") {
      let j = i + 1, v = "";
      while (j < s.length && s[j] !== "\"") { if (s[j] === "\\" && j + 1 < s.length) { v += s[j + 1]; j += 2; continue; } v += s[j++]; }
      if (j >= s.length) throw new FilterError("Unexpected end of string.");
      out.push({ t: "str", v }); i = j + 1; continue;
    }
    const two = s.slice(i, i + 3);
    const m = /^(===|!==|==|!=|>=|<=|&&|\|\||[<>!~])/.exec(two);
    if (m) { out.push({ t: "op", v: m[1] }); i += m[1].length; continue; }
    const w = /^[^\s(){},"=!<>&|~]+/.exec(s.slice(i));
    if (!w) throw new FilterError(`"${c}" was unexpected in this context.`);
    out.push({ t: "id", v: w[0] }); i += w[0].length;
  }
  return out;
}

type Node =
  | { k: "and" | "or"; a: Node; b: Node }
  | { k: "not"; a: Node }
  | { k: "has"; field: string }
  | { k: "cmp"; field: string; op: string; value: Tok }
  | { k: "in"; field: string; values: Tok[] };

const WORD_OPS: Record<string, string> = { eq: "==", ne: "!=", gt: ">", lt: "<", ge: ">=", le: "<=", contains: "contains", matches: "matches", "~": "matches", "===": "==", "!==": "!=", any_eq: "==", all_ne: "!=" };

function parseFilter(src: string): Node {
  const toks = lex(src);
  let i = 0;
  const peek = () => toks[i];
  const isWord = (w: string) => peek()?.t === "id" && peek()!.v.toLowerCase() === w;
  const known = (name: string) => FIELDS.has(name) || PROTOCOLS.has(name);
  function or(): Node {
    let a = and();
    while ((peek()?.t === "op" && peek()!.v === "||") || isWord("or")) { i++; a = { k: "or", a, b: and() }; }
    return a;
  }
  function and(): Node {
    let a = not();
    while ((peek()?.t === "op" && peek()!.v === "&&") || isWord("and")) { i++; a = { k: "and", a, b: not() }; }
    return a;
  }
  function not(): Node {
    if ((peek()?.t === "op" && peek()!.v === "!") || isWord("not")) { i++; return { k: "not", a: not() }; }
    return primary();
  }
  function primary(): Node {
    const t = peek();
    if (!t) throw new FilterError("Unexpected end of filter expression.");
    if (t.t === "lp") { i++; const e = or(); if (peek()?.t !== "rp") throw new FilterError("Missing closing parenthesis."); i++; return e; }
    if (t.t !== "id") throw new FilterError(`"${t.v}" was unexpected in this context.`);
    i++;
    const field = t.v;
    if (/\[/.test(field)) throw new FilterError(`Slices like "${field}" are not available on this workstation.`);
    if (!known(field)) throw new FilterError(`"${field}" is neither a field nor a protocol name.`);
    const n = peek();
    let op: string | undefined;
    if (n?.t === "op" && n.v !== "&&" && n.v !== "||" && n.v !== "!") op = WORD_OPS[n.v] ?? n.v;
    else if (n?.t === "id" && Object.prototype.hasOwnProperty.call(WORD_OPS, n.v.toLowerCase())) op = WORD_OPS[n.v.toLowerCase()];
    else if (n?.t === "id" && n.v.toLowerCase() === "in") {
      i++;
      if (peek()?.t !== "lb") throw new FilterError("\"in\" needs a set: field in {value1 value2}");
      i++;
      const values: Tok[] = [];
      while (peek() && peek()!.t !== "rb") { const v = peek()!; i++; if (v.t === "comma") continue; if (v.t !== "id" && v.t !== "str") throw new FilterError(`"${v.v}" was unexpected in this context.`); values.push(v); }
      if (peek()?.t !== "rb") throw new FilterError("Missing closing brace.");
      i++;
      if (PROTOCOLS.has(field) && !FIELDS.has(field)) throw new FilterError(`"${field}" is a protocol, not a field: compare one of its fields.`);
      return { k: "in", field, values };
    }
    if (!op) return { k: "has", field };
    i++;
    const v = peek();
    if (!v || (v.t !== "id" && v.t !== "str")) throw new FilterError(`"${op}" needs a value after it.`);
    i++;
    if (PROTOCOLS.has(field) && !FIELDS.has(field) && op !== "contains" && op !== "matches") throw new FilterError(`"${field}" is a protocol, not a field: compare one of its fields (for example ${field === "llmnr" || field === "mdns" ? "dns.qry.name" : field + ".…"}).`);
    return { k: "cmp", field, op, value: v };
  }
  const tree = or();
  if (i < toks.length) throw new FilterError(`"${toks[i].v}" was unexpected in this context.`);
  return tree;
}

const ipNum = (s: string): number | null => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some(x => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
};
const normMac = (s: string) => s.toLowerCase().replace(/[-.]/g, ":");
const toNum = (v: string | number): number | null => {
  if (typeof v === "number") return v;
  const s = v.trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if (/^true$/i.test(s)) return 1;
  if (/^false$/i.test(s)) return 0;
  return null;
};

function cmpOne(field: string, op: string, have: string | number, want: Tok): boolean {
  const w = want.v;
  if (op === "contains") return String(have).includes(w);
  if (op === "matches") { try { return new RegExp(w, "i").test(String(have)); } catch { throw new FilterError(`"${w}" is not a valid regular expression.`); } }
  if (IP_FIELDS.has(field) && want.t === "id") {
    const cidr = /^(.+)\/(\d{1,2})$/.exec(w);
    const h = ipNum(String(have));
    const base = ipNum(cidr ? cidr[1] : w);
    if (base === null) throw new FilterError(`"${w}" is not a valid hostname or IPv4 address.`);
    if (h === null) return false;
    if (cidr) {
      const bits = Number(cidr[2]);
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      const eq = ((h & mask) >>> 0) === ((base & mask) >>> 0);
      return op === "==" ? eq : op === "!=" ? !eq : false;
    }
    switch (op) { case "==": return h === base; case "!=": return h !== base; case ">": return h > base; case "<": return h < base; case ">=": return h >= base; case "<=": return h <= base; }
    return false;
  }
  if (MAC_FIELDS.has(field)) {
    const eq = normMac(String(have)) === normMac(w);
    return op === "==" ? eq : op === "!=" ? !eq : false;
  }
  const hn = toNum(have), wn = want.t === "id" ? toNum(w) : null;
  if (hn !== null && wn !== null) {
    switch (op) { case "==": return hn === wn; case "!=": return hn !== wn; case ">": return hn > wn; case "<": return hn < wn; case ">=": return hn >= wn; case "<=": return hn <= wn; }
  }
  const hs = String(have);
  switch (op) { case "==": return hs === w; case "!=": return hs !== w; case ">": return hs > w; case "<": return hs < w; case ">=": return hs >= w; case "<=": return hs <= w; }
  return false;
}

function evalNode(n: Node, f: Frame): boolean {
  switch (n.k) {
    case "and": return evalNode(n.a, f) && evalNode(n.b, f);
    case "or": return evalNode(n.a, f) || evalNode(n.b, f);
    case "not": return !evalNode(n.a, f);
    case "has": return f.protos.has(n.field) || f.fields.has(n.field);
    case "in": { const vs = f.fields.get(n.field) ?? []; return vs.some(v => n.values.some(w => cmpOne(n.field, "==", v, w))); }
    case "cmp": {
      if (PROTOCOLS.has(n.field) && !FIELDS.has(n.field)) {
        if (!f.protos.has(n.field)) return false;
        const text = [...f.fields.values()].flat().join(" ") + " " + f.p.info;
        return n.op === "contains" ? text.includes(n.value.v) : new RegExp(n.value.v, "i").test(text);
      }
      const vs = f.fields.get(n.field);
      if (!vs) return false;
      // "!=" means "no value equals" (Wireshark 3.6 and later: a != b is !(a == b)).
      if (n.op === "!=") return !vs.some(v => cmpOne(n.field, "==", v, n.value));
      return vs.some(v => cmpOne(n.field, n.op, v, n.value));
    }
  }
}

export function compileFilter(src: string): ((f: Frame) => boolean) | { error: string } {
  if (!src.trim()) return () => true;
  try { const tree = parseFilter(src); return (f: Frame) => evalNode(tree, f); }
  catch (e) { if (e instanceof FilterError) return { error: e.message }; throw e; }
}

// ─── Output ──────────────────────────────────────────────────────────────────

/** Wireshark's format_size (SI): under 10,000 bytes exact with separators, then kB, MB. */
/**
 * Wireshark's format_size() (wsutil/str_util.c, 3.6): SI prefixes, integer division, and a prefix
 * only once the value reaches 10 of that unit ("9,999 bytes", "10 kB", "10 MB"); the number is
 * grouped with the locale's thousands separator (en_US here).
 */
function formatSize(n: number, unit: "bytes" | "none" | "bytes_s" | "bits_s" | "packets_s"): string {
  const v = Math.max(0, Math.floor(n));
  const steps: [number, string][] = [[1e12, " T"], [1e9, " G"], [1e6, " M"], [1e3, " k"]];
  let num = v, pfx = "";
  for (const [d, p] of steps) if (Math.floor(v / d) >= 10) { num = Math.floor(v / d); pfx = p; break; }
  const small = pfx === "";
  const suffix = { bytes: small ? " bytes" : "B", none: "", bytes_s: small ? " bytes/s" : "Bps", bits_s: small ? " bits/s" : "bps", packets_s: small ? " packets/s" : "packets/s" }[unit];
  return (num.toLocaleString("en-US") + pfx + suffix).trimEnd();
}
export function sizeStr(n: number): string {
  return formatSize(n, "bytes");
}

function timeCol(fmt: string, f: Frame, first: number, prevAll: number, prevShown: number): string {
  const us = f.p.us;
  const clock = (withDate: boolean) => strftime(withDate ? "%Y-%m-%d %H:%M:%S" : "%H:%M:%S", new Date(Math.floor(us / 1000))) + "." + us6(us);
  switch (fmt) {
    case "a": case "u": return clock(false);
    case "ad": case "ud": return clock(true);
    case "e": return secs(us, 6);
    case "d": return secs(us - prevAll, 6);
    case "dd": return secs(us - prevShown, 6);
    default: return secs(us - first, 6);
  }
}

function summary(f: Frame, time: string): string {
  const src = String(f.fields.get("_ws.col.Source")![0]);
  const dst = String(f.fields.get("_ws.col.Destination")![0]);
  return `${String(f.n).padStart(5)} ${time.padStart(10)} ${src.padStart(15)} → ${dst.padEnd(15)} ${f.p.col} ${f.p.len} ${f.p.info}`;
}

const TREE_TITLES: Record<string, string> = {
  llmnr: "Link-local Multicast Name Resolution", mdns: "Multicast Domain Name System", dns: "Domain Name System", nbns: "NetBIOS Name Service",
  dhcp: "Dynamic Host Configuration Protocol", http: "Hypertext Transfer Protocol", smb2: "SMB2 (Server Message Block Protocol version 2)",
  "gss-api": "GSS-API Generic Security Service Application Program Interface", ntlmssp: "NTLM Secure Service Provider", tls: "Transport Layer Security",
  kerberos: "Kerberos", ldap: "Lightweight Directory Access Protocol", cldap: "Connectionless Lightweight Directory Access Protocol", ntp: "Network Time Protocol", data: "Data", pjl: "Printer Job Language",
};

function detail(f: Frame): string {
  const p = f.p;
  const L: string[] = [];
  L.push(`Frame ${f.n}: ${p.len} bytes on wire (${p.len * 8} bits), ${p.len} bytes captured (${p.len * 8} bits)`);
  L.push(`    Arrival Time: ${f.fields.get("frame.time")![0]}`);
  L.push(`    Epoch Time: ${f.fields.get("frame.time_epoch")![0]} seconds`);
  L.push(`    [Time since reference or first frame: ${f.fields.get("frame.time_relative")![0]} seconds]`);
  L.push(`    Frame Number: ${f.n}`);
  L.push(`    Frame Length: ${p.len} bytes (${p.len * 8} bits)`);
  L.push(`    [Protocols in frame: ${f.chain.join(":")}]`);
  L.push(`Ethernet II, Src: ${p.eth[0]}, Dst: ${p.eth[1]}`);
  L.push(`    Destination: ${p.eth[1]}`, `    Source: ${p.eth[0]}`, `    Type: ${p.arp ? "ARP (0x0806)" : "IPv4 (0x0800)"}`);
  if (p.arp) {
    L.push(`Address Resolution Protocol (${p.arp[0] === 1 ? "request" : "reply"})`);
    L.push(`    Opcode: ${p.arp[0] === 1 ? "request (1)" : "reply (2)"}`, `    Sender MAC address: ${p.arp[1]}`, `    Sender IP address: ${p.arp[2]}`, `    Target MAC address: ${p.arp[3]}`, `    Target IP address: ${p.arp[4]}`);
  }
  if (p.ip) L.push(`Internet Protocol Version 4, Src: ${p.ip[0]}, Dst: ${p.ip[1]}`, `    Total Length: ${p.len - 14}`, `    Time to Live: ${p.ip[2]}`, `    Protocol: ${p.tcp ? "TCP (6)" : "UDP (17)"}`);
  if (p.udp) L.push(`User Datagram Protocol, Src Port: ${p.udp[0]}, Dst Port: ${p.udp[1]}`, `    [Stream index: ${f.fields.get("udp.stream")![0]}]`);
  if (p.tcp) {
    const [sp, dp, , seq, ack, plen] = p.tcp;
    L.push(`Transmission Control Protocol, Src Port: ${sp}, Dst Port: ${dp}, Seq: ${seq}, Ack: ${ack}, Len: ${plen}`, `    [Stream index: ${f.fields.get("tcp.stream")![0]}]`, `    Flags: ${f.fields.get("tcp.flags")![0]}`);
  }
  const fieldsShown = new Set<string>();
  for (const a of p.app ?? []) {
    const title = TREE_TITLES[a] ?? a.toUpperCase();
    const resp = f.fields.get("dns.flags.response")?.[0] ?? f.fields.get("nbns.flags.response")?.[0];
    L.push((a === "llmnr" || a === "mdns" || a === "dns" || a === "nbns") && resp !== undefined ? `${title} (${Number(resp) ? "response" : "query"})` : title);
    const prefix = a === "llmnr" || a === "mdns" ? "dns." : a === "gss-api" ? "\u0000" : `${a}.`;
    for (const [k, vs] of f.fields) {
      if (!k.startsWith(prefix) || fieldsShown.has(k)) continue;
      fieldsShown.add(k);
      L.push(`    ${k}: ${vs.join(",")}`);
    }
  }
  return L.join("\n") + "\n";
}

// ─── Statistics (-z) ─────────────────────────────────────────────────────────

const RULE = "================================================================================";

function convStats(frames: Frame[], kind: "ip" | "eth", filterText: string, first: number): string {
  type C = { a: string; b: string; ab: number; abBytes: number; ba: number; baBytes: number; start: number; end: number };
  const map = new Map<string, C>();
  for (const f of frames) {
    const pair = kind === "ip" ? f.p.ip && [f.p.ip[0], f.p.ip[1]] : [f.p.eth[0], f.p.eth[1]];
    if (!pair) continue;
    const [s, d] = pair;
    const k = s < d ? `${s}|${d}` : `${d}|${s}`;
    let c = map.get(k);
    if (!c) { c = { a: s, b: d, ab: 0, abBytes: 0, ba: 0, baBytes: 0, start: f.p.us, end: f.p.us }; map.set(k, c); }
    if (s === c.a) { c.ab++; c.abBytes += f.p.len; } else { c.ba++; c.baBytes += f.p.len; }
    c.end = f.p.us;
  }
  // tap-iousers.c prints in descending total frames; equal totals keep the order they were first seen.
  const rows = [...map.values()].sort((x, y) => (y.ab + y.ba) - (x.ab + x.ba));
  const out = [RULE, kind === "ip" ? "IPv4 Conversations" : "Ethernet Conversations", `Filter:${filterText || "<No Filter>"}`,
    "                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |",
    "                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |"];
  for (const c of rows) {
    out.push(`${c.a.padEnd(20)} <-> ${c.b.padEnd(20)}  ${String(c.ba).padStart(6)} ${sizeStr(c.baBytes).padEnd(9)}  ${String(c.ab).padStart(6)} ${sizeStr(c.abBytes).padEnd(9)}  ${String(c.ab + c.ba).padStart(6)} ${sizeStr(c.abBytes + c.baBytes).padEnd(9)}  ${secs(c.start - first).padStart(14)}   ${((c.end - c.start) / 1e6).toFixed(4).padStart(12)}`);
  }
  out.push(RULE);
  return out.join("\n") + "\n";
}

function endpointStats(frames: Frame[], kind: "ip" | "eth", filterText: string): string {
  type E = { addr: string; tx: number; txB: number; rx: number; rxB: number };
  const map = new Map<string, E>();
  const get = (a: string) => { let e = map.get(a); if (!e) { e = { addr: a, tx: 0, txB: 0, rx: 0, rxB: 0 }; map.set(a, e); } return e; };
  for (const f of frames) {
    const pair = kind === "ip" ? f.p.ip && [f.p.ip[0], f.p.ip[1]] : [f.p.eth[0], f.p.eth[1]];
    if (!pair) continue;
    const s = get(pair[0]); s.tx++; s.txB += f.p.len;
    const d = get(pair[1]); d.rx++; d.rxB += f.p.len;
  }
  const rows = [...map.values()].sort((x, y) => (y.tx + y.rx) - (x.tx + x.rx));
  // tap-endpoints.c (3.6): "%-20s      %6u     %9u     %6u       %9u      %6u       %9u   " with plain byte counts.
  const out = [RULE, kind === "ip" ? "IPv4 Endpoints" : "Ethernet Endpoints", `Filter:${filterText || "<No Filter>"}`,
    "                       |  Packets  | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |"];
  for (const e of rows) {
    out.push(`${e.addr.padEnd(20)}      ${String(e.tx + e.rx).padStart(6)}     ${String(e.txB + e.rxB).padStart(9)}     ${String(e.tx).padStart(6)}       ${String(e.txB).padStart(9)}      ${String(e.rx).padStart(6)}       ${String(e.rxB).padStart(9)}   `);
  }
  out.push(RULE);
  return out.join("\n") + "\n";
}

function phsStats(frames: Frame[], filterText: string): string {
  type N = { name: string; frames: number; bytes: number; kids: Map<string, N> };
  const root: N = { name: "", frames: 0, bytes: 0, kids: new Map() };
  for (const f of frames) {
    let n = root;
    for (const pr of f.chain.filter(x => x !== "ethertype")) {
      let k = n.kids.get(pr);
      if (!k) { k = { name: pr, frames: 0, bytes: 0, kids: new Map() }; n.kids.set(pr, k); }
      k.frames++; k.bytes += f.p.len; n = k;
    }
  }
  const out = ["", "===================================================================", "Protocol Hierarchy Statistics", `Filter: ${filterText}`, ""];
  const walk = (n: N, depth: number) => {
    for (const k of n.kids.values()) {
      out.push(`${" ".repeat(depth * 2)}${k.name}`.padEnd(41) + `frames:${k.frames} bytes:${k.bytes}`);
      walk(k, depth + 1);
    }
  };
  walk(root, 0);
  out.push("===================================================================");
  return out.join("\n") + "\n";
}

// ─── tshark ──────────────────────────────────────────────────────────────────

const TSHARK_HELP = `TShark (Wireshark) 3.6.2 (Git v3.6.2 packaged as 3.6.2-2)
Dump and analyze network traffic.

Usage: tshark [options] ...

Input file:
  -r <infile>              set the filename to read from (this workstation reads files only)
Processing:
  -Y <display filter>      packet displaY filter in Wireshark display filter syntax
  -n                       disable all name resolutions (always off here)
Output:
  -c <packet count>        stop after n packets (def: infinite)
  -q                       be more quiet on stdout (e.g. when using statistics)
  -V                       add output of packet tree (Packet Details)
  -t a|ad|d|dd|e|r|u|ud    format of time stamps (def: r: rel. to first)
  -T text|fields           format of text output (def: text)
  -e <field>               field to print if -T fields selected (e.g. ip.src);
                           this option can be repeated to print multiple fields
  -E header=y|n            print a header line of field names (-T fields)
  -E separator=/t|/s|<char> field separator (-T fields, default tab)
  -E occurrence=f|l|a      print first, last or all occurrences of a field
  -E aggregator=,|/s|<char> separator between occurrences (default ,)
  -E quote=d|s|n           quote values with double, single or no quotes
  -z <statistics>          conv,ip  conv,eth  endpoints,ip  endpoints,eth  io,phs
                           (append ,<filter> to conv and endpoints)
  -h, --help               display this help and exit
  -v, --version            display version info and exit
`;

export const tshark: Tool = (args, _stdin, ctx) => {
  let file: string | undefined, filter = "", count = Infinity, quiet = false, verbose = false, tfmt = "r", tout = "text";
  const efields: string[] = [], stats: string[] = [];
  const eopts: Record<string, string> = { header: "n", separator: "\t", occurrence: "a", aggregator: ",", quote: "n" };
  const need = (i: number, o: string): string | CmdResult => args[i + 1] !== undefined ? args[i + 1] : { out: "", err: `tshark: option requires an argument -- '${o.replace(/^-/, "")}'\n${TSHARK_HELP.split("\n").slice(4, 5).join("")}`, code: 1 };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") return { out: TSHARK_HELP };
    if (a === "-v" || a === "--version") return { out: "TShark (Wireshark) 3.6.2 (Git v3.6.2 packaged as 3.6.2-2)\n\nCopyright 1998-2022 Gerald Combs <gerald@wireshark.org> and contributors.\nLicense GPLv2+: GNU GPL version 2 or later <https://www.gnu.org/licenses/gpl-2.0.html>\nThis is free software; see the source for copying conditions. There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n" };
    const m = /^-([rYRceEtTzN])(.*)$/.exec(a);
    if (m) {
      let v: string;
      if (m[2]) v = m[2];
      else { const n = need(i, a); if (typeof n !== "string") return n; v = n; i++; }
      switch (m[1]) {
        case "r": file = v; break;
        case "Y": case "R": filter = filter ? `(${filter}) && (${v})` : v; break;
        case "c": { const n = Number(v); if (!Number.isInteger(n) || n < 1) return { out: "", err: `tshark: The specified packet count "${v}" isn't a valid count\n`, code: 1 }; count = n; break; }
        case "e": efields.push(v); break;
        case "E": {
          const kv = /^(header|separator|occurrence|aggregator|quote)=(.*)$/.exec(v);
          if (!kv) return { out: "", err: `tshark: Invalid -E parameter "${v}"; it must be header, separator, occurrence, aggregator or quote.\n`, code: 1 };
          let val = kv[2];
          if (kv[1] === "separator" || kv[1] === "aggregator") val = val === "/t" ? "\t" : val === "/s" ? " " : val;
          eopts[kv[1]] = val;
          break;
        }
        case "t": if (!["a", "ad", "d", "dd", "e", "r", "u", "ud"].includes(v)) return { out: "", err: `tshark: Invalid time stamp type "${v}"; it must be one of: a ad d dd e r u ud\n`, code: 1 }; tfmt = v; break;
        case "T": if (v !== "text" && v !== "fields") return { out: "", err: `tshark: Invalid -T parameter "${v}": this workstation prints "text" and "fields"\n`, code: 1 }; tout = v; break;
        case "z": stats.push(v); break;
        case "N": break;
      }
      continue;
    }
    if (a === "-q") { quiet = true; continue; }
    if (a === "-V") { verbose = true; continue; }
    if (a === "-n" || a === "-2" || a === "-l" || a === "-P") continue;
    if (/^-[nqV2lP]+$/.test(a)) { if (a.includes("q")) quiet = true; if (a.includes("V")) verbose = true; continue; }
    if (a === "-i" || a === "-D" || a === "-w" || a === "-f") return { out: "", err: `tshark: ${a === "-w" ? "writing captures" : "live capture"} is not available on this workstation: it reads evidence files with -r\n`, code: 1 };
    if (a.startsWith("-")) return { out: "", err: `tshark: invalid option -- '${a.replace(/^-+/, "")}'\nSee 'tshark -h' for help.\n`, code: 1 };
    // A bare word after the options is a capture filter in tshark (BPF), which only applies to live captures.
    return { out: "", err: `tshark: A capture filter ("${a}") only applies to a live capture. Reading a file, filter with -Y "<display filter>".\n`, code: 1 };
  }
  if (!file) return { out: "", err: "Capturing on 'any'\ntshark: this workstation has no capture interfaces: read a capture file with -r FILE\n", code: 1 };
  const abs = ctx.resolve(file);
  if (ctx.vfs.isDir(abs)) return { out: "", err: `tshark: "${file}" is a directory (folder), not a file.\n`, code: 2 };
  const fobj = ctx.vfs.file(abs);
  if (!fobj) return { out: "", err: `tshark: The file "${file}" doesn't exist.\n`, code: 2 };
  const rec = fobj.records as PcapRecords | undefined;
  if (!rec || !Array.isArray(rec.packets)) return { out: "", err: `tshark: The file "${file}" isn't a capture file in a format TShark understands.\n`, code: 2 };
  if (tout === "fields" && !efields.length) return { out: "", err: "tshark: \"-T fields\" was specified, but no fields were specified with \"-e\".\n", code: 1 };
  if (efields.length && tout !== "fields") return { out: "", err: "tshark: \"-e\" was specified, but \"-T fields\" was not.\n", code: 1 };
  const badFields = efields.filter(e => !FIELDS.has(e) && !PROTOCOLS.has(e));
  if (badFields.length) return { out: "", err: `tshark: Some fields aren't valid:\n${badFields.map(b => `\t${b}\n`).join("")}`, code: 1 };
  const compiled = compileFilter(filter);
  if ("error" in compiled) return { out: "", err: `tshark: ${compiled.error}\n    ${filter}\n`, code: 2 };

  const frames = expand(rec);
  // As in tshark 3.6: -c stops after n packets READ (before the display filter), and the -z taps
  // run on every packet read; -Y only decides which packets are printed.
  const read = Number.isFinite(count) ? frames.slice(0, count) : frames;
  const shown: Frame[] = read.filter(f => compiled(f));

  let out = "";
  if (!quiet) {
    if (tout === "fields") {
      const q = eopts.quote === "d" ? "\"" : eopts.quote === "s" ? "'" : "";
      const lines: string[] = [];
      if (eopts.header === "y") lines.push(efields.join(eopts.separator));
      for (const f of shown) {
        lines.push(efields.map(e => {
          let vs = f.fields.get(e) ?? (PROTOCOLS.has(e) && f.protos.has(e) ? [e] : []);
          if (eopts.occurrence === "f") vs = vs.slice(0, 1);
          else if (eopts.occurrence === "l") vs = vs.slice(-1);
          else if (/^\d+$/.test(eopts.occurrence)) vs = vs.slice(Number(eopts.occurrence) - 1, Number(eopts.occurrence));
          return vs.length ? q + vs.join(eopts.aggregator) + q : "";
        }).join(eopts.separator));
      }
      out += lines.map(l => l + "\n").join("");
    } else {
      const first = frames.length ? frames[0].p.us : 0;
      let prevShown = first;
      for (const f of shown) {
        const prevAll = f.n > 1 ? frames[f.n - 2].p.us : f.p.us;
        out += verbose ? detail(f) + "\n" : summary(f, timeCol(tfmt, f, first, prevAll, prevShown)) + "\n";
        prevShown = f.p.us;
      }
    }
  }
  for (const z of stats) {
    const m = /^(conv|endpoints),(ip|eth)(?:,(.*))?$/.exec(z);
    if (m) {
      let sub = read;
      if (m[3]) {
        const c = compileFilter(m[3]);
        if ("error" in c) return { out, err: `tshark: ${c.error}\n`, code: 1 };
        sub = read.filter(c);
      }
      out += m[1] === "conv" ? convStats(sub, m[2] as "ip" | "eth", m[3] ?? "", frames.length ? frames[0].p.us : 0) : endpointStats(sub, m[2] as "ip" | "eth", m[3] ?? "");
      continue;
    }
    if (z === "io,phs" || z.startsWith("io,phs,")) {
      const ftxt = z.slice(7);
      let sub = read;
      if (ftxt) { const c = compileFilter(ftxt); if ("error" in c) return { out, err: `tshark: ${c.error}\n`, code: 1 }; sub = read.filter(c); }
      out += phsStats(sub, ftxt);
      continue;
    }
    return { out, err: `tshark: invalid -z argument "${z}"; this workstation has conv,ip  conv,eth  endpoints,ip  endpoints,eth  io,phs\n`, code: 1 };
  }
  return { out };
};

// ─── capinfos ────────────────────────────────────────────────────────────────

export const capinfos: Tool = (args, _stdin, ctx) => {
  const flags = new Set<string>();
  const files: string[] = [];
  for (const a of args) {
    if (a === "-h" || a === "--help") return { out: "Capinfos (Wireshark) 3.6.2\nPrint various information (infos) about capture files.\n\nUsage: capinfos [options] <infile> ...\n\nGeneral infos:\n  -t display the capture file type\n  -E display the capture file encapsulation\n  -H display the SHA256 and SHA1 hashes of the file\nSize infos:\n  -c display the number of packets\n  -s display the size of the file (in bytes)\n  -d display the total length of all packets (in bytes)\n  -l display the packet size limit (snapshot length)\nTime infos:\n  -u display the capture duration (in seconds)\n  -a display the capture start time\n  -e display the capture end time\n  -o display the capture file chronological status (True/False)\n  -S display start and end times as seconds\nStatistic infos:\n  -y display average data rate (in bytes/sec)\n  -i display average data rate (in bits/sec)\n  -z display average packet size (in bytes)\n  -x display average packet rate (in packets/sec)\n\nIf no options are given the default is to display all infos.\n" };
    if (/^-[tEHcsdluaeoSyizxM]+$/.test(a)) { for (const c of a.slice(1)) flags.add(c); continue; }
    if (a.startsWith("-")) return { out: "", err: `capinfos: invalid option -- '${a.replace(/^-+/, "")}'\nSee 'capinfos -h' for usage.\n`, code: 1 };
    files.push(a);
  }
  if (!files.length) return { out: "", err: "capinfos: No capture file specified\nSee 'capinfos -h' for usage.\n", code: 1 };
  const all = [...flags].filter(c => c !== "M" && c !== "S").length === 0;
  const want = (c: string) => all || flags.has(c);
  const asSecs = flags.has("S");
  let out = "", err = "", code = 0;
  for (const name of files) {
    const abs = ctx.resolve(name);
    const f = ctx.vfs.file(abs);
    if (!f) { err += `capinfos: The file "${name}" doesn't exist.\n`; code = 2; continue; }
    const rec = f.records as PcapRecords | undefined;
    if (!rec || !Array.isArray(rec.packets)) { err += `capinfos: The file "${name}" isn't a capture file in a format capinfos understands.\n`; code = 2; continue; }
    const ps = rec.packets;
    const n = ps.length;
    const data = ps.reduce((a, p) => a + p.len, 0);
    const size = f.size ?? pcapFileSize(rec);
    const t0 = n ? ps[0].us : 0, t1 = n ? ps[n - 1].us : 0;
    const dur = (t1 - t0) / 1e6;
    const stamp = (us: number) => asSecs ? secs(us, 6) : strftime("%Y-%m-%d %H:%M:%S", new Date(Math.floor(us / 1000))) + "." + us6(us);
    const sorted = ps.every((p, i) => i === 0 || p.us >= ps[i - 1].us);
    const L: string[] = [];
    const row = (label: string, v: string) => L.push(`${label.padEnd(20)} ${v}`.replace(/^(File timestamp precision:) /, "$1  "));
    if (all || flags.size) L.push(`File name:           ${name}`);
    if (want("t")) row("File type:", "Wireshark/tcpdump/... - pcap");
    if (want("E")) row("File encapsulation:", "Ethernet");
    if (all) row("File timestamp precision:", "microseconds (6)");
    if (want("l")) row("Packet size limit:", `file hdr: ${rec.snaplen} bytes`);
    if (want("c")) row("Number of packets:", formatSize(n, "none"));
    if (want("s")) row("File size:", sizeStr(size));
    if (want("d")) row("Data size:", sizeStr(data));
    if (want("u")) row("Capture duration:", `${dur.toFixed(6)} seconds`);
    if (want("a")) row("First packet time:", stamp(t0));
    if (want("e")) row("Last packet time:", stamp(t1));
    if (want("y")) row("Data byte rate:", formatSize(dur ? data / dur : 0, "bytes_s"));
    if (want("i")) row("Data bit rate:", formatSize(dur ? data * 8 / dur : 0, "bits_s"));
    if (want("z")) row("Average packet size:", `${n ? (data / n).toFixed(2) : "0.00"} bytes`);
    if (want("x")) row("Average packet rate:", formatSize(dur ? n / dur : 0, "packets_s"));
    if (want("H")) {
      const b = fileBytes(f);
      row("SHA256:", sha256(b));
      row("RIPEMD160:", ripemd160(b));
      row("SHA1:", sha1(b));
    }
    if (want("o")) row("Strict time order:", sorted ? "True" : "False");
    if (all) {
      L.push("Number of interfaces in file: 1", "Interface #0 info:",
        "                     Encapsulation = Ethernet (1 - ether)", `                     Capture length = ${rec.snaplen}`,
        "                     Time precision = microseconds (6)", "                     Time ticks per second = 1000000",
        "                     Number of stat entries = 0", `                     Number of packets = ${n}`);
    }
    out += L.join("\n") + "\n";
  }
  return { out, err, code };
};

/** For tests and the image generator: the expanded field map of every frame. */
export const PCAP_INTERNAL = { expand, frameTime, FIELDS, PROTOCOLS };

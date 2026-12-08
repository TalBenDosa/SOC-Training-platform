/**
 * ldapsearch (OpenLDAP 2.5, as Ubuntu 22.04 ships it) against a read-only directory on the
 * analysis workstation: an Active Directory snapshot served over LDAP (dsamain on an IFM copy
 * of a domain controller's database), whose objects are the LDIF export in the image.
 *
 * The image marks the export file with `records: { ldapServer: LdapServerSpec }`: the URIs the
 * snapshot answers on, its naming context and the accounts allowed to bind. Everything else is
 * the LDIF text itself, parsed once.
 *
 * Behaviour follows the real pieces:
 *  - ldapsearch: options, ldaprc defaults (URI, BASE, BINDDN), the extended-LDIF header and
 *    footer, "# refldap://" continuation references, -L/-LL/-LLL, base64 as libldap's ldif_sput
 *    decides it (a byte outside printable ASCII, a first or last character that is not graphic,
 *    a leading ':' or '<', userPassword), line folding at 78 columns (LDIF_LINE_WIDTH; comments
 *    fold past 78), -o ldif_wrap=no to turn it off (2.5 spells it with an underscore; 2.4's
 *    ldif-wrap is refused), no -h/-p (removed in 2.5), ldap_dn2ufn comments above each entry,
 *    exit status = the LDAP result code.
 *  - Active Directory as the server: attribute names come back in the schema's own case and
 *    order, values match case-insensitively, objectCategory accepts a class name
 *    (objectCategory=person), the bitwise matching rules 1.2.840.113556.1.4.803 (AND) and .804
 *    (OR), ambiguous name resolution (anr=), objectGUID and objectSid as escaped bytes, a SID
 *    string for objectSid, anonymous searches refused with 000004DC, wrong passwords with 52e.
 */
import type { Ctx, Tool } from "../context";
import type { MachineFile } from "../types";
import { parseOpts, has, last as lastOpt, all as allOpt } from "../opts";

export interface LdapServerSpec {
  /** URIs the snapshot answers on, e.g. "ldap://ir-snap01.ir.example:50389". */
  uris: string[];
  /** The naming context (the domain's DN). */
  base: string;
  /** DNS name of the domain controller the snapshot was taken from (rootDSE dnsHostName). */
  dcHost: string;
  /** Accounts that may bind (simple bind): a DN or a UPN, with the password. */
  binds: { dn: string; upn?: string; password: string }[];
  /** The snapshot's time (rootDSE currentTime), "yyyymmddhhmmss.0Z". */
  currentTime: string;
}

// ─── Values and entries ──────────────────────────────────────────────────────

/** Attributes whose values are bytes, not text. */
const BINARY = new Set(["objectguid", "objectsid", "sidhistory", "msds-generationid", "ms-ds-consistencyguid", "msexchmailboxguid", "usercertificate", "thumbnailphoto", "logonhours", "msds-managedpasswordid", "msds-allowedtoactonbehalfofotheridentity"]);
/** DN-syntax attributes (compared as normalised DNs). */
const DN_ATTRS = new Set(["distinguishedname", "member", "memberof", "manager", "directreports", "objectcategory", "managedby", "msds-revealedusers", "serverreference", "frsComputerReferenceBL".toLowerCase()]);

export interface LdapVal { text?: string; bytes?: string }
export interface LdapAttr { name: string; vals: LdapVal[] }
export interface LdapEntry { dn: string; attrs: LdapAttr[] }

const utf8Enc = (s: string) => { const b = new TextEncoder().encode(s); let o = ""; for (const x of b) o += String.fromCharCode(x); return o; };
const utf8Dec = (latin1: string) => { const u = new Uint8Array(latin1.length); for (let i = 0; i < latin1.length; i++) u[i] = latin1.charCodeAt(i) & 0xff; return new TextDecoder().decode(u); };
const b64enc = (latin1: string) => btoa(latin1);
const b64dec = (s: string) => atob(s.replace(/\s+/g, ""));
const valBytes = (v: LdapVal) => (v.bytes !== undefined ? v.bytes : utf8Enc(v.text ?? ""));

/** Parse LDIF (RFC 2849): folded lines, comments, `::` base64 values. */
export function parseLdif(text: string): LdapEntry[] {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const unfolded: string[] = [];
  for (const l of lines) {
    if (l.startsWith(" ") && unfolded.length && unfolded[unfolded.length - 1] !== "") unfolded[unfolded.length - 1] += l.slice(1);
    else unfolded.push(l);
  }
  const out: LdapEntry[] = [];
  let cur: LdapEntry | null = null;
  for (const l of unfolded) {
    if (l === "") { if (cur) out.push(cur); cur = null; continue; }
    if (l.startsWith("#") || /^version:\s*1$/.test(l)) continue;
    const m = /^([A-Za-z0-9;.-]+)(::?)\s?(.*)$/.exec(l);
    if (!m) continue;
    const [, name, sep, raw] = m;
    const bytes = sep === "::" ? b64dec(raw) : undefined;
    if (name.toLowerCase() === "dn") { if (cur) out.push(cur); cur = { dn: bytes !== undefined ? utf8Dec(bytes) : raw, attrs: [] }; continue; }
    if (!cur) continue;
    const val: LdapVal = BINARY.has(name.toLowerCase()) ? { bytes: bytes ?? raw } : { text: bytes !== undefined ? utf8Dec(bytes) : raw };
    const a = cur.attrs.find(x => x.name.toLowerCase() === name.toLowerCase());
    if (a) a.vals.push(val); else cur.attrs.push({ name, vals: [val] });
  }
  if (cur) out.push(cur);
  return out;
}

/**
 * libldap's ldif_sput_wrap (OpenLDAP 2.5): a value goes out as text only if its first and last
 * bytes are graphic (not a space), it does not start with ':' or '<', every byte is printable
 * ASCII (a tab or any non-ASCII byte forces base64), and the attribute is not userPassword or
 * ";binary".
 */
function needsB64(bytes: string, name = ""): boolean {
  if (bytes === "") return false;
  const graph = (c: number) => c > 0x20 && c < 0x7f;
  if (!graph(bytes.charCodeAt(0)) || bytes[0] === ":" || bytes[0] === "<" || !graph(bytes.charCodeAt(bytes.length - 1))) return true;
  if (/^(userpassword|2\.5\.4\.35)$/i.test(name) || /;binary$/i.test(name)) return true;
  for (let i = 0; i < bytes.length; i++) { const c = bytes.charCodeAt(i); if (c < 0x20 || c > 0x7e) return true; }
  return false;
}

/** LDIF_LINE_WIDTH in libldap: what ldapsearch folds at when -o ldif_wrap is not given. */
export const LDIF_LINE_WIDTH = 78;

/** A comment (LDIF_PUT_COMMENT): "# ", the name with no colon, the text ("#" alone when empty); folds once a line passes `wrap`. */
function ldifComment(name: string, text: string, wrap: number): string {
  if (text === "") return "#\n";
  const line = "# " + name + text;
  if (!wrap || line.length <= wrap + 1) return line + "\n";
  let out = line.slice(0, wrap + 1) + "\n";
  let rest = line.slice(wrap + 1);
  while (rest.length) { out += " " + rest.slice(0, wrap) + "\n"; rest = rest.slice(wrap); }
  return out;
}

/** One attribute line, folded like ldif_sput_wrap: lines of `wrap` columns, continuation lines start with one space. */
function ldifLine(name: string, bytes: string, wrap: number): string {
  const line = bytes === "" ? `${name}:` : needsB64(bytes, name) ? `${name}:: ${b64enc(bytes)}` : `${name}: ${utf8Dec(bytes)}`;
  if (!wrap || line.length <= wrap) return line + "\n";
  let out = line.slice(0, wrap) + "\n";
  let rest = line.slice(wrap);
  while (rest.length) { out += " " + rest.slice(0, wrap - 1) + "\n"; rest = rest.slice(wrap - 1); }
  return out;
}

// ─── DNs ─────────────────────────────────────────────────────────────────────

function splitDn(dn: string): string[] {
  const parts: string[] = [];
  let cur = "";
  for (let i = 0; i < dn.length; i++) {
    const c = dn[i];
    if (c === "\\" && i + 1 < dn.length) { cur += c + dn[++i]; continue; }
    if (c === ",") { parts.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  if (cur.trim() !== "" || parts.length) parts.push(cur.trim());
  return parts.filter(p => p !== "");
}
export const normDn = (dn: string) => splitDn(dn).map(p => { const i = p.indexOf("="); return i < 0 ? p.toLowerCase() : p.slice(0, i).trim().toLowerCase() + "=" + p.slice(i + 1).trim().toLowerCase(); }).join(",");
const parentDn = (ndn: string) => { const p = splitDn(ndn); return p.slice(1).join(","); };

/** ldap_dn2ufn: RDN values joined by ", ", the trailing DC components as one dotted name. */
export function dn2ufn(dn: string): string {
  const parts = splitDn(dn).map(p => { const i = p.indexOf("="); return { type: p.slice(0, i).trim().toUpperCase(), val: p.slice(i + 1).trim().replace(/\\(.)/g, "$1") }; });
  let k = parts.length;
  while (k > 0 && parts[k - 1].type === "DC") k--;
  const head = parts.slice(0, k).map(p => p.val);
  if (k < parts.length) head.push(parts.slice(k).map(p => p.val).join("."));
  return head.join(", ");
}

// ─── Filters (RFC 4515) ──────────────────────────────────────────────────────

type Filter =
  | { op: "and" | "or"; list: Filter[] }
  | { op: "not"; f: Filter }
  | { op: "eq" | "ge" | "le" | "approx"; attr: string; val: string }
  | { op: "present"; attr: string }
  | { op: "sub"; attr: string; initial?: string; any: string[]; final?: string }
  | { op: "ext"; attr: string; rule?: string; val: string };

class FilterError extends Error {}

/** Unescape a filter value (\XX hex pairs) to a byte string. */
function unescapeVal(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\") {
      const h = s.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(h)) throw new FilterError("bad escape");
      out += String.fromCharCode(parseInt(h, 16)); i += 2;
    } else out += utf8Enc(s[i]);
  }
  return out;
}

export function parseFilter(src: string): Filter {
  let s = src.trim();
  if (!s.startsWith("(")) s = `(${s})`;
  let i = 0;
  const parse = (): Filter => {
    if (s[i] !== "(") throw new FilterError("expected (");
    i++;
    const c = s[i];
    let f: Filter;
    if (c === "&" || c === "|") {
      i++;
      const list: Filter[] = [];
      while (s[i] === "(") list.push(parse());
      if (!list.length) throw new FilterError("empty set");
      f = { op: c === "&" ? "and" : "or", list };
    } else if (c === "!") {
      i++;
      f = { op: "not", f: parse() };
    } else {
      // An item: read to the matching ')' (escaped parentheses are \28 and \29, so a bare ')' ends it).
      const end = s.indexOf(")", i);
      if (end < 0) throw new FilterError("unterminated");
      const item = s.slice(i, end);
      if (item.includes("(")) throw new FilterError("bad item");
      i = end;
      f = parseItem(item);
    }
    if (s[i] !== ")") throw new FilterError("expected )");
    i++;
    return f;
  };
  const f = parse();
  if (i !== s.length) throw new FilterError("trailing text");
  return f;
}

function parseItem(item: string): Filter {
  const ext = /^([A-Za-z][A-Za-z0-9-]*)?((?::dn)?)(?::([0-9.A-Za-z-]+))?:=(.*)$/s.exec(item);
  if (ext && item.includes(":=")) {
    if (!ext[1] && !ext[3]) throw new FilterError("bad extensible");
    return { op: "ext", attr: ext[1] ?? "", rule: ext[3], val: unescapeVal(ext[4]) };
  }
  const m = /^([A-Za-z][A-Za-z0-9-]*(?:;[A-Za-z0-9-]+)*|[0-9]+(?:\.[0-9]+)+)(~=|>=|<=|=)(.*)$/s.exec(item);
  if (!m) throw new FilterError("bad item");
  const [, attr, op, raw] = m;
  if (op === "=" && raw === "*") return { op: "present", attr };
  if (op === "=" && raw.includes("*")) {
    const parts = raw.split("*");
    return { op: "sub", attr, initial: parts[0] ? unescapeVal(parts[0]) : undefined, any: parts.slice(1, -1).filter(Boolean).map(unescapeVal), final: parts[parts.length - 1] ? unescapeVal(parts[parts.length - 1]) : undefined };
  }
  return { op: op === "=" ? "eq" : op === ">=" ? "ge" : op === "<=" ? "le" : "approx", attr, val: unescapeVal(raw) };
}

/** objectCategory=<class> resolves to the class's defaultObjectCategory, as AD does. */
const CATEGORY: Record<string, string> = {
  person: "Person", user: "Person", contact: "Person", inetorgperson: "Person", computer: "Computer", group: "Group",
  organizationalunit: "Organizational-Unit", domaindns: "Domain-DNS", domain: "Domain-DNS", container: "Container",
};

function sidBytes(sid: string): string | null {
  const m = /^S-1-(\d+)((?:-\d+)*)$/i.exec(sid.trim());
  if (!m) return null;
  const subs = m[2] ? m[2].slice(1).split("-").map(Number) : [];
  let b = String.fromCharCode(1, subs.length);
  const auth = Number(m[1]);
  for (let k = 5; k >= 0; k--) b += String.fromCharCode(Math.floor(auth / 2 ** (8 * k)) & 0xff);
  for (const sa of subs) b += String.fromCharCode(sa & 0xff, (sa >>> 8) & 0xff, (sa >>> 16) & 0xff, (sa >>> 24) & 0xff);
  return b;
}

function matcher(f: Filter, base: string): (e: LdapEntry) => boolean {
  const vals = (e: LdapEntry, a: string) => e.attrs.find(x => x.name.toLowerCase() === a.toLowerCase())?.vals ?? [];
  const lower = (s: string) => s.toLowerCase();
  const textOf = (bytes: string) => utf8Dec(bytes);
  const isNum = (s: string) => /^-?\d+$/.test(s);
  switch (f.op) {
    case "and": { const ms = f.list.map(x => matcher(x, base)); return e => ms.every(m => m(e)); }
    case "or": { const ms = f.list.map(x => matcher(x, base)); return e => ms.some(m => m(e)); }
    case "not": { const m = matcher(f.f, base); return e => !m(e); }
    case "present": {
      if (lower(f.attr) === "objectclass") return () => true;
      return e => vals(e, f.attr).length > 0;
    }
    case "eq": case "approx": {
      const a = lower(f.attr);
      if (a === "anr") {
        const want = lower(textOf(f.val)).replace(/^=/, "");
        const exact = textOf(f.val).startsWith("=");
        const ANR = ["displayname", "givenname", "sn", "samaccountname", "name", "mail", "physicaldeliveryofficename", "legacyexchangedn"];
        return e => ANR.some(n => vals(e, n).some(v => { const t = lower(v.text ?? ""); return exact ? t === want : t.startsWith(want); }));
      }
      if (BINARY.has(a)) {
        const want = a === "objectsid" || a === "sidhistory" ? (sidBytes(textOf(f.val)) ?? f.val) : f.val;
        return e => vals(e, a).some(v => valBytes(v) === want);
      }
      if (a === "objectcategory" && !textOf(f.val).includes("=")) {
        const cls = CATEGORY[lower(textOf(f.val))];
        if (!cls) return () => false;
        const want = normDn(`CN=${cls},CN=Schema,CN=Configuration,${base}`);
        return e => vals(e, a).some(v => normDn(v.text ?? "") === want);
      }
      if (DN_ATTRS.has(a)) { const want = normDn(textOf(f.val)); return e => vals(e, a).some(v => normDn(v.text ?? "") === want); }
      const want = lower(textOf(f.val));
      return e => vals(e, a).some(v => { const t = v.text ?? ""; return isNum(t) && isNum(want) ? Number(t) === Number(want) : lower(t) === want; });
    }
    case "ge": case "le": {
      const want = textOf(f.val);
      const sign = f.op === "ge" ? 1 : -1;
      return e => vals(e, f.attr).some(v => {
        const t = v.text ?? "";
        if (isNum(t) && isNum(want)) return sign * (Number(t) - Number(want)) >= 0;
        const c = lower(t) < lower(want) ? -1 : lower(t) > lower(want) ? 1 : 0;
        return sign * c >= 0;
      });
    }
    case "sub": {
      const a = lower(f.attr);
      if (BINARY.has(a)) return () => false;
      const ini = f.initial !== undefined ? lower(textOf(f.initial)) : undefined;
      const fin = f.final !== undefined ? lower(textOf(f.final)) : undefined;
      const anys = f.any.map(x => lower(textOf(x)));
      return e => vals(e, a).some(v => {
        let t = lower(v.text ?? "");
        if (ini !== undefined) { if (!t.startsWith(ini)) return false; t = t.slice(ini.length); }
        if (fin !== undefined) { if (!t.endsWith(fin)) return false; t = t.slice(0, t.length - fin.length); }
        let pos = 0;
        for (const x of anys) { const k = t.indexOf(x, pos); if (k < 0) return false; pos = k + x.length; }
        return true;
      });
    }
    case "ext": {
      const rule = f.rule ?? "";
      const n = Number(textOf(f.val));
      if (rule === "1.2.840.113556.1.4.803" || rule === "1.2.840.113556.1.4.804") {
        if (!Number.isFinite(n)) return () => false;
        const big = BigInt(Math.trunc(n));
        return e => vals(e, f.attr).some(v => {
          const t = v.text ?? "";
          if (!isNum(t)) return false;
          const x = BigInt(t) & BigInt("0xffffffffffffffff");
          return rule.endsWith("803") ? (x & big) === big : (x & big) !== 0n;
        });
      }
      if (rule === "1.2.840.113556.1.4.1941" || rule === "") {
        const want = normDn(textOf(f.val));
        return e => vals(e, f.attr).some(v => normDn(v.text ?? "") === want);
      }
      return () => false;
    }
  }
}

// ─── The server ──────────────────────────────────────────────────────────────

interface Server { spec: LdapServerSpec; entries: LdapEntry[]; byDn: Map<string, LdapEntry> }
const cache = new WeakMap<MachineFile, Server>();

function findServer(ctx: Ctx, uri: string): Server | null {
  const want = normUri(uri);
  for (const f of Object.values(ctx.image.files)) {
    const spec = (f.records as { ldapServer?: LdapServerSpec } | undefined)?.ldapServer;
    if (!spec || !spec.uris.some(u => normUri(u) === want)) continue;
    let s = cache.get(f);
    if (!s) {
      const entries = parseLdif(f.content);
      s = { spec, entries, byDn: new Map(entries.map(e => [normDn(e.dn), e])) };
      cache.set(f, s);
    }
    return s;
  }
  return null;
}

function normUri(u: string): string {
  const m = /^(ldaps?|ldapi):\/\/([^/:]*)(?::(\d+))?\/?$/i.exec(u.trim());
  if (!m) return u.trim().toLowerCase();
  const scheme = m[1].toLowerCase();
  return `${scheme}://${(m[2] || "localhost").toLowerCase()}:${m[3] ?? (scheme === "ldaps" ? "636" : "389")}`;
}

function rootDse(s: Server): LdapEntry {
  const b = s.spec.base;
  const t = (name: string, ...v: string[]): LdapAttr => ({ name, vals: v.map(x => ({ text: x })) });
  const realm = b.split(",").map(x => x.replace(/^DC=/i, "")).join(".");
  const dcName = s.spec.dcHost.split(".")[0];
  return {
    dn: "",
    attrs: [
      t("currentTime", s.spec.currentTime),
      t("subschemaSubentry", `CN=Aggregate,CN=Schema,CN=Configuration,${b}`),
      t("dsServiceName", `CN=NTDS Settings,CN=${dcName},CN=Servers,CN=Zurich-HQ,CN=Sites,CN=Configuration,${b}`),
      t("namingContexts", b, `CN=Configuration,${b}`, `CN=Schema,CN=Configuration,${b}`, `DC=DomainDnsZones,${b}`, `DC=ForestDnsZones,${b}`),
      t("defaultNamingContext", b),
      t("rootDomainNamingContext", b),
      t("configurationNamingContext", `CN=Configuration,${b}`),
      t("schemaNamingContext", `CN=Schema,CN=Configuration,${b}`),
      t("supportedLDAPVersion", "3", "2"),
      t("highestCommittedUSN", "4718236"),
      t("supportedSASLMechanisms", "GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"),
      t("dnsHostName", s.spec.dcHost),
      t("ldapServiceName", `${realm}:${dcName.toLowerCase()}$@${realm.toUpperCase()}`),
      t("serverName", `CN=${dcName},CN=Servers,CN=Zurich-HQ,CN=Sites,CN=Configuration,${b}`),
      t("isSynchronized", "TRUE"),
      t("isGlobalCatalogReady", "FALSE"),
      t("domainFunctionality", "7"),
      t("forestFunctionality", "7"),
      t("domainControllerFunctionality", "7"),
    ],
  };
}

// ─── ldaprc ──────────────────────────────────────────────────────────────────

function readRc(ctx: Ctx): Record<string, string> {
  const out: Record<string, string> = {};
  const files = ["/etc/ldap/ldap.conf", `${ctx.home}/ldaprc`, `${ctx.home}/.ldaprc`, `${ctx.cwd}/ldaprc`];
  files.forEach((p, i) => {
    const f = ctx.vfs.file(p);
    if (!f || f.binary) return;
    for (const line of f.content.split(/\r?\n/)) {
      const m = /^\s*([A-Za-z_]+)\s+(.*?)\s*$/.exec(line);
      if (!m || line.trim().startsWith("#")) continue;
      const k = m[1].toUpperCase();
      if (k === "BINDDN" && i === 0) continue; // BINDDN is honoured only in a user's own ldaprc
      out[k] = m[2];
    }
  });
  return out;
}

// ─── ldapsearch ──────────────────────────────────────────────────────────────

const USAGE = `usage: ldapsearch [options] [filter [attributes...]]
where:
  filter	RFC 4515 compliant LDAP search filter
  attributes	whitespace-separated list of attribute descriptions
    which may include:
      1.1   no attributes
      *     all user attributes
      +     all operational attributes
Search options:
  -a deref   one of never (default), always, search, or find
  -A         retrieve attribute names only (no values)
  -b basedn  base dn for search
  -c         continuous operation mode (do not stop on errors)
  -E [!]<ext>[=<extparam>] search extensions (! indicates criticality)
             [!]pr=<size>[/prompt|noprompt] (RFC 2696 paged results/prompt)
  -f file    read operations from \`file'
  -F prefix  URL prefix for files (default: file:///tmp/)
  -l limit   time limit (in seconds, or "none" or "max") for search
  -L         print responses in LDIFv1 format
  -LL        print responses in LDIF format without comments
  -LLL       print responses in LDIF format without comments
             and version
  -s scope   one of base, one, sub or children (search scope)
  -S attr    sort the results by attribute \`attr'
  -t         write binary values to files in temporary directory
  -u         include User Friendly entry names in the output
  -z limit   size limit (in entries, or "none" or "max") for search
Common options:
  -d level   set LDAP debugging level to \`level'
  -D binddn  bind DN
  -e [!]<ext>[=<extparam>] general extensions (! indicates criticality)
  -H URI     LDAP Uniform Resource Identifier(s)
  -I         use SASL Interactive mode
  -n         show what would be done but don't actually do it
  -N         do not use reverse DNS to canonicalize SASL host name
  -o <opt>[=<optparam>] any libldap ldap.conf options, plus
             ldif_wrap=<width> (in columns, or "no" for no wrapping)
             nettimeout=<timeout> (in seconds, or "none" or "max")
  -O props   SASL security properties
  -Q         use SASL Quiet mode
  -R realm   SASL realm
  -U authcid SASL authentication identity
  -v         run in verbose mode (diagnostics to standard output)
  -V         print version info (-VV only)
  -w passwd  bind password (for simple authentication)
  -W         prompt for bind password
  -x         Simple authentication
  -X authzid SASL authorization identity ("dn:<dn>" or "u:<user>")
  -y file    Read password from file
  -Y mech    SASL mechanism
  -Z         Start TLS request (-ZZ to require successful response)
`;

const RESULT_TEXT: Record<number, string> = { 0: "Success", 1: "Operations error", 4: "Size limit exceeded", 32: "No such object", 49: "Invalid credentials" };

/** ldap.conf keys -o accepts besides ldif_wrap and nettimeout (ldap_pvt_conf_option); any other name is refused. */
const CONF_OPTS = new Set(["uri", "base", "binddn", "deref", "network_timeout", "referrals", "sizelimit", "timelimit", "timeout", "keepalive_idle", "keepalive_probes", "keepalive_interval", "sockbuf_max_incoming"]);

export const ldapsearch: Tool = (args, _stdin, ctx) => {
  const p = parseOpts("ldapsearch", args, {
    flags: "AcCMnNQuvVxIWZtTLk",
    values: "abDeEfFHlosSRUwXyYzOdPT",
    long: { help: "?" },
  });
  if (p.error) {
    // getopt's own message ("invalid option -- 'h'", "option requires an argument -- 'b'"), then the usage.
    const short = /-- '(.)'/.exec(p.error)?.[1];
    const msg = short ? p.error : `ldapsearch: invalid option -- '${/'--?([^'=]+)/.exec(p.error)?.[1]?.[0] ?? "?"}'`;
    return { out: "", err: `${msg}\n${USAGE}`, code: 1 };
  }
  if (has(p, "?")) return { out: "", err: USAGE, code: 1 };
  if (has(p, "V")) return { out: "", err: "ldapsearch: @(#) $OpenLDAP: ldapsearch 2.5.18+dfsg-0ubuntu0.22.04.3 (Ubuntu) $\n\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n\t(LDAP library: OpenLDAP 20518)\n", code: 0 };
  const rc = readRc(ctx);
  const ldif = p.list.filter(([k]) => k === "L").length; // 0, 1 (-L), 2 (-LL), 3 (-LLL)
  const verbose = has(p, "v");
  // Where to connect.
  let uri = lastOpt(p, "H");
  uri = (uri ?? rc.URI ?? "ldap://localhost").split(/[\s,]+/)[0];
  const scopeArg = (lastOpt(p, "s") ?? "sub").toLowerCase();
  const scope = ({ base: "base", one: "one", onelevel: "one", sub: "sub", subtree: "sub", children: "children" } as Record<string, string>)[scopeArg];
  if (!scope) return { out: "", err: `scope should be base, one, or sub\n${USAGE}`, code: 1 };
  // -o: ldif_wrap and nettimeout are the tools' own; any other name must be an ldap.conf option.
  let wrap = LDIF_LINE_WIDTH;
  for (const o of allOpt(p, "o")) {
    const eq = o.indexOf("=");
    const name = eq < 0 ? o : o.slice(0, eq);
    const val = eq < 0 ? undefined : o.slice(eq + 1);
    if (/^ldif_wrap$/i.test(name)) {
      if (val === undefined) wrap = LDIF_LINE_WIDTH;
      else if (/^no$/i.test(val)) wrap = 0;
      else if (/^\d+$/.test(val)) wrap = Number(val) || LDIF_LINE_WIDTH; // 0 means the default width
      else return { out: "", err: `Unable to parse ldif_wrap="${val}"\n`, code: 1 };
    } else if (!/^nettimeout$/i.test(name) && !CONF_OPTS.has(name.toLowerCase()) && !/^(tls|sasl)_/i.test(name)) {
      return { out: "", err: `Invalid general option name: ${name}\n${USAGE}`, code: 1 };
    }
  }
  const sizeArg = lastOpt(p, "z");
  const sizeLimit = sizeArg && !/^(none|max|0)$/i.test(sizeArg) ? Number(sizeArg) : 0;
  const typesOnly = has(p, "A");
  // The filter and the attributes.
  // As ldapsearch does: a first operand that is neither "(..." nor "attr=value" is an attribute, not a filter.
  const first = p.operands[0];
  const hasFilter = first !== undefined && (first.startsWith("(") || first.includes("="));
  const filterSrc = hasFilter ? first : "(objectclass=*)";
  const attrs = p.operands.slice(hasFilter ? 1 : 0);
  let err = "";
  let out = "";
  if (verbose) out += `ldap_initialize( ${uri} )\n`;
  // Bind.
  if (!has(p, "x")) {
    return { out, err: "SASL/GSSAPI authentication started\nldap_sasl_interactive_bind: Local error (-2)\n\tadditional info: SASL(-1): generic failure: GSSAPI Error: Unspecified GSS failure.  Minor code may provide more information (No Kerberos credentials available (default cache: FILE:/tmp/krb5cc_1000))\n", code: 254 };
  }
  const server = findServer(ctx, uri);
  if (!server) return { out, err: "ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)\n", code: 255 };
  const bindDn = lastOpt(p, "D") ?? rc.BINDDN ?? "";
  let pw: string | undefined = lastOpt(p, "w");
  const pwFile = lastOpt(p, "y");
  if (pwFile !== undefined) {
    const f = ctx.vfs.file(ctx.resolve(pwFile));
    if (!f) return { out, err: `${pwFile}: No such file or directory\n`, code: 1 };
    pw = f.content; // the whole file, a trailing newline included, as the real -y does
  }
  if (has(p, "W")) return { out, err: "Enter LDAP Password: \nldap_bind: this workstation's terminal cannot prompt: put the password in a file and use -y FILE\n", code: 1 };
  let authed = false;
  if (bindDn && pw) {
    const acct = server.spec.binds.find(b => normDn(b.dn) === normDn(bindDn) || (b.upn ?? "").toLowerCase() === bindDn.toLowerCase());
    if (!acct || acct.password !== pw) return { out, err: "ldap_bind: Invalid credentials (49)\n\tadditional info: 80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 52e, v4563\n", code: 49 };
    authed = true;
  }
  // Parse the filter.
  let filter: Filter;
  try { filter = parseFilter(filterSrc); } catch { return { out, err: "ldap_search_ext: Bad search filter (-7)\n", code: 249 }; }
  const baseArg = lastOpt(p, "b");
  const base = baseArg ?? rc.BASE ?? "";
  if (verbose) out += `filter: ${filterSrc}\nrequesting: ${attrs.length ? attrs.join(" ") + " " : "All userApplication attributes"}\n`;
  // Header.
  if (ldif < 1) out += "# extended LDIF\n";
  else if (ldif < 3) out += "version: 1\n\n";
  if (ldif < 2) {
    out += "#\n# LDAPv3\n";
    out += `# base <${base}>${baseArg === undefined ? " (default)" : ""} with scope ${({ base: "baseObject", one: "oneLevel", sub: "subtree", children: "children" } as Record<string, string>)[scope]}\n`;
    out += `# filter: ${filterSrc}\n# requesting: ${attrs.length ? attrs.map(a => a + " ").join("") : "ALL"}\n`;
    if (typesOnly) out += "# with attribute only\n";
    out += "#\n\n";
  }
  // print_result: with no -L the result is LDIF (search:, result:, matchedDN:, text:); with any -L
  // it goes to stderr as "Matched DN:" and "Additional information:" lines, and only on an error.
  const result = (code: number, extra: { matched?: string; text?: string } = {}, counts: { entries: number; refs: number } = { entries: 0, refs: 0 }) => {
    if (ldif < 2) out += "# search result\n";
    if (ldif < 1) {
      out += `search: 2\nresult: ${code} ${RESULT_TEXT[code] ?? ""}\n`;
      if (extra.matched) out += ldifLine("matchedDN", utf8Enc(extra.matched), wrap);
      if (extra.text) out += `text: ${extra.text}\n`;
    } else if (code !== 0) {
      err += `${RESULT_TEXT[code]} (${code})\n`;
      if (extra.matched) err += `Matched DN: ${extra.matched}\n`;
      if (extra.text) err += `Additional information: ${extra.text}\n`;
    }
    if (ldif < 2) {
      out += `\n# numResponses: ${counts.entries + counts.refs + 1}\n`;
      if (counts.entries) out += `# numEntries: ${counts.entries}\n`;
      if (counts.refs) out += `# numReferences: ${counts.refs}\n`;
    }
    return { out, err, code };
  };
  // RootDSE: readable without a bind.
  if (base === "" && scope === "base") {
    const m = matcher(filter, server.spec.base);
    const dse = rootDse(server);
    if (!m(dse)) return result(0);
    out += printEntry(dse, attrs, typesOnly, ldif, wrap);
    return result(0, {}, { entries: 1, refs: 0 });
  }
  if (!authed) return result(1, { text: "000004DC: LdapErr: DSID-0C090CF8, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, v4563" });
  // The base object must exist.
  const nbase = normDn(base);
  const nroot = normDn(server.spec.base);
  if (!server.byDn.has(nbase)) {
    let best = nbase;
    while (best && !server.byDn.has(best)) best = parentDn(best);
    const matched = best ? server.byDn.get(best)!.dn : "";
    return result(32, {
      matched,
      text: `0000208D: NameErr: DSID-0310028B, problem 2001 (NO_OBJECT), data 0, best match of:\n\t'${matched}'\n`,
    });
  }
  const m = matcher(filter, server.spec.base);
  const inScope = (ndn: string) => {
    if (scope === "base") return ndn === nbase;
    if (scope === "one") return parentDn(ndn) === nbase;
    if (scope === "children") return ndn !== nbase && ndn.endsWith("," + nbase);
    return ndn === nbase || ndn.endsWith("," + nbase);
  };
  let n = 0;
  let code = 0;
  for (const e of server.entries) {
    const nd = normDn(e.dn);
    if (!inScope(nd) || !m(e)) continue;
    if (sizeLimit && n >= sizeLimit) { code = 4; break; }
    out += printEntry(e, attrs, typesOnly, ldif, wrap);
    n++;
  }
  // Continuation references to the naming contexts below the domain's head.
  let refs = 0;
  if (nbase === nroot && scope !== "base" && code === 0) {
    const realm = server.spec.base.split(",").map(x => x.replace(/^DC=/i, "")).join(".");
    for (const r of [`ldap://ForestDnsZones.${realm}/DC=ForestDnsZones,${server.spec.base}`, `ldap://DomainDnsZones.${realm}/DC=DomainDnsZones,${server.spec.base}`, `ldap://${realm}/CN=Configuration,${server.spec.base}`]) {
      if (ldif < 2) out += "# search reference\n";
      out += (ldif ? ldifComment("ref", r, wrap) : ldifLine("ref", r, wrap)) + "\n";
      refs++;
    }
  }
  return result(code, {}, { entries: n, refs });
};

function printEntry(e: LdapEntry, attrs: string[], typesOnly: boolean, ldif: number, wrap: number): string {
  let out = "";
  if (ldif < 2) out += ldifComment("", e.dn === "" ? "" : dn2ufn(e.dn), wrap);
  out += ldifLine("dn", utf8Enc(e.dn), wrap);
  const want = attrs.map(a => a.toLowerCase());
  const all = !want.length || want.includes("*");
  const none = want.length > 0 && want.every(a => a === "1.1");
  if (!none) {
    for (const a of e.attrs) {
      if (!all && !want.includes(a.name.toLowerCase())) continue;
      if (typesOnly) { out += `${a.name}:\n`; continue; }
      for (const v of a.vals) out += ldifLine(a.name, valBytes(v), wrap);
    }
  }
  return out + "\n";
}

/** For tests and the case generator. */
export const LDAP_INTERNAL = { parseLdif, parseFilter, matcher, normDn, dn2ufn, needsB64, ldifLine, sidBytes };

/**
 * `emldump.py`: Didier Stevens' MIME analyser (DidierStevensSuite, emldump.py 0.0.16, 2026/03/07),
 * over a raw .eml on the workstation. The parts are found the way the script finds them: it parses
 * the text with Python's email package (compat32: `email.message_from_string`) and numbers every
 * part `oEML.walk()` yields, depth first, the message itself as part 1. Output follows the source:
 *
 *   list     '%d: %s %s %s%s' % (counter, 'M' if is_multipart() else ' ', '%7d' % len(decoded)
 *            or seven spaces when there is no payload (a multipart), get_content_type(),
 *            ' (' + get_filename() + ')' when there is one)
 *   -s N     select part N; -s TYPE selects the FIRST part whose content type is TYPE.
 *            Default output is HexAsciiDump ('%08X:' offset, ' %02X' per byte, 16 per line, two
 *            spaces, padding, then the printable characters with '.' for the rest).
 *   -d       the decoded payload (get_payload(decode=True)) as raw bytes;  -x  hex only (HexDump).
 *   -E EXTRA appends ' ' + EXTRA to each list line, '!' at the start replaces the line; variables
 *            %INDEX% %INDICATOR% %LENGTH% %TYPE% %MD5% %SHA1% %SHA256% %ENTROPY% %HEADHEX%
 *            %HEADASCII% %TAILHEX% %TAILASCII% are computed over the decoded payload (16 bytes for
 *            head and tail, hashes lower-case hexdigest, entropy '%f'), empty when there is none.
 *   -I       the top-level header NAMES, one per line (-s NAME keeps one, exact and case-sensitive;
 *            -E '%RAW%' adds the raw value, as compat32 stores it, folding included).
 *   -H       drop leading lines that are not header fields (otherwise 'Warning: the first N lines do
 *            not contain a field.' is printed when nothing is selected).
 *   -f       as -H, then keep only the lines of the first block that are fields or continuations.
 *   Warnings exactly as the script prints them, including its first-block check: with no -s and no
 *   -f it scans lines until one that is exactly '\r\n', and prints 'Warning: the first block contains
 *   lines that are not a field.' once if a line before it neither starts with whitespace nor holds a
 *   field. A file with Unix line endings has no '\r\n' line, so on such a file (every .eml on this
 *   bench, readpst's output included) the warning always appears above the list.
 *   A missing file is not caught by the script: File2String returns None and data.decode() raises.
 *
 * Python's parser rules that change what you see are kept: the line break before a boundary line
 * belongs to the boundary (a part's text ends without it), quoted-printable decodes with soft line
 * breaks (`=` at the end of a line) and =XX escapes, base64 ignores line breaks, and a part with
 * no Content-Transfer-Encoding is its text as it stands. message/rfc822 parts are multipart in
 * Python's sense (their payload is the inner message), so they show 'M' and no length.
 * YARA (-y), decoders (-D), --cut (-c), -F and --jsonoutput are not installed on this workstation.
 */
import type { Tool } from "../context";
import { md5, sha1, sha256, utf8 } from "../bytes";

// ─── A compat32 MIME tree ─────────────────────────────────────────────────────

export interface MimePart {
  /** [name, raw value] in file order; the value is what compat32 stores (folding kept). */
  headers: [string, string][];
  /** Leaf: the payload text as the parser keeps it. Null for a multipart / message part. */
  payload: string | null;
  /** Subparts of a multipart, or the one inner message of a message/rfc822 part. */
  children: MimePart[] | null;
}


/** Splits text into lines that keep their line endings (str.splitlines(True)). */
function splitKeep(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < text.length) {
    const m = /\r\n|\r|\n/.exec(text.slice(i));
    if (!m) { out.push(text.slice(i)); break; }
    out.push(text.slice(i, i + m.index + m[0].length));
    i += m.index + m[0].length;
  }
  return out;
}
const stripEol = (s: string) => s.replace(/(\r\n|\r|\n)$/, "");
/** A header field line: a name of printable characters but space and colon, then a colon (compat32's headerRE). */
const isField = (line: string) => /^[\x21-\x39\x3b-\x7e]+:/.test(line);
/** emldump's own ContainsField: a colon before any space or control character. */
const containsField = (line: string) => {
  for (const c of line) {
    if (c === " ") return false;
    if (c <= "\x1f") return false;
    if (c === ":") return true;
  }
  return false;
};
const startsWithWhitespace = (line: string) => line !== "" && (line[0] === " " || line[0] === "\t");

export function headerValue(p: MimePart, name: string): string | undefined {
  const h = p.headers.find(([k]) => k.toLowerCase() === name.toLowerCase());
  return h?.[1];
}

/** Splits a Content-Type / Content-Disposition value into its main value and its parameters (RFC 2231 collapsed). */
export function parseParams(value: string): { main: string; params: [string, string][] } {
  const v = value.replace(/\r?\n[ \t]/g, " ");
  const parts: string[] = [];
  let cur = "", q = false;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === "\\" && q && i + 1 < v.length) { cur += c + v[++i]; continue; }
    if (c === '"') q = !q;
    if (c === ";" && !q) { parts.push(cur); cur = ""; continue; }
    cur += c;
  }
  parts.push(cur);
  const main = parts.shift()!.trim();
  const params: [string, string][] = [];
  for (const raw of parts) {
    const i = raw.indexOf("=");
    if (i < 0) continue;
    let k = raw.slice(0, i).trim().toLowerCase();
    let val = raw.slice(i + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1).replace(/\\(.)/g, "$1");
    if (k.endsWith("*")) {
      k = k.slice(0, -1);
      const m = /^([^']*)'[^']*'(.*)$/.exec(val);
      if (m) { try { val = decodeURIComponent(m[2]); } catch { val = m[2]; } }
    }
    params.push([k, val]);
  }
  return { main, params };
}

export function contentType(p: MimePart, parentDefault = "text/plain"): string {
  const v = headerValue(p, "content-type");
  if (v === undefined) return parentDefault;
  const t = parseParams(v).main.toLowerCase();
  return t.split("/").length === 2 ? t : "text/plain";
}

export function param(p: MimePart, header: string, name: string): string | undefined {
  const v = headerValue(p, header);
  if (v === undefined) return undefined;
  return parseParams(v).params.find(([k]) => k === name)?.[1];
}

/** get_filename(): Content-Disposition filename, else Content-Type name. */
export function filename(p: MimePart): string | undefined {
  const f = param(p, "content-disposition", "filename") ?? param(p, "content-type", "name");
  return f === undefined ? undefined : f.trim();
}

/** Parses one message (or part): headers until the first empty line, then the body. */
export function parseMime(text: string, defaultType = "text/plain"): MimePart {
  const lines = splitKeep(text);
  const headers: [string, string][] = [];
  let i = 0;
  let cur: string[] | null = null;
  const flush = () => {
    if (!cur) return;
    const first = cur[0];
    const c = first.indexOf(":");
    const name = first.slice(0, c);
    const value = (first.slice(c + 1).replace(/^[ \t]+/, "") + cur.slice(1).join("")).replace(/(\r\n|\r|\n)+$/, "");
    headers.push([name, value]);
    cur = null;
  };
  // A Unix "From " separator as the very first line is the message's unixfrom, not a header.
  if (lines.length && lines[0].startsWith("From ")) i = 1;
  for (; i < lines.length; i++) {
    const line = lines[i];
    if (stripEol(line) === "") { i++; break; }
    if (/^[ \t]/.test(line) && cur) { cur.push(line); continue; }
    if (isField(line)) { flush(); cur = [line]; continue; }
    // Not a header: compat32 treats it as the start of the body (a missing separator).
    break;
  }
  flush();
  const body = lines.slice(i).join("");
  const part: MimePart = { headers, payload: body, children: null };
  const type = headers.some(([k]) => k.toLowerCase() === "content-type") ? contentType(part) : defaultType;
  if (type.startsWith("multipart/")) {
    const b = param(part, "content-type", "boundary");
    if (b !== undefined) {
      const childDefault = type === "multipart/digest" ? "message/rfc822" : "text/plain";
      const kids = splitMultipart(body, b).map(t => parseMime(t, childDefault));
      part.children = kids;
      part.payload = null;
    }
  } else if (type === "message/rfc822") {
    part.children = [parseMime(body)];
    part.payload = null;
  }
  // Remember the default type for a part without a Content-Type of its own.
  if (!headers.some(([k]) => k.toLowerCase() === "content-type") && defaultType !== "text/plain") (part as MimePart & { _default?: string })._default = defaultType;
  return part;
}

/**
 * The text of each subpart. The line break before a delimiter belongs to the delimiter, so it is
 * cut from the subpart's text: feedparser strips it from the payload of the last message it
 * created (a leaf, or the inner message of a message/rfc822 part) or from a multipart's epilogue.
 */
function splitMultipart(body: string, boundary: string): string[] {
  const lines = splitKeep(body);
  const delim = "--" + boundary;
  const parts: string[] = [];
  let cur: string[] | null = null;
  for (const line of lines) {
    const t = stripEol(line).replace(/[ \t]+$/, "");
    if (t === delim || t === delim + "--") {
      if (cur) parts.push(cur.join("").replace(/(\r\n|\r|\n)$/, ""));
      if (t === delim + "--") { cur = null; break; }
      cur = [];
      continue;
    }
    if (cur) cur.push(line);
  }
  if (cur) parts.push(cur.join(""));
  return parts;
}

export function typeOf(p: MimePart): string {
  const d = (p as MimePart & { _default?: string })._default;
  return headerValue(p, "content-type") === undefined ? (d ?? "text/plain") : contentType(p);
}

/** walk(): the part, then its subparts depth first. */
export function walk(p: MimePart): MimePart[] {
  const out: MimePart[] = [p];
  for (const c of p.children ?? []) out.push(...walk(c));
  return out;
}

// ─── Payload decoding (get_payload(decode=True)) ─────────────────────────────

/** quopri.decode: soft breaks, =XX, a bad escape kept as is, trailing whitespace before a line end dropped. */
export function qpDecode(text: string, bytesAsLatin1 = false): Uint8Array {
  const out: number[] = [];
  const src = bytesAsLatin1 ? Uint8Array.from(text, c => c.charCodeAt(0) & 0xff) : utf8(text);
  let start = 0;
  const hex = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  while (start < src.length) {
    let end = src.indexOf(10, start);
    const hasNl = end >= 0;
    if (!hasNl) end = src.length;
    const line = src.subarray(start, hasNl ? end + 1 : end);
    start = hasNl ? end + 1 : src.length;
    let n = line.length;
    let partial: boolean;
    const buf: number[] = [];
    if (n > 0 && line[n - 1] === 10) {
      partial = false; n--;
      while (n > 0 && (line[n - 1] === 32 || line[n - 1] === 9 || line[n - 1] === 13)) n--;
    } else partial = true;
    let i = 0;
    while (i < n) {
      const c = line[i];
      if (c !== 61) { buf.push(c); i++; }
      else if (i + 1 === n && !partial) { partial = true; break; }
      else if (i + 1 < n && line[i + 1] === 61) { buf.push(61); i += 2; }
      else if (i + 2 < n && hex(line[i + 1]) && hex(line[i + 2])) { buf.push(parseInt(String.fromCharCode(line[i + 1], line[i + 2]), 16)); i += 3; }
      else { buf.push(c); i++; }
    }
    out.push(...buf);
    if (!partial) out.push(10);
  }
  return Uint8Array.from(out);
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** base64 decode that skips anything outside the alphabet (line breaks, spaces). */
export function b64Decode(text: string): Uint8Array {
  const out: number[] = [];
  let buf = 0, bits = 0;
  for (const ch of text) {
    if (ch === "=") break;
    const v = B64.indexOf(ch);
    if (v < 0) continue;
    buf = (buf << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
  }
  return Uint8Array.from(out);
}

/**
 * The bytes get_payload(decode=True) starts from: the payload str encoded as ASCII, or, when it holds
 * anything else, with 'raw-unicode-escape' (one byte for U+0080..U+00FF, \uXXXX / \UXXXXXXXX above).
 */
function pyPayloadBytes(s: string): Uint8Array {
  let ascii = true;
  for (let i = 0; i < s.length && ascii; i++) if (s.charCodeAt(i) > 0x7f) ascii = false;
  if (ascii) return utf8(s);
  const out: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c < 0x100) out.push(c);
    else for (const b of utf8(c > 0xffff ? `\\U${c.toString(16).padStart(8, "0")}` : `\\u${c.toString(16).padStart(4, "0")}`)) out.push(b);
  }
  return Uint8Array.from(out);
}
const latin1 = (b: Uint8Array) => { let s = ""; for (const x of b) s += String.fromCharCode(x); return s; };

/** get_payload(decode=True): null for a multipart or message part. */
export function decodedPayload(p: MimePart): Uint8Array | null {
  if (p.children || p.payload === null) return null;
  const cte = (headerValue(p, "content-transfer-encoding") ?? "").trim().toLowerCase();
  const bytes = pyPayloadBytes(p.payload);
  if (cte === "base64") return b64Decode(latin1(bytes));
  if (cte === "quoted-printable") return qpDecode(latin1(bytes), true);
  return bytes;
}

// ─── The command ─────────────────────────────────────────────────────────────

const VERSION = "0.0.16";

const USAGE = `Usage: emldump.py [options] [mimefile]
EML dump utility
`;
const usageError = (msg: string) => ({ out: "", err: `${USAGE}\nemldump.py: error: ${msg}\n`, code: 2 });

const HELP = `${USAGE}
Options:
  --version             show program's version number and exit
  -h, --help            show this help message and exit
  -m, --man             Print manual
  -d, --dump            perform dump
  -x, --hexdump         perform hex dump
  -a, --asciidump       perform ascii dump
  -H, --header          skip first lines without fields
  -I, --headers         Display headers
  -s SELECT, --select=SELECT
                        select item nr or MIME type for dumping
  -y YARA, --yara=YARA  YARA rule file (or directory or @file) to check
                        streams (YARA search doesn't work with -s option)
  --yarastrings         Print YARA strings
  -D DECODERS, --decoders=DECODERS
                        decoders to load (separate decoders with a comma , ;
                        @file supported)
  --decoderoptions=DECODEROPTIONS
                        options for the decoder
  -v, --verbose         verbose output with decoder errors
  -c CUT, --cut=CUT     cut data
  -E EXTRA, --extra=EXTRA
                        add extra info (environment variable: EMLDUMP_EXTRA)
  -f, --filter          filter out obfuscating lines
  -F, --fix             Fix obfuscated lines
  -j, --jsonoutput      produce json output
`;

/** The script's manual (public domain), printed line by line through textwrap.fill(line, 78). The
 * YARA, decoder and --cut sections are cut to one workstation note: those options are not installed. */
const MANUAL = `
Manual:

emldump is a tool to analyze MIME files.
The MIME file can be provided as an argument, via stdin (piping) and it may also be contained in a (password protected) ZIP file.
When emldump runs on a MIME file without any options, it reports the different parts in the MIME file. Like in this example:

emldump.py sample.vir
1: M         multipart/alternative
2:       610 text/plain
3: M         multipart/related
4:      1684 text/html
5:    133896 application/octet-stream

The first number is an index added by emldump (this index does not come from the MIME file). This index can be used to select a part.
If a part has an M indicator, then it is a multipart and can not be selected.
Next is the number of bytes in the part, and the MIME type of the part.

Some MIME files start with one or more lines that have to be skipped (because they don't contain a RFC822 field). For example e-mails saved with Lotus Notes start with one line of info. A warning will be issued for such files:

emldump.py example-header-2.eml
Warning: the first 2 lines do not contain a field.
1:    158034 text/plain

Skipping these first lines can be done with option -H.

Some MIME files are obfuscated, for example they contain long lines of random letters and numbers. The filter option will filter out obfuscating lines: the filter option filters out first lines that are not fields (like with option -H), and every line that is longer than 100 characters.

Option fix (-F) will fix some obfuscations (for the moment: mime-version obfuscation).

A particular part of the MIME file can be selected for further analysis with option -s. Here is an example where we use the index 2 to select the second part:

emldump.py sample.vir -s 2
00000000: 20 20 20 0D 0A 20 20 20 41 20 63 6F 70 79 20 6F     ..   A copy o
00000010: 66 20 79 6F 75 72 20 41 44 50 20 54 6F 74 61 6C  f your ADP Total
...

When a part is selected, by default the content of the part is dumped in HEX/ASCII format (option -a). An hexdump can be obtained with option -x, like in this example:

emldump.py sample.vir -s 2 -x
20 20 20 0D 0A 20 20 20 41 20 63 6F 70 79 20 6F
66 20 79 6F 75 72 20 41 44 50 20 54 6F 74 61 6C

The raw content of the part can be dumped too with option -d. This can be used to redirect to a file or piped into another analysis program.

Option -s (select) takes an index number, but can also take a MIME type, like in this example:
emldump.py sample.vir -s text/plain

[workstation build: the YARA (-y, --yarastrings), decoder (-D), --cut (-c), -F and --jsonoutput sections of the manual are left out; those options are not installed here.]

Option -E (extra) calculates extra information. This option takes a parameter describing the extra data that needs to be calculated and displayed for each part. The following variables are defined:
  %INDEX%: the index of the part
  %INDICATOR%: Multipart indicator
  %LENGTH%': the length of the part
  %TYPE%: the type of the part
  %MD5%: calculates MD5 hash
  %SHA1%: calculates SHA1 hash
  %SHA256%: calculates SHA256 hash
  %ENTROPY%: calculates entropy
  %HEADHEX%: display first 20 bytes of the part as hexadecimal
  %HEADASCII%: display first 20 bytes of the part as ASCII
  %TAILHEX%: display last 20 bytes of the part as hexadecimal
  %TAILASCII%: display last 20 bytes of the part as ASCII
  %HISTOGRAM%: calculates a histogram
  %BYTESTATS%: calculates byte statistics

The parameter for -E may contain other text than the variables, which will be printed. Escape characters \\n and \\t are supported.
Example displaying the MD5 and SHA256 hash per part, separated by a space character:
emldump.py -E "%MD5% %SHA256%" example.eml

If the extra parameter starts with !, then it replaces the complete output line (in stead of being appended to the output line).
Example:
emldump.py -E "!%INDEX% %MD5%" example.eml

To include extra data with each use of emldump, define environment variable EMLDUMP_EXTRA with the parameter that should be passed to -E. When environment variable EMLDUMP_EXTRA is defined, option -E can be ommited. When option -E is used together with environment variable EMLDUMP_EXTRA, the parameter of option -E is used and the environment variable is ignored.
`;
/** textwrap.fill(line, 78): greedy wrap on spaces; a line that fits is printed as it is. */
function fill78(line: string): string {
  if (line.length <= 78) return line;
  const words = line.split(/ +/).filter(Boolean);
  const out: string[] = [];
  let cur = "";
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= 78) cur += " " + w;
    else { out.push(cur); cur = w; }
  }
  if (cur) out.push(cur);
  return out.join("\n");
}
const MAN = MANUAL.split("\n").map(fill78).join("\n");
const PUBLIC_DOMAIN = "\n  Source code put in the public domain by Didier Stevens, no Copyright\n  Use at your own risk\n  https://DidierStevens.com\n";

const printable = (b: number) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".");
const hex2 = (b: number) => b.toString(16).toUpperCase().padStart(2, "0");

function hexAsciiDump(data: Uint8Array): string {
  const lines: string[] = [];
  for (let i = 0; i < data.length; i += 16) {
    const chunk = data.subarray(i, i + 16);
    let h = `${i.toString(16).toUpperCase().padStart(8, "0")}:`;
    let a = "";
    for (const b of chunk) { h += ` ${hex2(b)}`; a += printable(b); }
    lines.push(h + "  " + " ".repeat(3 * (16 - a.length)) + a);
  }
  return lines.length ? lines.join("\n") + "\n" : "";
}
function hexDump(data: Uint8Array): string {
  const lines: string[] = [];
  for (let i = 0; i < data.length; i += 16) lines.push(Array.from(data.subarray(i, i + 16), hex2).join(" "));
  return lines.length ? lines.join("\n") + "\n" : "";
}
function entropy(data: Uint8Array): string {
  if (!data.length) return "0.000000";
  const counts = new Array(256).fill(0);
  for (const b of data) counts[b]++;
  let e = 0;
  for (const c of counts) if (c) { const p = c / data.length; e -= p * Math.log2(p); }
  return e.toFixed(6);
}
const lowHex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");

function extraInfo(extra: string, index: number, indicator: string, type: string, data: Uint8Array | null): string {
  let prefix = " ";
  if (extra.startsWith("!")) { extra = extra.slice(1); prefix = ""; }
  const vars: Record<string, () => string> = {
    "%INDEX%": () => String(index),
    "%INDICATOR%": () => indicator,
    "%LENGTH%": () => (data ? String(data.length) : ""),
    "%TYPE%": () => type,
    "%MD5%": () => (data ? md5(data) : ""),
    "%SHA1%": () => (data ? sha1(data) : ""),
    "%SHA256%": () => (data ? sha256(data) : ""),
    "%ENTROPY%": () => (data ? entropy(data) : ""),
    "%HEADHEX%": () => (data ? lowHex(data.subarray(0, 16)) : ""),
    "%HEADASCII%": () => (data ? Array.from(data.subarray(0, 16), printable).join("") : ""),
    "%TAILHEX%": () => (data ? lowHex(data.subarray(Math.max(0, data.length - 16))) : ""),
    "%TAILASCII%": () => (data ? Array.from(data.subarray(Math.max(0, data.length - 16)), printable).join("") : ""),
    "%HISTOGRAM%": () => (data ? histogram(data) : ""),
    "%BYTESTATS%": () => (data ? byteStats(data) : ""),
  };
  for (const [k, f] of Object.entries(vars)) if (extra.includes(k)) extra = extra.split(k).join(f());
  return prefix + escapes(extra);
}
/** The script replaces the two-character sequences \t and \n in the -E text. */
const escapes = (s: string) => s.split("\\t").join("\t").split("\\n").join("\n");
function counts(data: Uint8Array) { const c = new Array(256).fill(0); for (const b of data) c[b]++; return c as number[]; }
/** %HISTOGRAM%: number of byte values present, min, max, then 0xNN:count for each. */
function histogram(data: Uint8Array): string {
  const c = counts(data);
  const present = c.map((n, i) => [i, n] as const).filter(([, n]) => n > 0);
  const h = (i: number) => `0x${i.toString(16).padStart(2, "0")}`;
  return [String(present.length), present.length ? h(present[0][0]) : "", present.length ? h(present[present.length - 1][0]) : "", ...present.map(([i, n]) => `${h(i)}:${n}`)].join(",");
}
/** %BYTESTATS%: NULL, control, whitespace, printable and high byte counts. */
function byteStats(data: Uint8Array): string {
  const c = counts(data);
  let control = 0, white = 0, printableN = 0, high = 0;
  for (let i = 1; i <= 0x20; i++) { if ([9, 10, 11, 12, 13, 32].includes(i)) white += c[i]; else control += c[i]; }
  control += c[0x7f];
  for (let i = 0x21; i < 0x7f; i++) printableN += c[i];
  for (let i = 0x80; i < 0x100; i++) high += c[i];
  return `${c[0]},${control},${white},${printableN},${high}`;
}

/** Bytes to the string the terminal shows (one char per byte, like a raw write to stdout). */
const raw = (b: Uint8Array) => { let s = ""; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return s; };

export interface EmlPartRow { index: number; multipart: boolean; length: number | null; type: string; filename?: string; part: MimePart }

/** The parts list exactly as emldump numbers it. */
export function emlParts(text: string): EmlPartRow[] {
  const top = parseMime(text);
  return walk(top).map((part, i) => {
    const data = decodedPayload(part);
    return { index: i + 1, multipart: !!part.children, length: data ? data.length : null, type: typeOf(part), filename: filename(part), part };
  });
}

export const emldump: Tool = (args, stdin, ctx) => {
  const o = { d: false, x: false, a: false, H: false, I: false, f: false, s: "", E: "" };
  const files: string[] = [];
  const unsupported: Record<string, string> = { "-y": "YARA", "--yara": "YARA", "--yarastrings": "YARA", "-D": "decoders", "--decoders": "decoders", "--decoderoptions": "decoders", "-c": "--cut", "--cut": "--cut", "-F": "--fix", "--fix": "--fix", "-j": "--jsonoutput", "--jsonoutput": "--jsonoutput" };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") return { out: HELP };
    if (a === "--version") return { out: `emldump.py ${VERSION}\n` };
    if (a === "-m" || a === "--man") return { out: HELP + MAN + "\n" };
    const base = a.split("=")[0];
    if (unsupported[base] || unsupported[a]) return { out: "", err: `emldump.py: ${unsupported[base] ?? unsupported[a]} is not installed on this workstation\n`, code: 1 };
    if (a === "-s" || a === "--select") { if (args[i + 1] === undefined) return usageError(`${a} option requires an argument`); o.s = args[++i]; continue; }
    if (a.startsWith("--select=")) { o.s = a.slice(9); continue; }
    if (a === "-E" || a === "--extra") { if (args[i + 1] === undefined) return usageError(`${a} option requires an argument`); o.E = args[++i]; continue; }
    if (a.startsWith("--extra=")) { o.E = a.slice(8); continue; }
    const longs: Record<string, keyof typeof o> = { "--dump": "d", "--hexdump": "x", "--asciidump": "a", "--header": "H", "--headers": "I", "--filter": "f" };
    if (a === "--verbose") continue;
    if (longs[a]) { (o as Record<string, unknown>)[longs[a]] = true; continue; }
    if (/^-[a-zA-Z]+$/.test(a)) {
      for (let j = 1; j < a.length; j++) {
        const c = a[j];
        if (c === "s" || c === "E") {
          const v = j + 1 < a.length ? a.slice(j + 1) : args[++i];
          if (v === undefined) return usageError(`-${c} option requires an argument`);
          if (c === "s") o.s = v; else o.E = v;
          break;
        }
        if ("dxaHIfv".includes(c)) { if (c !== "v") (o as Record<string, unknown>)[c] = true; continue; }
        if (unsupported[`-${c}`]) return { out: "", err: `emldump.py: ${unsupported[`-${c}`]} is not installed on this workstation\n`, code: 1 };
        return usageError(`no such option: -${c}`);
      }
      continue;
    }
    if (a.startsWith("--")) return usageError(`no such option: ${a}`);
    files.push(a);
  }
  if (files.length > 1) return { out: HELP + PUBLIC_DOMAIN, code: 0 };

  let text: string;
  if (files.length === 1) {
    const r = ctx.read("emldump.py", files[0]);
    if (!r.ok) {
      // File2String() swallows the open error and returns None; the next line of EMLDump() fails on it.
      return { out: "", err: [
        "Traceback (most recent call last):",
        '  File "/usr/local/bin/emldump.py", line 1041, in <module>',
        "    Main()",
        '  File "/usr/local/bin/emldump.py", line 1036, in Main',
        "    EMLDump(args[0], options)",
        '  File "/usr/local/bin/emldump.py", line 839, in EMLDump',
        "    data = data.decode(encoding='utf-8-sig', errors='ignore')",
        "AttributeError: 'NoneType' object has no attribute 'decode'",
        "",
      ].join("\n"), code: 1 };
    }
    text = r.text;
  } else {
    text = stdin ?? "";
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);

  // The script's own checks, in its order, on the text as read.
  const lines = text.split(/(?<=\r\n|\r(?!\n)|\n)/);
  let counter = 0;
  while (counter < lines.length && !containsField(stripEol(lines[counter]))) counter++;
  let out = "";
  if (!o.H && !o.f && o.s === "" && counter !== 0) out += counter === 1 ? "Warning: the first line does not contain a field.\n" : `Warning: the first ${counter} lines do not contain a field.\n`;
  if (!o.f && o.s === "") {
    // It stops only at a line that is exactly "\r\n": a file with Unix line endings is scanned to the end.
    for (const line of lines) {
      if (line === "\r\n") break;
      if (!startsWithWhitespace(line) && !containsField(line)) { out += "Warning: the first block contains lines that are not a field.\n"; break; }
    }
  }
  if (o.H || o.f) text = lines.slice(counter).join("");
  if (o.f) {
    const kept: string[] = [];
    let firstBlock = true;
    for (const line of text.split(/(?<=\r\n|\r(?!\n)|\n)/)) {
      if (!firstBlock) kept.push(line);
      if (firstBlock && (startsWithWhitespace(line) || containsField(line))) kept.push(line);
      if (firstBlock && line === "\r\n") { firstBlock = false; kept.push(line); }
    }
    text = kept.join("");
  }

  if (o.I) {
    const top = parseMime(text);
    for (const [k, v] of top.headers) {
      if (o.s !== "" && o.s !== k) continue;
      let line = k;
      if (o.E) {
        let extra = o.E, prefix = " ";
        if (extra.startsWith("!")) { extra = extra.slice(1); prefix = ""; line = ""; }
        extra = extra.split("%RAW%").join(v);
        line += prefix + escapes(extra);
      }
      out += line + "\n";
    }
    return { out };
  }

  const rows = emlParts(text);
  if (o.s === "") {
    for (const r of rows) {
      const indicator = r.multipart ? "M" : " ";
      let line = `${r.index}: ${indicator} ${r.length === null ? "       " : String(r.length).padStart(7)} ${r.type}${r.filename !== undefined ? ` (${r.filename})` : ""}`;
      if (o.E) {
        const data = decodedPayload(r.part);
        // GenerateExtraInfo gets IFF(is_multipart(), 'M', ''): an empty indicator for a leaf.
        const e = extraInfo(o.E, r.index, r.multipart ? "M" : "", r.type, data);
        if (o.E.startsWith("!")) line = "";
        line += e;
      }
      out += line + "\n";
    }
    return { out };
  }

  const sel = /^\d+$/.test(o.s) ? rows.find(r => r.index === Number(o.s)) : rows.find(r => r.type === o.s);
  if (!sel) return { out: out + `Warning: no part was selected with expression ${o.s}\n` };
  if (sel.multipart) return { out: out + "Warning: you selected a multipart stream\n" };
  const data = decodedPayload(sel.part) ?? new Uint8Array();
  if (o.d) return { out: out + raw(data) };
  if (o.x) return { out: out + hexDump(data) };
  return { out: out + hexAsciiDump(data) };
};


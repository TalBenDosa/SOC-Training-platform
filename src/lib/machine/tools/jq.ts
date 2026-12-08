/**
 * jq on the workstation: the JSON processor analysts use on CloudTrail files, AWS CLI output
 * and any JSON evidence. A pure interpreter over text (stdin or files), modelled on jq 1.7.1
 * (https://jqlang.org/manual/v1.7/):
 *
 *  - command line: jq [-c] [-r] [-j] [-s] [-n] [-e] [-S] [-R] [-a] [--tab] [--indent n]
 *    [--arg name value] [--argjson name json] FILTER [FILE...]; short flags combine (-rc);
 *  - the language subset analysts use: . .a .a.b ."a-b" .["a"] .[n] .[a:b] .[] ? .. | , //
 *    == != < <= > >= + - * / % and or, literals, "string \(interpolation)", [..] {..} (with
 *    {a}, {$x}, {(expr): v} keys), $vars, Term as $x | ..., reduce, if/elif/else/end,
 *    try/catch, assignment |= and =, @text @json @csv @tsv @sh @uri @base64 @base64d @html;
 *  - builtins: length keys keys_unsorted has in map map_values select empty error not
 *    recurse values nulls booleans numbers strings arrays objects iterables scalars add any
 *    all flatten range floor ceil round sqrt tostring tonumber type sort sort_by group_by
 *    unique unique_by min max min_by max_by reverse contains inside index rindex indices
 *    startswith endswith ltrimstr rtrimstr test match capture scan split splits sub gsub
 *    join ascii_downcase ascii_upcase explode implode tojson fromjson to_entries
 *    from_entries with_entries paths leaf_paths path del delpaths getpath setpath first
 *    last nth limit until isempty input inputs debug input_filename walk transpose
 *    fromdateiso8601 todateiso8601 fromdate todate now strftime gmtime mktime env
 *    utf8bytelength tostream? (no), splits, @formats.
 *
 * Output follows jq: two-space pretty printing (keys in insertion order), -c compact with no
 * spaces, -r raw strings, errors as "jq: error (at FILE:LINE): MESSAGE" (exit 5, processing
 * goes on with the next input), compile errors as "jq: error: ... at <top-level>, line 1:" then
 * the program and "jq: 1 compile error" (exit 3). Objects keep their key order (a Map), as jq
 * does. A .gz file is refused with the workstation's usual notice: jq reads JSON text, so the
 * analyst decompresses first (zcat FILE.json.gz | jq ...), as on a real box.
 */
import type { Tool, Ctx } from "../context";
import type { CmdResult } from "../types";

// ─── Values ──────────────────────────────────────────────────────────────────

export type JqObj = Map<string, JqValue>;
export type JqValue = null | boolean | number | string | JqValue[] | JqObj;

const isObj = (v: JqValue): v is JqObj => v instanceof Map;
const isArr = (v: JqValue): v is JqValue[] => Array.isArray(v);
const truthy = (v: JqValue) => v !== null && v !== false;

function typeOf(v: JqValue): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "number") return "number";
  if (typeof v === "string") return "string";
  if (isArr(v)) return "array";
  return "object";
}

class JqError extends Error {
  value: JqValue;
  constructor(value: JqValue) { super(typeof value === "string" ? value : dump(value, null)); this.value = value; }
}
class CompileError extends Error {
  pos: number | undefined;
  constructor(msg: string, pos?: number) { super(msg); this.pos = pos; }
}
const fail = (msg: string): never => { throw new JqError(msg); };

/** "string (\"abcdefghij...)" as jq 1.7.1 prints a value inside an error: jv_dump_string_trunc into a 15-byte buffer keeps 14 characters, or the first 11 and "..." when it cuts. */
function errv(v: JqValue): string {
  let s = dump(v, null);
  if (s.length > 14) s = s.slice(0, 11) + "...";
  return `${typeOf(v)} (${s})`;
}

// ─── JSON text in and out ────────────────────────────────────────────────────

function escapeStr(s: string, ascii: boolean): string {
  let out = "\"";
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (ch === "\"") out += "\\\"";
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (c < 0x20 || c === 0x7f) out += "\\u" + c.toString(16).padStart(4, "0");
    else if (ascii && c > 0x7e) {
      if (c > 0xffff) { const h = Math.floor((c - 0x10000) / 0x400) + 0xd800, l = ((c - 0x10000) % 0x400) + 0xdc00; out += `\\u${h.toString(16)}\\u${l.toString(16)}`; }
      else out += "\\u" + c.toString(16).padStart(4, "0");
    } else out += ch;
  }
  return out + "\"";
}

function numText(n: number): string {
  if (Number.isNaN(n)) return "null";
  if (!Number.isFinite(n)) return n > 0 ? "1.7976931348623157e+308" : "-1.7976931348623157e+308";
  if (Number.isInteger(n) && Math.abs(n) < 1e17) return String(n);
  return String(n);
}

interface DumpOpts { indent: string | null; sortKeys?: boolean; ascii?: boolean }

/** JSON text of a value: indent null = compact (-c), else pretty with that indent unit. */
export function dump(v: JqValue, indent: string | null, sortKeys = false, ascii = false): string {
  return dumpAt(v, { indent, sortKeys, ascii }, "");
}

function dumpAt(v: JqValue, o: DumpOpts, pad: string): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return numText(v);
  if (typeof v === "string") return escapeStr(v, !!o.ascii);
  const inner = o.indent === null ? "" : pad + o.indent;
  const nl = o.indent === null ? "" : "\n";
  if (isArr(v)) {
    if (!v.length) return "[]";
    return "[" + nl + v.map(x => inner + dumpAt(x, o, inner)).join("," + nl) + nl + (o.indent === null ? "" : pad) + "]";
  }
  const keys = [...v.keys()];
  if (o.sortKeys) keys.sort(cmpStr);
  if (!keys.length) return "{}";
  const sep = o.indent === null ? ":" : ": ";
  return "{" + nl + keys.map(k => inner + escapeStr(k, !!o.ascii) + sep + dumpAt(v.get(k)!, o, inner)).join("," + nl) + nl + (o.indent === null ? "" : pad) + "}";
}

/** jv_parse_sized: exactly one JSON value, or jq's message for what is wrong. */
function parseOne(text: string): { v: JqValue } | { error: string } {
  const r = parseJsonStream(text);
  if (r.values.length > 1) return { error: "Unexpected extra JSON values" };
  if (r.error) return { error: r.error };
  if (!r.values.length) return { error: "Expected JSON value" };
  return { v: r.values[0].v };
}

/**
 * A stream of JSON texts (jq reads any number of values from each input, separated by
 * whitespace or nothing). `end` is the offset just past each value, for the error position.
 */
export function parseJsonStream(text: string): { values: { v: JqValue; end: number }[]; error?: string } {
  // A port of jq 1.7.1's jv_parse.c state machine (scan, parse_token, check_literal, found_string),
  // so messages and positions are jq's: an error is reported after the character that revealed it
  // (a bad literal at the character that ends it), line and column count bytes like jq's do.
  const values: { v: JqValue; end: number }[] = [];
  type Frame = { arr: JqValue[] } | { obj: JqObj } | { key: string };
  const stack: Frame[] = [];
  let next: { v: JqValue } | null = null;
  let token = "";
  let st: "normal" | "string" | "escape" = "normal";
  let line = 1, column = 0;
  const top = () => stack[stack.length - 1];
  const setValue = (v: JqValue): string | null => {
    if (next) return "Expected separator between values";
    next = { v };
    return null;
  };
  const checkLiteral = (): string | null => {
    if (!token) return null;
    const t = token;
    let pattern: string | null = null, v: JqValue = null;
    if (t[0] === "t") { pattern = "true"; v = true; }
    else if (t[0] === "f") { pattern = "false"; v = false; }
    else if (t[0] === "n" && t[1] === "u") { pattern = "null"; v = null; }
    if (pattern !== null) {
      if (t !== pattern) return "Invalid literal";
    } else {
      // jvp_strtod: a decimal number, or nan / infinity
      if (!/^[-+]?(?:(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?|nan|inf(?:inity)?)$/i.test(t)) return "Invalid numeric literal";
      const low = t.toLowerCase().replace(/^[-+]/, "");
      v = low === "nan" ? null : low.startsWith("inf") ? (t[0] === "-" ? -Number.MAX_VALUE : Number.MAX_VALUE) : Number(t);
    }
    const e = setValue(v);
    if (e) return e;
    token = "";
    return null;
  };
  const foundString = (): string | null => {
    const raw = token;
    let out = "";
    for (let k = 0; k < raw.length;) {
      const c = raw[k++];
      if (c === "\\") {
        if (k >= raw.length) return "Expected escape character at end of string";
        const e = raw[k++];
        const map: Record<string, string> = { "\\": "\\", "\"": "\"", "/": "/", b: "\b", f: "\f", t: "\t", n: "\n", r: "\r" };
        if (e in map) { out += map[e]; continue; }
        if (e !== "u") return "Invalid escape";
        if (k + 4 > raw.length) return "Invalid \\uXXXX escape";
        const hex = raw.slice(k, k + 4);
        if (!/^[0-9A-Fa-f]{4}$/.test(hex)) return "Invalid characters in \\uXXXX escape";
        let cp = parseInt(hex, 16);
        k += 4;
        if (cp >= 0xd800 && cp <= 0xdbff) {
          const lo = raw[k] === "\\" && raw[k + 1] === "u" && /^[0-9A-Fa-f]{4}$/.test(raw.slice(k + 2, k + 6)) ? parseInt(raw.slice(k + 2, k + 6), 16) : -1;
          if (k + 6 > raw.length || !(lo >= 0xdc00 && lo <= 0xdfff)) return "Invalid \\uXXXX\\uXXXX surrogate pair escape";
          k += 6;
          cp = 0x10000 + (((cp - 0xd800) << 10) | (lo - 0xdc00));
        }
        out += String.fromCodePoint(cp);
      } else {
        if (c.charCodeAt(0) <= 0x1f) return "Invalid string: control characters from U+0000 through U+001F must be escaped";
        out += c;
      }
    }
    const e = setValue(out);
    if (e) return e;
    token = "";
    return null;
  };
  const parseToken = (ch: string): string | null => {
    const t = top();
    switch (ch) {
      case "[": if (next) return "Expected separator between values"; stack.push({ arr: [] }); return null;
      case "{": if (next) return "Expected separator between values"; stack.push({ obj: new Map() }); return null;
      case ":":
        if (!next) return "Expected string key before ':'";
        if (!t || !("obj" in t)) return "':' not as part of an object";
        if (typeof next.v !== "string") return "Object keys must be strings";
        stack.push({ key: next.v });
        next = null;
        return null;
      case ",":
        if (!next) return "Expected value before ','";
        if (!t) return "',' not as part of an object or array";
        if ("arr" in t) { t.arr.push(next.v); next = null; return null; }
        if ("key" in t) { stack.pop(); (top() as { obj: JqObj }).obj.set(t.key, next.v); next = null; return null; }
        return "Objects must consist of key:value pairs";
      case "]": {
        if (!t || !("arr" in t)) return "Unmatched ']'";
        if (next) { t.arr.push(next.v); next = null; }
        else if (t.arr.length) return "Expected another array element";
        stack.pop();
        next = { v: t.arr };
        return null;
      }
      case "}": {
        if (!t) return "Unmatched '}'";
        if (next) {
          if (!("key" in t)) return "Objects must consist of key:value pairs";
          stack.pop();
          (top() as { obj: JqObj }).obj.set(t.key, next.v);
          next = null;
        } else {
          if (!("obj" in t)) return "Unmatched '}'";
          if (t.obj.size) return "Expected another key-value pair";
        }
        const o = stack.pop() as { obj: JqObj };
        next = { v: o.obj };
        return null;
      }
    }
    return null;
  };
  const done = (end: number) => {
    if (!stack.length && next) { values.push({ v: next.v, end }); next = null; }
  };
  const at = () => `at line ${line}, column ${column}`;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const cu = ch.charCodeAt(0);
    // jq counts bytes: a UTF-8 character of 2 to 4 bytes moves the column that far
    column += cu < 0x80 ? 1 : cu < 0x800 ? 2 : cu >= 0xd800 && cu <= 0xdbff ? 4 : cu >= 0xdc00 && cu <= 0xdfff ? 0 : 3;
    if (ch === "\n") { line++; column = 0; }
    let msg: string | null = null;
    if (st === "normal") {
      const cls = ch === " " || ch === "\t" || ch === "\r" || ch === "\n" ? "ws" : ch === "\"" ? "quote" : "[,]{:}".includes(ch) ? "struct" : "lit";
      if (cls !== "lit") {
        msg = checkLiteral();
        if (!msg) done(i);
      }
      if (!msg) {
        if (cls === "lit") token += ch;
        else if (cls === "quote") st = "string";
        else if (cls === "struct") msg = parseToken(ch);
        if (!msg) done(i + 1);
      }
    } else if (ch === "\"" && st === "string") {
      msg = foundString();
      st = "normal";
      if (!msg) done(i + 1);
    } else {
      token += ch;
      st = ch === "\\" && st === "string" ? "escape" : "string";
    }
    if (msg) return { values, error: `${msg} ${at()}` };
  }
  // at EOF
  if (st !== "normal") return { values, error: `Unfinished string at EOF ${at()}` };
  const lit = checkLiteral();
  if (lit) return { values, error: `${lit} at EOF ${at()}` };
  if (stack.length) return { values, error: `Unfinished JSON term at EOF ${at()}` };
  done(text.length);
  return { values };
}

/** Plain JS (from JSON.parse or a literal) to a jq value with ordered keys. */
export function fromJs(x: unknown): JqValue {
  if (x === null || x === undefined) return null;
  if (typeof x === "boolean" || typeof x === "number" || typeof x === "string") return x;
  if (Array.isArray(x)) return x.map(fromJs);
  const m: JqObj = new Map();
  for (const [k, v] of Object.entries(x as Record<string, unknown>)) m.set(k, fromJs(v));
  return m;
}

// ─── Ordering and equality (jv_cmp) ─────────────────────────────────────────

const RANK: Record<string, number> = { null: 0, boolean: 1, number: 3, string: 4, array: 5, object: 6 };
function rank(v: JqValue): number { return v === false ? 1 : v === true ? 2 : RANK[typeOf(v)]; }
function cmpStr(a: string, b: string): number {
  // jq compares strings by their UTF-8 bytes; by code point gives the same order.
  const A = [...a], B = [...b];
  for (let k = 0; k < Math.min(A.length, B.length); k++) { const d = A[k].codePointAt(0)! - B[k].codePointAt(0)!; if (d) return d < 0 ? -1 : 1; }
  return A.length - B.length < 0 ? -1 : A.length === B.length ? 0 : 1;
}
export function cmp(a: JqValue, b: JqValue): number {
  const ra = rank(a), rb = rank(b);
  if (ra !== rb) return ra < rb ? -1 : 1;
  if (typeof a === "number") return a < (b as number) ? -1 : a > (b as number) ? 1 : 0;
  if (typeof a === "string") return cmpStr(a, b as string);
  if (isArr(a)) {
    const bb = b as JqValue[];
    for (let k = 0; k < Math.min(a.length, bb.length); k++) { const c = cmp(a[k], bb[k]); if (c) return c; }
    return a.length < bb.length ? -1 : a.length > bb.length ? 1 : 0;
  }
  if (isObj(a)) {
    const bb = b as JqObj;
    const ka = [...a.keys()].sort(cmpStr), kb = [...bb.keys()].sort(cmpStr);
    const c = cmp(ka, kb);
    if (c) return c;
    for (const k of ka) { const d = cmp(a.get(k)!, bb.get(k)!); if (d) return d; }
    return 0;
  }
  return 0;
}
const eq = (a: JqValue, b: JqValue) => cmp(a, b) === 0;

function sortStable<T>(items: T[], key: (t: T) => JqValue): T[] {
  return items.map((t, i) => ({ t, k: key(t), i })).sort((x, y) => cmp(x.k, y.k) || x.i - y.i).map(x => x.t);
}

// ─── Lexer ───────────────────────────────────────────────────────────────────

type Tok =
  | { t: "num"; v: number; at: number }
  | { t: "str"; parts: (string | Node)[]; at: number }
  | { t: "ident"; v: string; at: number }
  | { t: "field"; v: string; at: number }      // .name
  | { t: "var"; v: string; at: number }        // $name
  | { t: "format"; v: string; at: number }     // @name
  | { t: "op"; v: string; at: number }
  | { t: "eof"; at: number };

const KEYWORDS = new Set(["as", "and", "or", "if", "then", "elif", "else", "end", "reduce", "foreach", "try", "catch", "def", "label", "import", "include", "__loc__"]);

function lex(src: string): Tok[] {
  const toks: Tok[] = [];
  let i = 0;
  const n = src.length;
  const err = (what: string) => { throw new CompileError(`syntax error, unexpected ${what}`, i); };
  while (i < n) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
    const at = i;
    if (c === "\"") { const r = lexString(src, i); toks.push({ t: "str", parts: r.parts, at }); i = r.end; continue; }
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      const m = /^(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/.exec(src.slice(i))!;
      toks.push({ t: "num", v: Number(m[0]), at }); i += m[0].length; continue;
    }
    if (c === "." && src[i + 1] === ".") { toks.push({ t: "op", v: "..", at }); i += 2; continue; }
    if (c === "." && /[A-Za-z_]/.test(src[i + 1] ?? "")) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i + 1))!;
      toks.push({ t: "field", v: m[0], at }); i += 1 + m[0].length; continue;
    }
    if (c === "$") {
      const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i + 1));
      if (!m) err("'$'");
      toks.push({ t: "var", v: m![0], at }); i += 1 + m![0].length; continue;
    }
    if (c === "@") {
      const m = /^[A-Za-z0-9_]+/.exec(src.slice(i + 1));
      if (!m) err("INVALID_CHARACTER");
      toks.push({ t: "format", v: m![0], at }); i += 1 + m![0].length; continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*/.exec(src.slice(i))!;
      toks.push({ t: "ident", v: m[0], at }); i += m[0].length; continue;
    }
    const two = src.slice(i, i + 2);
    if (["|=", "+=", "-=", "*=", "/=", "%=", "//", "==", "!=", "<=", ">=", "?/"].includes(two)) {
      if (two === "//" && src[i + 2] === "=") { toks.push({ t: "op", v: "//=", at }); i += 3; continue; }
      if (two === "?/") { toks.push({ t: "op", v: "?", at }); i += 1; continue; }
      toks.push({ t: "op", v: two, at }); i += 2; continue;
    }
    if ("|,.[](){}:;=<>+-*/%?".includes(c)) { toks.push({ t: "op", v: c, at }); i++; continue; }
    err("INVALID_CHARACTER");
  }
  toks.push({ t: "eof", at: n });
  return toks;
}

/** A string literal, with \( ) interpolations parsed as sub-programs. */
function lexString(src: string, start: number): { parts: (string | Node)[]; end: number } {
  const parts: (string | Node)[] = [];
  let i = start + 1, lit = "";
  for (;;) {
    if (i >= src.length) throw new CompileError("syntax error, unexpected end of file, expecting QQSTRING_TEXT or QQSTRING_INTERP_START or QQSTRING_END", start);
    const c = src[i];
    if (c === "\"") { if (lit || !parts.length) parts.push(lit); return { parts, end: i + 1 }; }
    if (c === "\\") {
      const e = src[i + 1];
      if (e === "(") {
        if (lit) { parts.push(lit); lit = ""; }
        let depth = 1, j = i + 2;
        while (j < src.length && depth) {
          if (src[j] === "\"") { j = lexString(src, j).end; continue; }
          if (src[j] === "(") depth++;
          else if (src[j] === ")") depth--;
          j++;
        }
        if (depth) throw new CompileError("syntax error, unexpected end of file", i);
        try { parts.push(parseProgram(src.slice(i + 2, j - 1))); }
        catch (e) { if (e instanceof CompileError && e.pos !== undefined) e.pos += i + 2; throw e; }
        i = j;
        continue;
      }
      const map: Record<string, string> = { "\"": "\"", "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
      if (e in map) { lit += map[e]; i += 2; continue; }
      if (e === "u") { lit += String.fromCharCode(parseInt(src.slice(i + 2, i + 6), 16)); i += 6; continue; }
      throw new CompileError("syntax error, unexpected INVALID_CHARACTER", i);
    }
    lit += c;
    i++;
  }
}

// ─── Parser ──────────────────────────────────────────────────────────────────

type Node =
  | { k: "id" }
  | { k: "rec" }
  | { k: "lit"; v: JqValue }
  | { k: "str"; parts: (string | Node)[]; fmt?: string }
  | { k: "fmt"; name: string }
  | { k: "field"; of: Node; name: Node }
  | { k: "index"; of: Node; idx: Node }
  | { k: "slice"; of: Node; from: Node | null; to: Node | null }
  | { k: "iter"; of: Node }
  | { k: "try"; body: Node; handler: Node | null }
  | { k: "arr"; body: Node | null }
  | { k: "obj"; entries: { key: Node; val: Node }[] }
  | { k: "neg"; e: Node }
  | { k: "pipe"; l: Node; r: Node }
  | { k: "comma"; l: Node; r: Node }
  | { k: "alt"; l: Node; r: Node }
  | { k: "and"; l: Node; r: Node }
  | { k: "or"; l: Node; r: Node }
  | { k: "bin"; op: string; l: Node; r: Node }
  | { k: "assign"; op: string; l: Node; r: Node }
  | { k: "as"; src: Node; name: string; body: Node }
  | { k: "reduce"; src: Node; name: string; init: Node; upd: Node }
  | { k: "if"; cond: Node; then: Node; else: Node | null }
  | { k: "call"; name: string; args: Node[] }
  | { k: "var"; name: string };

const ID: Node = { k: "id" };

class Parser {
  toks: Tok[];
  p = 0;
  constructor(toks: Tok[]) { this.toks = toks; }
  peek(): Tok { return this.toks[this.p]; }
  isOp(v: string) { const t = this.peek(); return t.t === "op" && t.v === v; }
  isKw(v: string) { const t = this.peek(); return t.t === "ident" && t.v === v; }
  next(): Tok { return this.toks[this.p++]; }
  unexpected(): never {
    const t = this.peek();
    // Bison (parse.error verbose) names a token by its symbol (IDENT, FIELD, BINDING, FORMAT, LITERAL),
    // a one-character token quoted ('|') and a multi-character alias bare (==, //, |=, end).
    const what = t.t === "eof" ? "end of file" : t.t === "op" ? (t.v.length === 1 ? `'${t.v}'` : t.v) : t.t === "ident" ? (KEYWORDS.has(t.v) && t.v !== "__loc__" ? t.v : "IDENT") : t.t === "num" ? "LITERAL" : t.t === "str" ? "QQSTRING_START" : t.t === "field" ? "FIELD" : t.t === "var" ? "BINDING" : "FORMAT";
    // At end of input flex runs no action, so the error location is still the last token's.
    const at = t.t === "eof" && this.p > 0 ? this.toks[this.p - 1].at : t.at;
    throw new CompileError(`syntax error, unexpected ${what}`, at);
  }
  expectOp(v: string) { if (!this.isOp(v)) this.unexpected(); this.p++; }
  expectKw(v: string) { if (!this.isKw(v)) this.unexpected(); this.p++; }

  program(): Node {
    const e = this.pipe();
    if (this.peek().t !== "eof") this.unexpected();
    return e;
  }

  pipe(): Node {
    if (this.isKw("def")) throw new CompileError("syntax error: def is not available on this workstation (write the expression inline)", this.peek().at);
    // Term as $x | body
    const save = this.p;
    if (!this.isKw("reduce") && !this.isKw("if") && !this.isKw("try") && !this.isOp("-")) {
      try {
        const term = this.postfix();
        if (this.isKw("as")) {
          this.p++;
          const v = this.next();
          if (v.t !== "var") { this.p--; this.unexpected(); }
          this.expectOp("|");
          return { k: "as", src: term, name: (v as { v: string }).v, body: this.pipe() };
        }
      } catch (e) { if (!(e instanceof CompileError)) throw e; }
      this.p = save;
    }
    const l = this.comma();
    if (this.isOp("|")) { this.p++; return { k: "pipe", l, r: this.pipe() }; }
    return l;
  }

  comma(): Node {
    let l = this.alt();
    while (this.isOp(",")) { this.p++; l = { k: "comma", l, r: this.alt() }; }
    return l;
  }

  alt(): Node {
    const l = this.assign();
    if (this.isOp("//")) { this.p++; return { k: "alt", l, r: this.alt() }; }
    return l;
  }

  assign(): Node {
    const l = this.or();
    for (const op of ["=", "|=", "+=", "-=", "*=", "/=", "%=", "//="]) {
      if (this.isOp(op)) { this.p++; return { k: "assign", op, l, r: this.alt() }; }
    }
    return l;
  }

  or(): Node {
    let l = this.and();
    while (this.isKw("or")) { this.p++; l = { k: "or", l, r: this.and() }; }
    return l;
  }

  and(): Node {
    let l = this.compare();
    while (this.isKw("and")) { this.p++; l = { k: "and", l, r: this.compare() }; }
    return l;
  }

  compare(): Node {
    const l = this.additive();
    for (const op of ["==", "!=", "<=", ">=", "<", ">"]) {
      if (this.isOp(op)) {
        this.p++;
        const r = this.additive();
        for (const o2 of ["==", "!=", "<=", ">=", "<", ">"]) if (this.isOp(o2)) this.unexpected();
        return { k: "bin", op, l, r };
      }
    }
    return l;
  }

  additive(): Node {
    let l = this.mul();
    for (;;) {
      if (this.isOp("+")) { this.p++; l = { k: "bin", op: "+", l, r: this.mul() }; continue; }
      if (this.isOp("-")) { this.p++; l = { k: "bin", op: "-", l, r: this.mul() }; continue; }
      return l;
    }
  }

  mul(): Node {
    let l = this.unary();
    for (;;) {
      const op = ["*", "/", "%"].find(o => this.isOp(o));
      if (!op) return l;
      this.p++;
      l = { k: "bin", op, l, r: this.unary() };
    }
  }

  unary(): Node {
    if (this.isOp("-")) { this.p++; return { k: "neg", e: this.unary() }; }
    return this.postfix();
  }

  /** Postfix chain: .a ."b" [i] [a:b] [] ? after any term. */
  postfix(): Node {
    let e = this.term();
    for (;;) {
      const t = this.peek();
      if (t.t === "field") { this.p++; e = { k: "field", of: e, name: { k: "lit", v: t.v } }; continue; }
      if (t.t === "op" && t.v === "." && this.toks[this.p + 1]?.t === "str") {
        this.p++;
        const s = this.next() as Extract<Tok, { t: "str" }>;
        e = { k: "field", of: e, name: { k: "str", parts: s.parts } };
        continue;
      }
      if (t.t === "op" && t.v === "." && this.toks[this.p + 1]?.t === "op" && (this.toks[this.p + 1] as { v: string }).v === "[") { this.p++; continue; }
      if (t.t === "op" && t.v === "[") { e = this.bracket(e); continue; }
      if (t.t === "op" && t.v === "?") { this.p++; e = { k: "try", body: e, handler: null }; continue; }
      return e;
    }
  }

  bracket(of: Node): Node {
    this.expectOp("[");
    if (this.isOp("]")) { this.p++; return { k: "iter", of }; }
    if (this.isOp(":")) { this.p++; const to = this.pipe(); this.expectOp("]"); return { k: "slice", of, from: null, to }; }
    const idx = this.pipe();
    if (this.isOp(":")) {
      this.p++;
      if (this.isOp("]")) { this.p++; return { k: "slice", of, from: idx, to: null }; }
      const to = this.pipe(); this.expectOp("]");
      return { k: "slice", of, from: idx, to };
    }
    this.expectOp("]");
    return { k: "index", of, idx };
  }

  term(): Node {
    const t = this.peek();
    if (t.t === "num") { this.p++; return { k: "lit", v: t.v }; }
    if (t.t === "str") { this.p++; return { k: "str", parts: t.parts }; }
    if (t.t === "format") {
      this.p++;
      const s = this.peek();
      if (s.t === "str") { this.p++; return { k: "str", parts: s.parts, fmt: t.v }; }
      return { k: "fmt", name: t.v };
    }
    if (t.t === "field") { this.p++; return { k: "field", of: ID, name: { k: "lit", v: t.v } }; }
    if (t.t === "var") { this.p++; return { k: "var", name: t.v }; }
    if (t.t === "op") {
      if (t.v === ".") {
        this.p++;
        const nx = this.peek();
        if (nx.t === "str") { this.p++; return { k: "field", of: ID, name: { k: "str", parts: nx.parts } }; }
        if (nx.t === "op" && nx.v === "[") return this.bracket(ID);
        return ID;
      }
      if (t.v === "..") { this.p++; return { k: "rec" }; }
      if (t.v === "(") { this.p++; const e = this.pipe(); this.expectOp(")"); return e; }
      if (t.v === "[") {
        this.p++;
        if (this.isOp("]")) { this.p++; return { k: "arr", body: null }; }
        const e = this.pipe(); this.expectOp("]");
        return { k: "arr", body: e };
      }
      if (t.v === "{") return this.object();
      this.unexpected();
    }
    if (t.t === "ident") {
      switch (t.v) {
        case "if": return this.ifExpr();
        case "try": {
          this.p++;
          const body = this.postfixOnly();
          if (this.isKw("catch")) { this.p++; return { k: "try", body, handler: this.postfixOnly() }; }
          return { k: "try", body, handler: null };
        }
        case "reduce": {
          this.p++;
          const src = this.postfix();
          this.expectKw("as");
          const v = this.next();
          if (v.t !== "var") { this.p--; this.unexpected(); }
          this.expectOp("(");
          const init = this.pipe(); this.expectOp(";");
          const upd = this.pipe(); this.expectOp(")");
          return { k: "reduce", src, name: (v as { v: string }).v, init, upd };
        }
        case "foreach": case "label": case "import": case "include":
          throw new CompileError(`syntax error: ${t.v} is not available on this workstation`, t.at);
        default:
          if (KEYWORDS.has(t.v)) this.unexpected();
      }
      this.p++;
      if (t.v === "true") return { k: "lit", v: true };
      if (t.v === "false") return { k: "lit", v: false };
      if (t.v === "null") return { k: "lit", v: null };
      const args: Node[] = [];
      if (this.isOp("(")) {
        this.p++;
        args.push(this.pipe());
        while (this.isOp(";")) { this.p++; args.push(this.pipe()); }
        this.expectOp(")");
      }
      return { k: "call", name: t.v, args };
    }
    return this.unexpected();
  }

  /** try's body and handler are post-terms in jq's grammar. */
  postfixOnly(): Node { return this.postfix(); }

  ifExpr(): Node {
    this.expectKw("if");
    return this.ifRest();
  }

  /** After "if" or "elif": COND then BODY (elif ... | else BODY)? end. An elif chain shares the outer end. */
  ifRest(): Node {
    const cond = this.pipe();
    this.expectKw("then");
    const then = this.pipe();
    if (this.isKw("elif")) { this.p++; return { k: "if", cond, then, else: this.ifRest() }; }
    let els: Node | null = null;
    if (this.isKw("else")) { this.p++; els = this.pipe(); }
    this.expectKw("end");
    return { k: "if", cond, then, else: els };
  }

  object(): Node {
    this.expectOp("{");
    const entries: { key: Node; val: Node }[] = [];
    if (this.isOp("}")) { this.p++; return { k: "obj", entries }; }
    for (;;) {
      const t = this.next();
      let key: Node, short: Node | null = null;
      if (t.t === "ident") { key = { k: "lit", v: t.v }; short = { k: "field", of: ID, name: key }; }
      else if (t.t === "var") { key = { k: "lit", v: t.v }; short = { k: "var", name: t.v }; }
      else if (t.t === "str") { key = { k: "str", parts: t.parts }; short = { k: "field", of: ID, name: key }; }
      else if (t.t === "num") { this.p--; this.unexpected(); }
      else if (t.t === "format") { key = { k: "fmt", name: t.v }; }
      else if (t.t === "op" && t.v === "(") { key = this.pipe(); this.expectOp(")"); }
      else { this.p--; this.unexpected(); }
      let val: Node;
      if (this.isOp(":")) { this.p++; val = this.objVal(); }
      else if (short) val = short;
      else this.unexpected();
      entries.push({ key: key!, val: val! });
      if (this.isOp(",")) { this.p++; continue; }
      this.expectOp("}");
      return { k: "obj", entries };
    }
  }

  /** ObjVal: ExpD ('|' ExpD)*, where ExpD is a postfix term or a negation. */
  objVal(): Node {
    let l = this.isOp("-") ? (this.p++, { k: "neg", e: this.postfix() } as Node) : this.postfix();
    while (this.isOp("|")) { this.p++; const r = this.isOp("-") ? (this.p++, { k: "neg", e: this.postfix() } as Node) : this.postfix(); l = { k: "pipe", l, r }; }
    return l;
  }
}

export function parseProgram(src: string): Node {
  return new Parser(lex(src)).program();
}

/** Where an undefined name sits in the program (the parse tree keeps no offsets): its first use. */
function compilePos(filter: string, msg: string): number {
  const m = /^(\$?)([A-Za-z_][A-Za-z0-9_:]*)(?:\/\d+)? is not defined/.exec(msg);
  if (!m) return 0;
  const at = filter.search(new RegExp(`(?<![A-Za-z0-9_.$])${m[1] ? "\\$" : ""}${m[2]}(?![A-Za-z0-9_])`));
  return at < 0 ? 0 : at;
}

// ─── Builtins table (name/arity) ─────────────────────────────────────────────

const BUILTIN_ARITY: Record<string, number[]> = {
  empty: [0], error: [0, 1], not: [0], length: [0], utf8bytelength: [0], keys: [0], keys_unsorted: [0], has: [1], in: [1],
  map: [1], map_values: [1], select: [1], recurse: [0, 1, 2], values: [0], nulls: [0], booleans: [0], numbers: [0], strings: [0],
  arrays: [0], objects: [0], iterables: [0], scalars: [0], add: [0], any: [0, 1, 2], all: [0, 1, 2], flatten: [0, 1], range: [1, 2, 3],
  floor: [0], ceil: [0], round: [0], sqrt: [0], fabs: [0], tostring: [0], tonumber: [0], type: [0], sort: [0], sort_by: [1],
  group_by: [1], unique: [0], unique_by: [1], min: [0], max: [0], min_by: [1], max_by: [1], reverse: [0], contains: [1], inside: [1],
  index: [1], rindex: [1], indices: [1], startswith: [1], endswith: [1], ltrimstr: [1], rtrimstr: [1], test: [1, 2], match: [1, 2],
  capture: [1, 2], scan: [1, 2], split: [1, 2], splits: [1, 2], sub: [2, 3], gsub: [2, 3], join: [1], ascii_downcase: [0],
  ascii_upcase: [0], explode: [0], implode: [0], tojson: [0], fromjson: [0], to_entries: [0], from_entries: [0], with_entries: [1],
  paths: [0, 1], leaf_paths: [0], path: [1], del: [1], delpaths: [1], getpath: [1], setpath: [2], first: [0, 1], last: [0, 1],
  nth: [1, 2], limit: [2], until: [2], isempty: [1], input: [0], inputs: [0], debug: [0, 1], input_filename: [0], walk: [1],
  transpose: [0], fromdateiso8601: [0], todateiso8601: [0], fromdate: [0], todate: [0], now: [0], strftime: [1], gmtime: [0],
  mktime: [0], env: [0], tostream: [0], halt: [0], halt_error: [0, 1], infinite: [0], nan: [0], isnan: [0], ascii: [0],
  getpath_or_null: [], splits_: [], abs: [0], toarray: [0], trim: [0], ltrim: [0], rtrim: [0],
};

function checkCalls(node: Node, vars: Set<string>): void {
  const walk = (n: Node, vs: Set<string>): void => {
    switch (n.k) {
      case "call": {
        const ar = BUILTIN_ARITY[n.name];
        if (!ar || !ar.includes(n.args.length)) throw new CompileError(`${n.name}/${n.args.length} is not defined`);
        n.args.forEach(a => walk(a, vs));
        return;
      }
      case "var":
        if (!vs.has(n.name) && n.name !== "ENV" && n.name !== "__prog_args") throw new CompileError(`$${n.name} is not defined`);
        return;
      case "as": walk(n.src, vs); walk(n.body, new Set([...vs, n.name])); return;
      case "reduce": walk(n.src, vs); walk(n.init, vs); walk(n.upd, new Set([...vs, n.name])); return;
      case "str": n.parts.forEach(p => { if (typeof p !== "string") walk(p, vs); }); return;
      case "fmt": return;
      default:
        for (const v of Object.values(n)) {
          if (v && typeof v === "object" && "k" in (v as object)) walk(v as Node, vs);
          if (Array.isArray(v)) for (const x of v) { if (x && typeof x === "object" && "key" in x) { walk(x.key, vs); walk(x.val, vs); } }
        }
    }
  };
  walk(node, vars);
}

// ─── Evaluation ──────────────────────────────────────────────────────────────

type Env = { vars: Map<string, JqValue>; rt: Runtime };

interface Runtime {
  inputs: () => JqValue | undefined;
  filename: () => string | null;
  now: number;
  stderr: string[];
}

function bindVar(env: Env, name: string, v: JqValue): Env {
  const vars = new Map(env.vars);
  vars.set(name, v);
  return { vars, rt: env.rt };
}


function format(name: string, v: JqValue): string {
  switch (name) {
    case "text": return tostr(v);
    case "json": return dump(v, null);
    case "html": return tostr(v).replace(/[<>&'"]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&#39;", "\"": "&quot;" }[c]!));
    case "uri": return [...new TextEncoder().encode(tostr(v))].map(b => /[A-Za-z0-9\-_.~]/.test(String.fromCharCode(b)) ? String.fromCharCode(b) : "%" + b.toString(16).toUpperCase().padStart(2, "0")).join("");
    case "base64": { const bytes = new TextEncoder().encode(tostr(v)); let s = ""; bytes.forEach(b => { s += String.fromCharCode(b); }); return btoa(s); }
    case "base64d": {
      const s = tostr(v).replace(/=+$/, "");
      let bin: string;
      try { bin = atob(s + "===".slice((s.length + 3) % 4)); } catch { return fail(`${errv(v)} is not valid base64 data`); }
      return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
    }
    case "csv": case "tsv": {
      if (!isArr(v)) return fail(`${errv(v)} cannot be ${name}-formatted, only array`);
      return v.map(x => {
        if (typeof x === "number") return numText(x);
        if (typeof x === "boolean") return x ? "true" : "false";
        if (x === null) return "";
        if (typeof x === "string") return name === "csv" ? `"${x.replace(/"/g, "\"\"")}"` : x.replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n").replace(/\r/g, "\\r");
        return fail(`${errv(x)} is not valid in a csv row`); // jq 1.7.1 says csv for @tsv too
      }).join(name === "csv" ? "," : "\t");
    }
    case "sh": {
      const one = (x: JqValue) => typeof x === "string" ? `'${x.replace(/'/g, "'\\''")}'` : isArr(x) || isObj(x) ? fail(`${errv(x)} can not be escaped for shell`) : tostr(x);
      return isArr(v) ? v.map(one).join(" ") : one(v);
    }
  }
  return fail(`${name} is not a valid format`);
}

function tostr(v: JqValue): string { return typeof v === "string" ? v : dump(v, null); }

function add(a: JqValue, b: JqValue): JqValue {
  if (a === null) return b;
  if (b === null) return a;
  if (typeof a === "number" && typeof b === "number") return a + b;
  if (typeof a === "string" && typeof b === "string") return a + b;
  if (isArr(a) && isArr(b)) return [...a, ...b];
  if (isObj(a) && isObj(b)) { const m = new Map(a); for (const [k, v] of b) m.set(k, v); return m; }
  return fail(`${errv(a)} and ${errv(b)} cannot be added`);
}

function deepMerge(a: JqObj, b: JqObj): JqObj {
  const m = new Map(a);
  for (const [k, v] of b) { const old = m.get(k); m.set(k, old !== undefined && isObj(old) && isObj(v) ? deepMerge(old, v) : v); }
  return m;
}

function binop(op: string, a: JqValue, b: JqValue): JqValue {
  switch (op) {
    case "+": return add(a, b);
    case "-":
      if (typeof a === "number" && typeof b === "number") return a - b;
      if (isArr(a) && isArr(b)) return a.filter(x => !b.some(y => eq(x, y)));
      return fail(`${errv(a)} and ${errv(b)} cannot be subtracted`);
    case "*":
      if (typeof a === "number" && typeof b === "number") return a * b;
      if (typeof a === "string" && typeof b === "number") return b <= 0 ? null : a.repeat(Math.max(1, Math.round(b)));
      if (typeof b === "string" && typeof a === "number") return a <= 0 ? null : b.repeat(Math.max(1, Math.round(a)));
      if (isObj(a) && isObj(b)) return deepMerge(a, b);
      return fail(`${errv(a)} and ${errv(b)} cannot be multiplied`);
    case "/":
      if (typeof a === "number" && typeof b === "number") { if (b === 0) fail(`${errv(a)} and ${errv(b)} cannot be divided because the divisor is zero`); return a / b; }
      if (typeof a === "string" && typeof b === "string") return splitStr(a, b);
      return fail(`${errv(a)} and ${errv(b)} cannot be divided`);
    case "%":
      if (typeof a === "number" && typeof b === "number") { const bi = Math.trunc(b); if (bi === 0) fail(`${errv(a)} and ${errv(b)} cannot be divided because the divisor is zero`); return Math.trunc(a) % bi; }
      return fail(`${errv(a)} and ${errv(b)} cannot be divided`);
    case "==": return eq(a, b);
    case "!=": return !eq(a, b);
    case "<": return cmp(a, b) < 0;
    case "<=": return cmp(a, b) <= 0;
    case ">": return cmp(a, b) > 0;
    case ">=": return cmp(a, b) >= 0;
  }
  return fail(`unknown operator ${op}`);
}

function splitStr(a: string, sep: string): JqValue[] {
  if (a === "") return [];
  if (sep === "") return [...a];
  return a.split(sep);
}

/** jv_get (jq 1.7.1): a key shorter than 30 bytes is named, a longer one only by its kind. */
const idxMsg = (v: JqValue, k: string) => new TextEncoder().encode(k).length < 30 ? `Cannot index ${typeOf(v)} with string "${k}"` : `Cannot index ${typeOf(v)} with string`;

function indexValue(v: JqValue, k: JqValue): JqValue {
  if (typeof k === "string") {
    if (v === null) return null;
    if (isObj(v)) return v.has(k) ? v.get(k)! : null;
    return fail(idxMsg(v, k));
  }
  if (typeof k === "number") {
    if (v === null) return null;
    if (isArr(v)) { const i = Math.floor(k); const j = i < 0 ? v.length + i : i; return j >= 0 && j < v.length ? v[j] : null; }
    return fail(`Cannot index ${typeOf(v)} with number`);
  }
  if (isObj(k) && (isArr(v) || v === null)) {
    const s = k.get("start"), e = k.get("end");
    return sliceValue(v, s ?? null, e ?? null);
  }
  if (isArr(k) && isArr(v)) return indicesOf(v, k);
  if (v === null && (k === null)) return null;
  return fail(`Cannot index ${typeOf(v)} with ${typeOf(k)}`);
}

function sliceValue(v: JqValue, from: JqValue, to: JqValue): JqValue {
  if (v === null) return null;
  if (typeof v !== "string" && !isArr(v)) return fail(`Cannot index ${typeOf(v)} with object`);
  if ((from !== null && typeof from !== "number") || (to !== null && typeof to !== "number")) return fail("Start and end indices of an array slice must be numbers");
  const arr = typeof v === "string" ? [...v] : v;
  const len = arr.length;
  const clamp = (x: number) => Math.max(0, Math.min(len, x < 0 ? len + x : x));
  const s = from === null ? 0 : clamp(Math.floor(from as number));
  const e = to === null ? len : clamp(Math.ceil(to as number));
  const out = arr.slice(s, Math.max(s, e));
  return typeof v === "string" ? (out as string[]).join("") : out as JqValue[];
}

function indicesOf(v: JqValue, k: JqValue): JqValue {
  if (v === null) return null;
  if (typeof v === "string" && typeof k === "string") {
    if (!k) return null;
    const out: number[] = [];
    for (let i = v.indexOf(k); i >= 0; i = v.indexOf(k, i + 1)) out.push(i);
    return out;
  }
  if (isArr(v)) {
    const needle = isArr(k) ? k : [k];
    if (!needle.length) return null;
    const out: number[] = [];
    for (let i = 0; i + needle.length <= v.length; i++) if (needle.every((x, j) => eq(v[i + j], x))) out.push(i);
    return out;
  }
  return fail(`Cannot determine indices in ${errv(v)}`);
}

function iterate(v: JqValue): JqValue[] {
  if (isArr(v)) return v;
  if (isObj(v)) return [...v.values()];
  return fail(`Cannot iterate over ${errv(v)}`);
}

function lengthOf(v: JqValue): number {
  if (v === null) return 0;
  if (typeof v === "boolean") return fail(`${errv(v)} has no length`);
  if (typeof v === "number") return Math.abs(v);
  if (typeof v === "string") return [...v].length;
  if (isArr(v)) return v.length;
  return v.size;
}

function keysOf(v: JqValue, sorted: boolean): JqValue[] {
  if (isObj(v)) { const k = [...v.keys()]; return sorted ? k.sort(cmpStr) : k; }
  if (isArr(v)) return v.map((_x, i) => i);
  return fail(`${errv(v)} has no keys`);
}

function containsV(a: JqValue, b: JqValue): boolean {
  if (typeOf(a) !== typeOf(b) && !(typeof a === "boolean" && typeof b === "boolean")) return fail(`${errv(a)} and ${errv(b)} cannot have their containment checked`);
  if (isObj(a) && isObj(b)) return [...b.entries()].every(([k, v]) => a.has(k) && containsV(a.get(k)!, v));
  if (isArr(a) && isArr(b)) return b.every(y => a.some(x => typeOf(x) === typeOf(y) && containsV(x, y)));
  if (typeof a === "string" && typeof b === "string") return a.includes(b);
  return eq(a, b);
}

function needStr(v: JqValue, what: string): string {
  if (typeof v !== "string") fail(`${errv(v)} ${what}`);
  return v as string;
}

function toRegex(re: JqValue, flags: JqValue): { rx: RegExp; global: boolean } {
  if (typeof re !== "string") return fail(`${errv(re)} cannot be matched, as it is not a string`);
  let f = typeof flags === "string" ? flags : "";
  if (flags !== null && typeof flags !== "string") fail(`${errv(flags)} is not a string`);
  const global = f.includes("g");
  let src = re;
  if (f.includes("x")) src = src.replace(/\\#/g, "\u0000").replace(/\s+|#.*$/gm, "").replace(/\u0000/g, "\\#");
  let js = "u";
  if (f.includes("i")) js += "i";
  if (f.includes("s")) js += "s";
  f = js;
  try { return { rx: new RegExp(src, f + "g"), global }; }
  catch (e) { return fail(`${re} (at offset 0) is not a valid regex: ${(e as Error).message}`); }
}

function matchAll(s: JqValue, re: JqValue, flags: JqValue, forceGlobal = false): JqObj[] {
  if (typeof s !== "string") return fail(`${errv(s)} cannot be matched, as it is not a string`);
  const { rx, global } = toRegex(re, flags);
  const out: JqObj[] = [];
  const names: string[] = [];
  const nameRe = /\(\?<([A-Za-z_][A-Za-z0-9_]*)>/g;
  for (let m = nameRe.exec(re as string); m; m = nameRe.exec(re as string)) names.push(m[1]);
  const cpOffset = (u16: number) => [...s.slice(0, u16)].length;
  for (let m = rx.exec(s); m; m = rx.exec(s)) {
    const caps: JqValue[] = [];
    for (let g = 1; g < m.length; g++) {
      const name = names.length ? Object.entries(m.groups ?? {}).find(([, v]) => v === m![g])?.[0] ?? null : null;
      caps.push(new Map<string, JqValue>([["offset", m[g] === undefined ? -1 : cpOffset(s.indexOf(m[g], m.index))], ["length", m[g] === undefined ? 0 : [...m[g]].length], ["string", m[g] ?? null], ["name", name]]));
    }
    out.push(new Map<string, JqValue>([["offset", cpOffset(m.index)], ["length", [...m[0]].length], ["string", m[0]], ["captures", caps]]));
    if (!global && !forceGlobal) break;
    if (m[0] === "") rx.lastIndex++;
  }
  return out;
}

function captureObj(m: JqObj): JqObj {
  const o: JqObj = new Map();
  for (const c of m.get("captures") as JqObj[]) { const name = c.get("name"); if (typeof name === "string") o.set(name, c.get("string")!); }
  return o;
}

// Paths (for path(), paths, del, |= and =) -------------------------------------

type Path = JqValue[];

function getPath(v: JqValue, p: Path): JqValue {
  let cur = v;
  for (const k of p) { if (cur === null) return null; cur = isObj(k) ? sliceValue(cur, k.get("start") ?? null, k.get("end") ?? null) : indexValue(cur, k); }
  return cur;
}

function setPath(v: JqValue, p: Path, nv: JqValue): JqValue {
  if (!p.length) return nv;
  const [k, ...rest] = p;
  if (typeof k === "string") {
    if (v !== null && !isObj(v)) return fail(idxMsg(v, k));
    const m = new Map(v === null ? [] : v);
    m.set(k, setPath(m.get(k) ?? null, rest, nv));
    return m;
  }
  if (typeof k === "number") {
    if (v !== null && !isArr(v)) return fail(`Cannot index ${typeOf(v)} with number`);
    const a = v === null ? [] : [...v];
    const i = k < 0 ? a.length + k : k;
    if (i < 0) return fail("Out of bounds negative array index");
    while (a.length <= i) a.push(null);
    a[i] = setPath(a[i], rest, nv);
    return a;
  }
  return fail(`Cannot update field at object index of ${typeOf(v)}`);
}

function delPaths(v: JqValue, paths: Path[]): JqValue {
  const sorted = [...paths].sort((a, b) => cmp(b, a));
  let out = v;
  for (const p of sorted) out = delPath(out, p);
  return out;
}

function delPath(v: JqValue, p: Path): JqValue {
  if (!p.length) return null;
  if (v === null) return null;
  const [k, ...rest] = p;
  if (rest.length) {
    const child = indexValue(v, k);
    if (child === null) return v;
    return setPath(v, [k], delPath(child, rest));
  }
  if (typeof k === "string") { if (!isObj(v)) return fail(`Cannot delete field at object index of ${typeOf(v)}`); const m = new Map(v); m.delete(k); return m; }
  if (typeof k === "number") { if (!isArr(v)) return fail(`Cannot delete field at index of ${typeOf(v)}`); const i = k < 0 ? v.length + k : k; return v.filter((_x, j) => j !== i); }
  return fail("Cannot delete this path");
}

function allPaths(v: JqValue, prefix: Path, out: Path[]): void {
  if (isArr(v)) v.forEach((x, i) => { out.push([...prefix, i]); allPaths(x, [...prefix, i], out); });
  else if (isObj(v)) for (const [k, x] of v) { out.push([...prefix, k]); allPaths(x, [...prefix, k], out); }
}

/** The paths a path expression designates in `input` (each paired with its value). */
function evalPaths(n: Node, input: JqValue, env: Env, base: Path = []): { p: Path; v: JqValue }[] {
  switch (n.k) {
    case "id": return [{ p: base, v: input }];
    case "rec": { const out: Path[] = [[]]; allPaths(input, [], out); return out.map(p => ({ p: [...base, ...p], v: getPath(input, p) })); }
    case "field": case "index": {
      const keyNode = n.k === "field" ? n.name : n.idx;
      return evalPaths(n.of, input, env, base).flatMap(({ p, v }) => evalNode(keyNode, input, env).map(k => ({ p: [...p, k], v: indexValue(v, k) })));
    }
    case "slice":
      return evalPaths(n.of, input, env, base).flatMap(({ p, v }) => {
        const from = n.from ? evalNode(n.from, input, env)[0] : null, to = n.to ? evalNode(n.to, input, env)[0] : null;
        return [{ p: [...p, new Map<string, JqValue>([["start", from], ["end", to]])], v: sliceValue(v, from, to) }];
      });
    case "iter":
      return evalPaths(n.of, input, env, base).flatMap(({ p, v }) => {
        if (v === null) return [];
        if (isArr(v)) return v.map((x, i) => ({ p: [...p, i], v: x }));
        if (isObj(v)) return [...v.entries()].map(([k, x]) => ({ p: [...p, k], v: x }));
        return fail(`Cannot iterate over ${errv(v)}`);
      });
    case "pipe": return evalPaths(n.l, input, env, base).flatMap(({ p, v }) => evalPaths(n.r, v, env, p));
    case "comma": return [...evalPaths(n.l, input, env, base), ...evalPaths(n.r, input, env, base)];
    case "try": try { return evalPaths(n.body, input, env, base); } catch (e) { if (e instanceof JqError) return []; throw e; }
    case "if": {
      return evalNode(n.cond, input, env).flatMap(c => truthy(c) ? evalPaths(n.then, input, env, base) : n.else ? evalPaths(n.else, input, env, base) : [{ p: base, v: input }]);
    }
    case "alt": {
      const l = (() => { try { return evalPaths(n.l, input, env, base).filter(x => truthy(x.v)); } catch (e) { if (e instanceof JqError) return []; throw e; } })();
      return l.length ? l : evalPaths(n.r, input, env, base);
    }
    case "as": return evalNode(n.src, input, env).flatMap(v => evalPaths(n.body, input, bindVar(env, n.name, v), base));
    case "call":
      if (n.name === "select") return evalNode(n.args[0], input, env).some(truthy) ? [{ p: base, v: input }] : [];
      if (n.name === "empty") return [];
      if (n.name === "recurse" && n.args.length === 0) return evalPaths({ k: "rec" }, input, env, base);
      if (n.name === "first" && n.args.length === 1) return evalPaths(n.args[0], input, env, base).slice(0, 1);
      if (n.name === "last" && n.args.length === 1) return evalPaths(n.args[0], input, env, base).slice(-1);
      if (n.name === "getpath") return evalNode(n.args[0], input, env).map(p => { if (!isArr(p)) fail("Path must be specified as an array"); return { p: [...base, ...(p as JqValue[])], v: getPath(input, p as JqValue[]) }; });
      if (n.name === "paths") { const out: Path[] = []; allPaths(input, [], out); return out.map(p => ({ p: [...base, ...p], v: getPath(input, p) })); }
      break;
    case "lit": if (n.v === null) return [{ p: base, v: null }]; break;
  }
  return fail(`Invalid path expression with result ${(() => { try { const r = evalNode(n, input, env)[0]; return errv(r ?? null).replace(/^\w+ \((.*)\)$/, "$1"); } catch { return "null"; } })()}`);
}

function evalNode(n: Node, input: JqValue, env: Env): JqValue[] {
  switch (n.k) {
    case "id": return [input];
    case "rec": { const out: JqValue[] = []; const go = (v: JqValue) => { out.push(v); if (isArr(v)) v.forEach(go); else if (isObj(v)) for (const x of v.values()) go(x); }; go(input); return out; }
    case "lit": return [n.v];
    case "str": {
      let acc: string[] = [""];
      for (const part of n.parts) {
        if (typeof part === "string") { acc = acc.map(s => s + part); continue; }
        const vals = evalNode(part, input, env).map(v => n.fmt ? format(n.fmt, v) : tostr(v));
        acc = vals.flatMap(v => acc.map(s => s + v));
      }
      return acc;
    }
    case "fmt": return [format(n.name, input)];
    case "field": case "index": {
      const keyNode = n.k === "field" ? n.name : n.idx;
      return evalNode(n.of, input, env).flatMap(v => evalNode(keyNode, input, env).map(k => indexValue(v, k)));
    }
    case "slice":
      return evalNode(n.of, input, env).flatMap(v => {
        const tos = n.to ? evalNode(n.to, input, env) : [null];
        const froms = n.from ? evalNode(n.from, input, env) : [null];
        return tos.flatMap(to => froms.map(from => sliceValue(v, from, to)));
      });
    case "iter": return evalNode(n.of, input, env).flatMap(iterate);
    case "try": {
      const out: JqValue[] = [];
      try { for (const v of evalNode(n.body, input, env)) out.push(v); }
      catch (e) {
        if (!(e instanceof JqError)) throw e;
        if (n.handler) return [...out, ...evalNode(n.handler, e.value, env)];
      }
      return out;
    }
    case "arr": return [n.body ? evalNode(n.body, input, env) : []];
    case "obj": {
      let objs: JqObj[] = [new Map()];
      for (const { key, val } of n.entries) {
        const keys = evalNode(key, input, env);
        const vals = evalNode(val, input, env);
        const next: JqObj[] = [];
        for (const o of objs) for (const k of keys) {
          if (typeof k !== "string") fail(`Object keys must be strings`);
          for (const v of vals) { const m = new Map(o); m.set(k as string, v); next.push(m); }
        }
        objs = next;
      }
      return objs;
    }
    case "neg": return evalNode(n.e, input, env).map(v => typeof v === "number" ? -v : fail(`${errv(v)} cannot be negated`));
    case "pipe": return evalNode(n.l, input, env).flatMap(v => evalNode(n.r, v, env));
    case "comma": return [...evalNode(n.l, input, env), ...evalNode(n.r, input, env)];
    case "alt": {
      let l: JqValue[] = [];
      try { l = evalNode(n.l, input, env).filter(truthy); } catch (e) { if (!(e instanceof JqError)) throw e; }
      return l.length ? l : evalNode(n.r, input, env);
    }
    case "and": return evalNode(n.l, input, env).flatMap(a => truthy(a) ? evalNode(n.r, input, env).map(truthy) : [false]);
    case "or": return evalNode(n.l, input, env).flatMap(a => truthy(a) ? [true] : evalNode(n.r, input, env).map(truthy));
    case "bin": {
      const rs = evalNode(n.r, input, env);
      return rs.flatMap(r => evalNode(n.l, input, env).map(l => binop(n.op, l, r)));
    }
    case "assign": {
      if (n.op === "|=") {
        let out = input;
        for (const { p } of evalPaths(n.l, input, env)) { const nv = evalNode(n.r, getPath(out, p), env); out = nv.length ? setPath(out, p, nv[0]) : delPaths(out, [p]); }
        return [out];
      }
      return evalNode(n.r, input, env).map(rv => {
        let out = input;
        for (const { p } of evalPaths(n.l, input, env)) {
          if (n.op === "=") out = setPath(out, p, rv);
          else if (n.op === "//=") { const cur = getPath(out, p); out = setPath(out, p, truthy(cur) ? cur : rv); }
          else out = setPath(out, p, binop(n.op[0], getPath(out, p), rv));
        }
        return out;
      });
    }
    case "as": return evalNode(n.src, input, env).flatMap(v => evalNode(n.body, input, bindVar(env, n.name, v)));
    case "reduce": {
      return evalNode(n.init, input, env).map(init => {
        let acc = init;
        for (const v of evalNode(n.src, input, env)) { const r = evalNode(n.upd, acc, bindVar(env, n.name, v)); acc = r.length ? r[r.length - 1] : null; }
        return acc;
      });
    }
    case "if": return evalNode(n.cond, input, env).flatMap(c => truthy(c) ? evalNode(n.then, input, env) : n.else ? evalNode(n.else, input, env) : [input]);
    case "var": {
      if (n.name === "ENV") return [new Map()];
      if (n.name === "__prog_args") return [[]];
      return [env.vars.get(n.name) ?? null];
    }
    case "call": return callBuiltin(n.name, n.args, input, env);
  }
}

const strFn = (input: JqValue, name: string): string => typeof input === "string" ? input : fail(`${errv(input)} cannot be ${name}`);

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const p2 = (x: number) => String(x).padStart(2, "0");

function brokenDown(t: number): JqValue[] {
  const d = new Date(t * 1000);
  const start = Date.UTC(d.getUTCFullYear(), 0, 1);
  return [d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds() + (t % 1), d.getUTCDay(), Math.floor((d.getTime() - start) / 86400000)];
}

function toTime(v: JqValue, fn: string): number {
  if (typeof v === "number") return v;
  if (isArr(v) && v.length >= 6 && v.every(x => typeof x === "number")) { const a = v as number[]; return Date.UTC(a[0], a[1], a[2], a[3], a[4], Math.floor(a[5])) / 1000; }
  return fail(`${fn} requires parsed datetime inputs`);
}

function strftime(t: number, fmt: string): string {
  const d = new Date(Math.floor(t) * 1000);
  const doy = Math.floor((d.getTime() - Date.UTC(d.getUTCFullYear(), 0, 1)) / 86400000) + 1;
  return fmt.replace(/%([a-zA-Z%])/g, (_m, c: string) => {
    switch (c) {
      case "Y": return String(d.getUTCFullYear());
      case "m": return p2(d.getUTCMonth() + 1);
      case "d": return p2(d.getUTCDate());
      case "e": return String(d.getUTCDate()).padStart(2, " ");
      case "H": return p2(d.getUTCHours());
      case "M": return p2(d.getUTCMinutes());
      case "S": return p2(d.getUTCSeconds());
      case "Z": return "UTC";
      case "z": return "+0000";
      case "a": return DAYS[d.getUTCDay()];
      case "A": return ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"][d.getUTCDay()];
      case "b": case "h": return MONTHS[d.getUTCMonth()];
      case "j": return String(doy).padStart(3, "0");
      case "s": return String(Math.floor(t));
      case "T": return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`;
      case "F": return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}`;
      case "c": return `${DAYS[d.getUTCDay()]} ${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} ${d.getUTCFullYear()}`;
      case "%": return "%";
      default: return "%" + c;
    }
  });
}

function callBuiltin(name: string, args: Node[], input: JqValue, env: Env): JqValue[] {
  const a0 = () => evalNode(args[0], input, env);
  const a1 = () => evalNode(args[1], input, env);
  const one = (f: (v: JqValue) => JqValue) => a0().map(f);
  switch (name) {
    case "empty": return [];
    case "error": return args.length ? a0().map(v => { throw new JqError(v); }) : fail(dump(input, null)) as never;
    case "not": return [!truthy(input)];
    case "length": return [lengthOf(input)];
    case "utf8bytelength": return [new TextEncoder().encode(needStr(input, "only strings have UTF-8 byte length")).length];
    case "keys": return [keysOf(input, true)];
    case "keys_unsorted": return [keysOf(input, false)];
    case "has": return one(k => {
      if (isObj(input)) return typeof k === "string" ? input.has(k) : fail(`Cannot check whether object has a key of type ${typeOf(k)}`);
      if (isArr(input)) return typeof k === "number" ? k >= 0 && k < input.length : fail(`Cannot check whether array has a key of type ${typeOf(k)}`);
      return fail(`Cannot check whether ${typeOf(input)} has a ${typeOf(k)} key`);
    });
    case "in": return one(o => callBuiltin("has", [{ k: "lit", v: input }], o, env)[0]);
    case "map": return [iterate(input).flatMap(v => evalNode(args[0], v, env))];
    case "map_values": {
      if (isArr(input)) return [input.flatMap(v => evalNode(args[0], v, env).slice(0, 1))];
      if (isObj(input)) { const m: JqObj = new Map(); for (const [k, v] of input) { const r = evalNode(args[0], v, env); if (r.length) m.set(k, r[0]); } return [m]; }
      return fail(`Cannot iterate over ${errv(input)}`);
    }
    case "select": return a0().filter(truthy).map(() => input);
    case "recurse": {
      if (!args.length) return evalNode({ k: "rec" }, input, env);
      const out: JqValue[] = [];
      const go = (v: JqValue, depth: number) => {
        if (args.length === 2 && !evalNode(args[1], v, env).some(truthy)) return;
        out.push(v);
        if (depth > 10000) fail("recursion too deep");
        let next: JqValue[] = [];
        try { next = evalNode(args[0], v, env); } catch (e) { if (!(e instanceof JqError)) throw e; }
        for (const x of next) go(x, depth + 1);
      };
      go(input, 0);
      return out;
    }
    case "values": return truthy(input) || input === false ? (input === null ? [] : [input]) : [];
    case "nulls": return input === null ? [input] : [];
    case "booleans": return typeof input === "boolean" ? [input] : [];
    case "numbers": return typeof input === "number" ? [input] : [];
    case "strings": return typeof input === "string" ? [input] : [];
    case "arrays": return isArr(input) ? [input] : [];
    case "objects": return isObj(input) ? [input] : [];
    case "iterables": return isArr(input) || isObj(input) ? [input] : [];
    case "scalars": return !isArr(input) && !isObj(input) ? [input] : [];
    case "add": { const items = iterate(input); return [items.reduce((acc: JqValue, v) => add(acc, v), null)]; }
    case "any": case "all": {
      const isAny = name === "any";
      if (args.length === 0) { const items = iterate(input); return [isAny ? items.some(truthy) : items.every(truthy)]; }
      if (args.length === 1) { const items = iterate(input); return [isAny ? items.some(v => evalNode(args[0], v, env).some(truthy)) : items.every(v => evalNode(args[0], v, env).every(truthy))]; }
      const gen = a0();
      return [isAny ? gen.some(v => evalNode(args[1], v, env).some(truthy)) : gen.every(v => evalNode(args[1], v, env).every(truthy))];
    }
    case "flatten": {
      const depths = args.length ? a0() : [1e9];
      return depths.map(d => {
        if (typeof d !== "number" || d < 0) fail("flatten depth must not be negative");
        if (!isArr(input)) fail(`Cannot iterate over ${errv(input)}`);
        const flat = (arr: JqValue[], depth: number): JqValue[] => arr.flatMap(x => isArr(x) && depth > 0 ? flat(x, depth - 1) : [x]);
        return flat(input as JqValue[], d as number);
      });
    }
    case "range": {
      const nums = args.map(a => evalNode(a, input, env));
      const out: JqValue[] = [];
      const run = (from: number, upto: number, by: number) => {
        if (by > 0) for (let x = from; x < upto && out.length < 1e6; x += by) out.push(x);
        else if (by < 0) for (let x = from; x > upto && out.length < 1e6; x += by) out.push(x);
      };
      if (args.length === 1) for (const u of nums[0]) run(0, u as number, 1);
      else if (args.length === 2) for (const f of nums[0]) for (const u of nums[1]) run(f as number, u as number, 1);
      else for (const f of nums[0]) for (const u of nums[1]) for (const b of nums[2]) run(f as number, u as number, b as number);
      return out;
    }
    case "floor": case "ceil": case "round": case "sqrt": case "fabs": case "abs": {
      if (typeof input !== "number") return fail(`${errv(input)} number required`);
      const f = { floor: Math.floor, ceil: Math.ceil, round: Math.round, sqrt: Math.sqrt, fabs: Math.abs, abs: Math.abs }[name]!;
      return [f(input)];
    }
    case "tostring": return [tostr(input)];
    case "tonumber": {
      if (typeof input === "number") return [input];
      if (typeof input === "string") {
        const r = parseOne(input);
        if ("error" in r) return fail(`${r.error} (while parsing '${input}')`);
        if (typeof r.v === "number") return [r.v];
      }
      return fail(`${errv(input)} cannot be parsed as a number`);
    }
    case "type": return [typeOf(input)];
    case "sort": if (!isArr(input)) return fail(`${errv(input)} cannot be sorted, as it is not an array`); return [sortStable(input, v => v)];
    case "sort_by": case "group_by": case "unique_by": case "min_by": case "max_by": {
      if (!isArr(input)) return fail(`Cannot index ${typeOf(input)} with number`);
      const keyed = input.map(v => ({ v, k: evalNode(args[0], v, env) as JqValue }));
      const sorted = sortStable(keyed, x => x.k);
      if (name === "sort_by") return [sorted.map(x => x.v)];
      if (name === "min_by") return [sorted.length ? sorted[0].v : null];
      if (name === "max_by") {
        if (!sorted.length) return [null];
        // jq returns the last of the maximal elements
        return [sorted[sorted.length - 1].v];
      }
      const groups: { k: JqValue; vs: JqValue[] }[] = [];
      for (const x of sorted) { const g = groups[groups.length - 1]; if (g && eq(g.k, x.k)) g.vs.push(x.v); else groups.push({ k: x.k, vs: [x.v] }); }
      return name === "group_by" ? [groups.map(g => g.vs)] : [groups.map(g => g.vs[0])];
    }
    case "unique": {
      if (!isArr(input)) return fail(`${errv(input)} cannot be sorted, as it is not an array`);
      const s = sortStable(input, v => v);
      return [s.filter((v, i) => i === 0 || !eq(v, s[i - 1]))];
    }
    case "min": case "max": {
      if (!isArr(input)) return fail(`${errv(input)} cannot be sorted, as it is not an array`);
      if (!input.length) return [null];
      const s = sortStable(input, v => v);
      return [name === "min" ? s[0] : s[s.length - 1]];
    }
    case "reverse":
      if (typeof input === "string") return [[...input].reverse().join("")];
      if (input === null) return [[]];
      if (!isArr(input)) return fail(`Cannot reverse ${errv(input)}`);
      return [[...input].reverse()];
    case "contains": return one(b => containsV(input, b));
    case "inside": return one(b => containsV(b, input));
    case "indices": return one(k => indicesOf(input, k));
    case "index": case "rindex": return one(k => {
      const r = indicesOf(input, k);
      if (!isArr(r) || !r.length) return null;
      return name === "index" ? r[0] : r[r.length - 1];
    });
    case "startswith": case "endswith": return one(b => {
      if (typeof input !== "string" || typeof b !== "string") return fail(`${name}() requires string inputs`);
      return name === "startswith" ? input.startsWith(b) : input.endsWith(b);
    });
    case "ltrimstr": return one(b => typeof input === "string" && typeof b === "string" && input.startsWith(b) ? input.slice(b.length) : input);
    case "rtrimstr": return one(b => typeof input === "string" && typeof b === "string" && b.length && input.endsWith(b) ? input.slice(0, input.length - b.length) : input);
    case "trim": case "ltrim": case "rtrim": {
      const s = typeof input === "string" ? input : fail(`${errv(input)} cannot be trimmed`);
      return [name === "trim" ? s.trim() : name === "ltrim" ? s.trimStart() : s.trimEnd()];
    }
    case "test": return a0().flatMap(re => (args.length > 1 ? a1() : [null]).map(fl => matchAll(input, re, fl).length > 0));
    case "match": return a0().flatMap(re => (args.length > 1 ? a1() : [null]).flatMap(fl => matchAll(input, re, fl)));
    case "capture": return a0().flatMap(re => (args.length > 1 ? a1() : [null]).flatMap(fl => matchAll(input, re, fl).map(captureObj)));
    case "scan": return a0().flatMap(re => (args.length > 1 ? a1() : [null]).flatMap(fl => matchAll(input, re, fl, true).map(m => {
      const caps = m.get("captures") as JqObj[];
      return caps.length ? caps.map(c => c.get("string")!) : m.get("string")!;
    })));
    case "split": {
      if (args.length === 1) return one(sep => {
        if (typeof input !== "string" || typeof sep !== "string") return fail("split input and separator must be strings");
        return splitStr(input, sep);
      });
      return a0().flatMap(re => a1().map(fl => {
        const s = typeof input === "string" ? input : fail(`${errv(input)} cannot be matched, as it is not a string`);
        const ms = matchAll(s, re, fl, true);
        const out: JqValue[] = [];
        let prev = 0;
        const cps = [...s];
        for (const m of ms) { const off = m.get("offset") as number; out.push(cps.slice(prev, off).join("")); prev = off + (m.get("length") as number); }
        out.push(cps.slice(prev).join(""));
        return out;
      }));
    }
    case "splits": return callBuiltin("split", args.length === 1 ? [args[0], { k: "lit", v: null }] : args, input, env).flatMap(v => v as JqValue[]);
    case "sub": case "gsub": {
      const s = typeof input === "string" ? input : fail(`${errv(input)} cannot be matched, as it is not a string`);
      const flagsList = args.length > 2 ? evalNode(args[2], input, env) : [null];
      return a0().flatMap(re => flagsList.flatMap(fl => {
        const flStr = (typeof fl === "string" ? fl : "") + (name === "gsub" ? "g" : "");
        const ms = matchAll(s, re, flStr);
        const cps = [...s];
        let results: string[] = [""];
        let prev = 0;
        for (const m of ms) {
          const off = m.get("offset") as number;
          const reps = evalNode(args[1], captureObj(m), env).map(r => typeof r === "string" ? r : fail(`${errv(r)} cannot be added to a string`));
          const before = cps.slice(prev, off).join("");
          results = reps.flatMap(r => results.map(acc => acc + before + r));
          prev = off + (m.get("length") as number);
        }
        return results.map(acc => acc + cps.slice(prev).join(""));
      }));
    }
    case "join": return one(sep => {
      if (!isArr(input)) return fail(`Cannot iterate over ${errv(input)}`);
      if (typeof sep !== "string") return fail(`${errv(sep)} is not a string`);
      return input.map(x => x === null ? "" : typeof x === "string" ? x : typeof x === "number" || typeof x === "boolean" ? tostr(x) : fail(`Cannot join with ${typeOf(x)}`)).join(sep);
    });
    case "ascii_downcase": return [strFn(input, "lowercased").replace(/[A-Z]/g, c => c.toLowerCase())];
    case "ascii_upcase": return [strFn(input, "uppercased").replace(/[a-z]/g, c => c.toUpperCase())];
    case "explode": return [[...strFn(input, "exploded")].map(c => c.codePointAt(0)!)];
    case "implode": if (!isArr(input)) return fail("Implode input must be an array"); return [String.fromCodePoint(...(input as number[]))];
    case "ascii": return typeof input === "number" ? [String.fromCharCode(input)] : fail("ascii requires a number");
    case "tojson": return [dump(input, null)];
    case "fromjson": {
      const s = strFn(input, "parsed as JSON");
      const r = parseOne(s);
      if ("error" in r) return fail(`${r.error} (while parsing '${s}')`);
      return [r.v];
    }
    case "to_entries": {
      if (!isObj(input)) { if (isArr(input)) return [input.map((v, i) => new Map<string, JqValue>([["key", i], ["value", v]]))]; return fail(`${errv(input)} has no keys`); }
      return [[...input.entries()].map(([k, v]) => new Map<string, JqValue>([["key", k], ["value", v]]))];
    }
    case "from_entries": {
      const m: JqObj = new Map();
      for (const e of iterate(input)) {
        if (!isObj(e)) fail(idxMsg(e, "k"));
        const o = e as JqObj;
        const pick = (...ks: string[]) => { for (const k of ks) if (o.has(k) && o.get(k) !== null && o.get(k) !== false) return o.get(k)!; for (const k of ks) if (o.has(k)) return o.get(k)!; return null; };
        const k = pick("key", "k", "name", "Name", "Key", "K");
        const v = o.has("value") ? o.get("value")! : o.has("v") ? o.get("v")! : o.has("Value") ? o.get("Value")! : o.has("V") ? o.get("V")! : null;
        const ks = typeof k === "string" ? k : typeof k === "number" || typeof k === "boolean" ? tostr(k) : k === null ? "null" : fail(`Cannot use ${errv(k)} as object key`);
        m.set(ks as string, v);
      }
      return [m];
    }
    case "with_entries": {
      const entries = callBuiltin("to_entries", [], input, env)[0] as JqValue[];
      const mapped = entries.flatMap(e => evalNode(args[0], e, env));
      return callBuiltin("from_entries", [], mapped, env);
    }
    case "paths": {
      const out: Path[] = [];
      allPaths(input, [], out);
      if (!args.length) return out;
      return out.filter(p => evalNode(args[0], getPath(input, p), env).some(truthy));
    }
    case "leaf_paths": { const out: Path[] = []; allPaths(input, [], out); return out.filter(p => { const v = getPath(input, p); return !isArr(v) && !isObj(v); }); }
    case "path": return evalPaths(args[0], input, env).map(x => x.p);
    case "del": return [delPaths(input, evalPaths(args[0], input, env).map(x => x.p))];
    case "delpaths": return one(ps => { if (!isArr(ps)) fail("Paths must be specified as an array"); return delPaths(input, ps as Path[]); });
    case "getpath": return one(p => { if (!isArr(p)) fail("Path must be specified as an array"); try { return getPath(input, p as Path); } catch { return null; } });
    case "setpath": return a0().flatMap(p => a1().map(v => { if (!isArr(p)) fail("Path must be specified as an array"); return setPath(input, p as Path, v); }));
    case "first": return args.length ? a0().slice(0, 1) : [indexValue(input, 0)];
    case "last": return args.length ? a0().slice(-1) : [indexValue(input, -1)];
    case "nth": {
      if (args.length === 1) return one(i => indexValue(input, i));
      return a0().flatMap(i => { if (typeof i !== "number" || i < 0) fail("Out of bounds negative array index"); const r = a1(); return r.length > (i as number) ? [r[i as number]] : []; });
    }
    case "limit": return a0().flatMap(nv => { const k = typeof nv === "number" ? nv : 0; return k <= 0 ? [] : a1().slice(0, k); });
    case "until": {
      let cur = input;
      for (let guard = 0; guard < 1e6; guard++) {
        if (evalNode(args[0], cur, env).some(truthy)) return [cur];
        const nx = evalNode(args[1], cur, env);
        cur = nx.length ? nx[0] : null;
      }
      return fail("until: too many iterations");
    }
    case "isempty": { try { return [a0().length === 0]; } catch (e) { if (e instanceof JqError) return [false]; throw e; } }
    case "input": { const v = env.rt.inputs(); return v === undefined ? fail("No more inputs") : [v]; }
    case "inputs": { const out: JqValue[] = []; for (let v = env.rt.inputs(); v !== undefined; v = env.rt.inputs()) out.push(v); return out; }
    case "debug": {
      const msg = args.length ? a0() : [];
      if (args.length) for (const m of msg) env.rt.stderr.push(`["DEBUG:",${dump(m, null)}]`);
      else env.rt.stderr.push(`["DEBUG:",${dump(input, null)}]`);
      return [input];
    }
    case "input_filename": return [env.rt.filename()];
    case "walk": {
      const go = (v: JqValue): JqValue[] => {
        let nv: JqValue = v;
        if (isArr(v)) nv = v.flatMap(go);
        else if (isObj(v)) { const m: JqObj = new Map(); for (const [k, x] of v) { const r = go(x); if (r.length) m.set(k, r[r.length - 1]); } nv = m; }
        return evalNode(args[0], nv, env);
      };
      return go(input);
    }
    case "transpose": {
      if (!isArr(input)) return fail(`Cannot iterate over ${errv(input)}`);
      const rows = input as JqValue[][];
      const w = Math.max(0, ...rows.map(r => (isArr(r) ? r.length : 0)));
      return [Array.from({ length: w }, (_x, i) => rows.map(r => (isArr(r) ? r[i] ?? null : null)))];
    }
    case "tostream": return fail("tostream is not available on this workstation");
    case "fromdateiso8601": case "fromdate": {
      const s = strFn(input, "parsed as a date");
      const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/.exec(s);
      if (!m) return fail(`date "${s}" does not match format "%Y-%m-%dT%H:%M:%SZ"`);
      return [Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000];
    }
    case "todateiso8601": case "todate": return [strftime(toTime(input, "strftime/1"), "%Y-%m-%dT%H:%M:%SZ")];
    case "now": return [env.rt.now];
    case "strftime": return one(f => typeof f === "string" ? strftime(toTime(input, "strftime/1"), f) : fail("strftime/1 requires a string format"));
    case "gmtime": return [brokenDown(typeof input === "number" ? input : fail("gmtime() requires a number") as never)];
    case "mktime": return [toTime(input, "mktime")];
    case "env": return [new Map()];
    case "halt": return fail("halt is not available on this workstation");
    case "halt_error": return fail(args.length ? "halt_error" : dump(input, null));
    case "infinite": return [Infinity];
    case "nan": return [NaN];
    case "isnan": return [typeof input === "number" && Number.isNaN(input)];
    case "toarray": return [isArr(input) ? input : [input]];
  }
  return fail(`${name}/${args.length} is not defined`);
}

// ─── The command ─────────────────────────────────────────────────────────────

const USAGE = `Usage:\tjq [OPTIONS] FILTER [FILES...]
\tjq [OPTIONS] --args FILTER [ARGUMENTS...]

jq is a tool for processing JSON inputs, applying the given filter to
its JSON text inputs and producing the filter's results as JSON on
standard output.

The simplest filter is ., which copies jq's input to its output
unmodified except for formatting. For listing all the attributes, see
the manual at https://jqlang.github.io/jq/manual/.

Example:

\t$ echo '{"foo": 0}' | jq .
\t{
\t  "foo": 0
\t}

Command options:
  -n, --null-input          use \`null\` as the single input value;
  -R, --raw-input           read each line as string instead of JSON;
  -s, --slurp               read all inputs into an array and use it as
                            the single input value;
  -c, --compact-output      compact instead of pretty-printed output;
  -r, --raw-output          output strings without escapes and quotes;
  -j, --join-output         implies -r and output without newline after
                            each output;
  -a, --ascii-output        output strings by only ASCII characters
                            using escape sequences;
  -S, --sort-keys           sort keys of each object on output;
  -C, --color-output        colorize JSON output;
  -M, --monochrome-output   disable colored output;
      --tab                 use tabs for indentation;
      --indent n            use n spaces for indentation (max 7 spaces);
      --arg name value      set $name to the string value;
      --argjson name value  set $name to the JSON value;
  -e, --exit-status         set exit status code based on the output;
  -V, --version             show the version;
  -h, --help                show the help;
  --                        terminates argument processing;
`;

const gzName = (name: string) => /\.gz$/i.test(name);

export const jq: Tool = (args, stdin, ctx: Ctx): CmdResult => {
  let compact = false, raw = false, join = false, slurp = false, nullIn = false, exitStatus = false, sortKeys = false, rawIn = false, ascii = false;
  let indent = "  ";
  let filter: string | null = null;
  const files: string[] = [];
  const named = new Map<string, JqValue>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { for (const x of args.slice(i + 1)) { if (filter === null) filter = x; else files.push(x); } break; }
    if (a.startsWith("--") && a.length > 2) {
      switch (a) {
        case "--compact-output": compact = true; continue;
        case "--raw-output": raw = true; continue;
        case "--join-output": raw = true; join = true; continue;
        case "--slurp": slurp = true; continue;
        case "--null-input": nullIn = true; continue;
        case "--exit-status": exitStatus = true; continue;
        case "--sort-keys": sortKeys = true; continue;
        case "--raw-input": rawIn = true; continue;
        case "--ascii-output": ascii = true; continue;
        case "--color-output": case "--monochrome-output": continue;
        case "--tab": indent = "\t"; continue;
        case "--indent": {
          const nv = Number(args[++i]);
          if (!Number.isInteger(nv) || nv < 0 || nv > 7) return { out: "", err: "jq: Cannot indent more than 7 characters\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n", code: 2 };
          indent = " ".repeat(nv);
          if (nv === 0) compact = true;
          continue;
        }
        case "--arg": case "--argjson": {
          const nm = args[i + 1], val = args[i + 2];
          if (nm === undefined || val === undefined) return { out: "", err: `jq: ${a} takes two parameters (e.g. ${a} varname ${a === "--arg" ? "value" : "text"})\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n`, code: 2 };
          if (a === "--arg") named.set(nm, val);
          else {
            const r = parseJsonStream(val);
            if (r.error || r.values.length !== 1) return { out: "", err: `jq: invalid JSON text passed to --argjson\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n`, code: 2 };
            named.set(nm, r.values[0].v);
          }
          i += 2;
          continue;
        }
        case "--help": return { out: USAGE };
        case "--version": return { out: "jq-1.7.1\n" };
        default: return { out: "", err: `jq: Unknown option: ${a}\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n`, code: 2 };
      }
    }
    // isoptish() in jq's main.c: "-" then a letter (or "--"), anywhere on the line.
    if (/^-[A-Za-z]/.test(a)) {
      for (const c of a.slice(1)) {
        switch (c) {
          case "c": compact = true; break;
          case "r": raw = true; break;
          case "j": raw = true; join = true; break;
          case "s": slurp = true; break;
          case "n": nullIn = true; break;
          case "e": exitStatus = true; break;
          case "S": sortKeys = true; break;
          case "R": rawIn = true; break;
          case "a": ascii = true; break;
          case "C": case "M": break;
          case "h": return { out: USAGE };
          case "V": return { out: "jq-1.7.1\n" };
          default: return { out: "", err: `jq: Unknown option: ${a}\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n`, code: 2 };
        }
      }
      continue;
    }
    if (filter === null) filter = a; else files.push(a);
  }
  if (filter === null) return { out: "", err: USAGE.split("\n").slice(0, 2).join("\n") + "\nUse jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n", code: 2 };

  // Compile.
  let prog: Node;
  try {
    prog = parseProgram(filter);
    checkCalls(prog, new Set(named.keys()));
  } catch (e) {
    if (e instanceof CompileError) {
      const msg = /unexpected/.test(e.message) ? `${e.message} (Unix shell quoting issues?)` : e.message;
      const pos = Math.max(0, Math.min(e.pos ?? compilePos(filter, e.message), Math.max(0, filter.length - 1)));
      const lineStart = filter.lastIndexOf("\n", pos - 1) + 1;
      const lineEnd = filter.indexOf("\n", lineStart);
      const lineNo = filter.slice(0, lineStart).split("\n").length;
      const shown = filter.slice(lineStart, lineEnd === -1 ? filter.length : lineEnd) + " ".repeat(pos - lineStart);
      return { out: "", err: `jq: error: ${msg} at <top-level>, line ${lineNo}:\n${shown}\njq: 1 compile error\n`, code: 3 };
    }
    throw e;
  }

  // Inputs: each a source (file name or <stdin>) and its text.
  let err = "";
  let code = 0;
  let openFailed = false;
  const sources: { name: string; text: string }[] = [];
  if (files.length) {
    for (const f of files) {
      const r = ctx.read("jq", f);
      if (!r.ok) { err += `jq: error: Could not open file ${f}: ${/Is a directory/.test(r.err) ? "Is a directory" : "No such file or directory"}\n`; openFailed = true; break; }
      if (gzName(f) || r.file.binary) { err += `jq: error: ${f}: ${gzName(f) ? "gzip-compressed" : "binary"} file, not read (jq reads JSON text: ${gzName(f) ? `zcat ${f} | jq ...` : "use the tool that reads this format"})\n`; code = 2; continue; }
      sources.push({ name: f, text: r.text });
    }
  } else if (!nullIn || stdin !== null) {
    sources.push({ name: "<stdin>", text: stdin ?? "" });
  }

  // Parse inputs lazily per source, in order.
  type In = { v: JqValue; file: string; line: number };
  const queue: In[] = [];
  let parseError = "";
  if (rawIn) {
    const all = sources.map(s => s.text).join("");
    if (slurp) queue.push({ v: all, file: sources[sources.length - 1]?.name ?? "<stdin>", line: all.split("\n").length - 1 });
    else all.split("\n").forEach((l, idx, arr) => { if (idx < arr.length - 1 || l !== "") queue.push({ v: l, file: "<stdin>", line: idx + 1 }); });
  } else {
    for (const s of sources) {
      const r = parseJsonStream(s.text);
      for (const { v, end } of r.values) {
        const before = s.text.slice(0, end);
        let line = (before.match(/\n/g) ?? []).length;
        const nl = s.text.indexOf("\n", end);
        if (nl !== -1) line++;
        queue.push({ v, file: s.name, line });
      }
      if (r.error) { parseError = `jq: parse error: ${r.error}`; break; }
    }
  }

  const outputs: string[] = [];
  let lastOut: JqValue | undefined;
  let curFile: string | null = null;
  let pos = 0;
  const rt: Runtime = {
    inputs: () => { if (pos < queue.length) { const x = queue[pos++]; curFile = x.file; return x.v; } return undefined; },
    filename: () => (curFile && curFile !== "<stdin>" ? curFile : null),
    now: Math.floor(ctx.now.getTime() / 1000),
    stderr: [],
  };
  const env: Env = { vars: named, rt };
  const emit = (v: JqValue) => {
    lastOut = v;
    if (raw && typeof v === "string") outputs.push(v + (join ? "" : "\n"));
    else outputs.push(dump(v, compact ? null : indent, sortKeys, ascii) + (join ? "" : "\n"));
  };
  const runOne = (v: JqValue, at: string) => {
    try { for (const o of evalNode(prog, v, env)) emit(o); }
    catch (e) {
      if (e instanceof JqError) {
        const m = e.value;
        err += rt.stderr.splice(0).map(x => x + "\n").join("");
        err += typeof m === "string" ? `jq: error (at ${at}): ${m}\n` : `jq: error (at ${at}) (not a string): ${dump(m, null)}\n`;
        code = 5;
        return;
      }
      if (e instanceof RangeError) { err += `jq: error (at ${at}): the filter recursed too deeply\n`; code = 5; return; }
      throw e;
    }
    err += rt.stderr.splice(0).map(x => x + "\n").join("");
  };
  // main.c: ret = process(...) for every input, so the exit status is the last input's.
  const runInput = (v: JqValue, at: string) => { code = 0; runOne(v, at); };

  if (slurp && !rawIn) {
    const all = queue.map(x => x.v);
    pos = queue.length;
    const last = queue[queue.length - 1];
    if (nullIn) { pos = 0; runOne(null, "<unknown>"); }
    else runOne(all, last ? `${last.file}:${last.line}` : "<stdin>:0");
  } else if (nullIn) {
    runOne(null, "<unknown>");
  } else {
    while (pos < queue.length) {
      const x = queue[pos++];
      curFile = x.file;
      runInput(x.v, `${x.file}:${x.line}`);
    }
  }
  if (parseError) { err += parseError + "\n"; code = 5; }
  if (openFailed) code = 2;

  let out = outputs.join("");
  // A huge result is cut by the shell anyway; keep the work bounded.
  if (out.length > 6_000_000) out = out.slice(0, 6_000_000) + "\n";
  if (exitStatus && code === 0) {
    if (lastOut === undefined) code = 4;
    else if (lastOut === null || lastOut === false) code = 1;
  }
  return { out, err, code };
};

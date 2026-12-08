/**
 * A practical awk (the POSIX language as mawk runs it on Ubuntu), enough for
 * log work: -F, -v, BEGIN/END, patterns (regex, comparisons, ranges), $N, $0,
 * NF, NR, FNR, FILENAME, print/printf, arrays with `for (k in a)` and `delete`,
 * if/while/for/do, next/exit, and the string and maths built-ins. No getline,
 * no user functions, no system().
 */
import { posixToJs } from "./regex";

// ─── Values ──────────────────────────────────────────────────────────────────

/** A "strnum": input text that compares as a number when it looks like one. */
class SN { constructor(readonly s: string) {} }
type V = number | string | SN;

const NUM_RE = /^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$/;
const LEAD_NUM = /^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?/;

function toNum(v: V): number {
  if (typeof v === "number") return v;
  const s = typeof v === "string" ? v : v.s;
  const m = LEAD_NUM.exec(s);
  if (m) return Number(m[0]);
  const hx = /^\s*[-+]?0[xX][0-9a-fA-F]+/.exec(s);
  return hx ? 0 : 0;
}

function numToStr(n: number, fmt = "%.6g"): string {
  if (Number.isInteger(n) && Math.abs(n) < 1e16) return String(n);
  if (Number.isNaN(n)) return "nan";
  if (!Number.isFinite(n)) return n > 0 ? "inf" : "-inf";
  return sprintf(fmt, [n]);
}

function toStr(v: V): string {
  return typeof v === "number" ? numToStr(v) : typeof v === "string" ? v : v.s;
}

function isNumeric(v: V): boolean {
  return typeof v === "number" || (v instanceof SN && NUM_RE.test(v.s));
}

function truthy(v: V): boolean {
  if (typeof v === "number") return v !== 0;
  if (typeof v === "string") return v !== "";
  return NUM_RE.test(v.s) ? toNum(v) !== 0 : v.s !== "";
}

function compare(a: V, b: V): number {
  if (isNumeric(a) && isNumeric(b)) { const x = toNum(a), y = toNum(b); return x < y ? -1 : x > y ? 1 : 0; }
  const x = toStr(a), y = toStr(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

// ─── printf ──────────────────────────────────────────────────────────────────

function padTo(s: string, width: number, left: boolean, zero: boolean): string {
  if (s.length >= width) return s;
  if (left) return s + " ".repeat(width - s.length);
  if (zero) {
    const sign = /^[-+ ]/.test(s) ? s[0] : "";
    return sign + "0".repeat(width - s.length) + s.slice(sign.length);
  }
  return " ".repeat(width - s.length) + s;
}

function fmtExp(n: number, prec: number, upper: boolean): string {
  let s = n.toExponential(prec);
  s = s.replace(/e([+-])(\d)$/, "e$10$2");
  return upper ? s.toUpperCase() : s;
}

function fmtG(n: number, prec: number, alt: boolean, upper: boolean): string {
  if (n === 0) return "0";
  const P = prec === 0 ? 1 : prec;
  const X = Math.floor(Math.log10(Math.abs(n)));
  let s: string;
  if (P > X && X >= -4) {
    s = n.toFixed(Math.max(0, P - 1 - X));
    // toFixed may round up into another digit (9.9999 -> 10.000): fine for display.
    if (!alt && s.includes(".")) s = s.replace(/0+$/, "").replace(/\.$/, "");
  } else {
    s = fmtExp(n, P - 1, false);
    if (!alt) s = s.replace(/\.?0+e/, "e");
  }
  return upper ? s.toUpperCase() : s;
}

export function sprintf(fmt: string, args: V[]): string {
  let ai = 0;
  const next = (): V => (ai < args.length ? args[ai++] : "");
  return fmt.replace(/%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d*))?([diouxXeEfFgGcs%])/g, (_m, flags: string, w: string | undefined, p: string | undefined, conv: string) => {
    if (conv === "%") return "%";
    const width = w === "*" ? toNum(next()) : w ? Number(w) : 0;
    const prec = p === undefined ? undefined : p === "*" ? toNum(next()) : p === "" ? 0 : Number(p);
    const left = flags.includes("-") || width < 0, zero = flags.includes("0") && !left;
    const plus = flags.includes("+"), space = flags.includes(" "), alt = flags.includes("#");
    const W = Math.abs(width);
    const v = next();
    const sign = (n: number, s: string) => (n < 0 ? s : plus ? "+" + s : space ? " " + s : s);
    switch (conv) {
      case "d": case "i": {
        const n = Math.trunc(toNum(v));
        let digits = Math.abs(n).toString();
        if (prec !== undefined) digits = digits.padStart(prec, "0");
        const s = n < 0 ? "-" + digits : sign(n, digits);
        return padTo(s, W, left, zero && prec === undefined);
      }
      case "o": case "u": case "x": case "X": {
        let n = Math.trunc(toNum(v));
        if (n < 0) n = n >>> 0;
        let s = conv === "o" ? n.toString(8) : conv === "u" ? n.toString() : n.toString(16);
        if (conv === "X") s = s.toUpperCase();
        if (prec !== undefined) s = s.padStart(prec, "0");
        if (alt && n !== 0) s = (conv === "o" ? "0" : conv === "x" ? "0x" : conv === "X" ? "0X" : "") + s;
        return padTo(s, W, left, zero);
      }
      case "e": case "E": case "f": case "F": case "g": case "G": {
        const n = toNum(v);
        const P = prec ?? 6;
        let s: string;
        if (!Number.isFinite(n)) s = Number.isNaN(n) ? "nan" : n > 0 ? "inf" : "-inf";
        else if (conv === "f" || conv === "F") s = n.toFixed(P);
        else if (conv === "e" || conv === "E") s = fmtExp(n, P, conv === "E");
        else s = fmtG(n, P, alt, conv === "G");
        if (!s.startsWith("-")) s = sign(n, s);
        return padTo(s, W, left, zero);
      }
      case "c": {
        const s = typeof v === "number" ? String.fromCharCode(v) : toStr(v).slice(0, 1);
        return padTo(s, W, left, false);
      }
      default: { // s
        let s = toStr(v);
        if (prec !== undefined) s = s.slice(0, prec);
        return padTo(s, W, left, false);
      }
    }
  });
}

// ─── Lexer ───────────────────────────────────────────────────────────────────

type Tok =
  | { t: "num"; v: number; line: number }
  | { t: "str"; v: string; line: number }
  | { t: "ere"; v: string; line: number }
  | { t: "name"; v: string; line: number }
  | { t: "func"; v: string; line: number }
  | { t: "kw"; v: string; line: number }
  | { t: "op"; v: string; line: number }
  | { t: "nl"; v: "\n"; line: number }
  | { t: "eof"; v: ""; line: number };

const KEYWORDS = new Set(["BEGIN", "END", "if", "else", "while", "for", "do", "break", "continue", "next", "nextfile", "exit", "delete", "in", "print", "printf", "getline", "function", "func", "return"]);
const BUILTINS = new Set(["length", "substr", "index", "split", "sub", "gsub", "match", "sprintf", "tolower", "toupper", "int", "sqrt", "exp", "log", "sin", "cos", "atan2", "rand", "srand", "system", "close", "fflush"]);
const OPS = ["+=", "-=", "*=", "/=", "%=", "^=", "==", "<=", ">=", "!=", "++", "--", "&&", "||", "!~", ">>", "**",
  "{", "}", "(", ")", "[", "]", ";", ",", "+", "-", "*", "/", "%", "^", "!", ">", "<", "|", "?", ":", "~", "$", "="];

class AwkError extends Error {}

export function unescapeAwk(s: string): string {
  return s.replace(/\\([0-7]{1,3}|.)/g, (_m, c: string) => {
    if (/^[0-7]+$/.test(c)) return String.fromCharCode(parseInt(c, 8));
    switch (c) {
      case "n": return "\n"; case "t": return "\t"; case "r": return "\r"; case "\\": return "\\";
      case "\"": return "\""; case "/": return "/"; case "a": return "\x07"; case "b": return "\b";
      case "f": return "\f"; case "v": return "\v";
      default: return "\\" + c;
    }
  });
}

function lex(src: string): Tok[] {
  const toks: Tok[] = [];
  let i = 0, line = 1;
  const prevAllowsDivision = () => {
    const p = toks[toks.length - 1];
    if (!p) return false;
    if (p.t === "num" || p.t === "str" || p.t === "name" || p.t === "ere") return true;
    if (p.t === "func") return p.v === "length";
    return p.t === "op" && (p.v === ")" || p.v === "]" || p.v === "++" || p.v === "--" || p.v === "$");
  };
  while (i < src.length) {
    const c = src[i];
    if (c === "\\" && src[i + 1] === "\n") { i += 2; line++; continue; }
    if (c === " " || c === "\t" || c === "\r") { i++; continue; }
    if (c === "\n") { toks.push({ t: "nl", v: "\n", line }); line++; i++; continue; }
    if (c === "#") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      const m = /^(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?/.exec(src.slice(i))!;
      toks.push({ t: "num", v: Number(m[0]), line });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i))!;
      const w = m[0];
      toks.push(KEYWORDS.has(w) ? { t: "kw", v: w, line } : BUILTINS.has(w) ? { t: "func", v: w, line } : { t: "name", v: w, line });
      i += w.length;
      continue;
    }
    if (c === "\"") {
      let j = i + 1, s = "";
      while (j < src.length && src[j] !== "\"") {
        if (src[j] === "\\" && j + 1 < src.length) { s += src[j] + src[j + 1]; j += 2; continue; }
        if (src[j] === "\n") throw new AwkError(`awk: line ${line}: runaway string constant "${s.slice(0, 10)} ...`);
        s += src[j++];
      }
      if (j >= src.length) throw new AwkError(`awk: line ${line}: runaway string constant "${s.slice(0, 10)} ...`);
      toks.push({ t: "str", v: unescapeAwk(s), line });
      i = j + 1;
      continue;
    }
    if (c === "/" && !prevAllowsDivision()) {
      let j = i + 1, s = "", inBr = false;
      while (j < src.length && (inBr || src[j] !== "/")) {
        if (src[j] === "\n") throw new AwkError(`awk: line ${line}: runaway regular expression /${s.slice(0, 10)} ...`);
        if (src[j] === "\\" && j + 1 < src.length) {
          s += src[j + 1] === "/" ? "/" : src[j] + src[j + 1];
          j += 2;
          continue;
        }
        if (src[j] === "[") inBr = true;
        else if (src[j] === "]" && inBr) inBr = false;
        s += src[j++];
      }
      if (j >= src.length) throw new AwkError(`awk: line ${line}: runaway regular expression /${s.slice(0, 10)} ...`);
      toks.push({ t: "ere", v: s, line });
      i = j + 1;
      continue;
    }
    const op = OPS.find(o => src.startsWith(o, i));
    if (!op) throw new AwkError(`awk: line ${line}: syntax error at or near ${c}`);
    toks.push({ t: "op", v: op === "**" ? "^" : op, line });
    i += op.length;
  }
  toks.push({ t: "eof", v: "", line });
  return toks;
}

// ─── AST ─────────────────────────────────────────────────────────────────────

type Expr =
  | { k: "num"; v: number }
  | { k: "str"; v: string }
  | { k: "re"; re: RegExp }
  | { k: "var"; name: string }
  | { k: "field"; e: Expr }
  | { k: "idx"; name: string; subs: Expr[] }
  | { k: "assign"; op: string; target: Expr; e: Expr }
  | { k: "cond"; c: Expr; a: Expr; b: Expr }
  | { k: "or"; a: Expr; b: Expr }
  | { k: "and"; a: Expr; b: Expr }
  | { k: "in"; subs: Expr[]; name: string }
  | { k: "match"; neg: boolean; a: Expr; re: Expr }
  | { k: "cmp"; op: string; a: Expr; b: Expr }
  | { k: "cat"; a: Expr; b: Expr }
  | { k: "bin"; op: string; a: Expr; b: Expr }
  | { k: "un"; op: string; e: Expr }
  | { k: "incdec"; op: "++" | "--"; prefix: boolean; target: Expr }
  | { k: "call"; name: string; args: Expr[] }
  | { k: "group"; e: Expr; list?: Expr[] };

type Dest = { mode: ">" | ">>" | "|"; e: Expr };
type Stmt =
  | { s: "block"; body: Stmt[] }
  | { s: "expr"; e: Expr }
  | { s: "print"; args: Expr[]; dest?: Dest }
  | { s: "printf"; args: Expr[]; dest?: Dest }
  | { s: "if"; c: Expr; then: Stmt; else?: Stmt }
  | { s: "while"; c: Expr; body: Stmt }
  | { s: "do"; body: Stmt; c: Expr }
  | { s: "for"; init?: Expr; c?: Expr; step?: Expr; body: Stmt }
  | { s: "forin"; v: string; arr: string; body: Stmt }
  | { s: "next" } | { s: "nextfile" } | { s: "exit"; e?: Expr } | { s: "break" } | { s: "continue" }
  | { s: "delete"; name: string; subs?: Expr[] };

interface Item { pattern?: Expr; pattern2?: Expr; action?: Stmt; inRange?: boolean }
interface Program { begin: Stmt[]; end: Stmt[]; items: Item[] }

// ─── Parser ──────────────────────────────────────────────────────────────────

class Parser {
  private i = 0;
  constructor(private toks: Tok[]) {}

  private peek(o = 0): Tok { return this.toks[Math.min(this.i + o, this.toks.length - 1)]; }
  private next(): Tok { return this.toks[this.i++]; }
  private isOp(v: string, o = 0) { const t = this.peek(o); return t.t === "op" && t.v === v; }
  private isKw(v: string, o = 0) { const t = this.peek(o); return t.t === "kw" && t.v === v; }
  private fail(): never {
    const t = this.peek();
    const near = t.t === "eof" ? "end of file" : t.t === "nl" ? "end of line" : t.t === "str" ? `"${t.v}"` : String(t.v);
    throw new AwkError(`awk: line ${t.line}: syntax error at or near ${near}`);
  }
  private expectOp(v: string) { if (!this.isOp(v)) this.fail(); this.i++; }
  private nls() { while (this.peek().t === "nl") this.i++; }
  private seps() { while (this.peek().t === "nl" || this.isOp(";")) this.i++; }

  program(): Program {
    const prog: Program = { begin: [], end: [], items: [] };
    this.seps();
    while (this.peek().t !== "eof") {
      if (this.isKw("BEGIN")) { this.i++; this.nls(); prog.begin.push(this.block()); }
      else if (this.isKw("END")) { this.i++; this.nls(); prog.end.push(this.block()); }
      else if (this.isKw("function") || this.isKw("func")) throw new AwkError(`awk: line ${this.peek().line}: user-defined functions are not available on this workstation`);
      else if (this.isOp("{")) prog.items.push({ action: this.block() });
      else {
        const pattern = this.expr(false);
        let pattern2: Expr | undefined;
        if (this.isOp(",")) { this.i++; this.nls(); pattern2 = this.expr(false); }
        const action = this.isOp("{") ? this.block() : undefined;
        prog.items.push({ pattern, pattern2, action });
        // A bare pattern must end its line; after a { block } the next item may follow at once.
        const t = this.peek();
        if (!action && t.t !== "eof" && t.t !== "nl" && !this.isOp(";")) this.fail();
      }
      this.seps();
    }
    return prog;
  }

  private block(): Stmt {
    this.expectOp("{");
    const body: Stmt[] = [];
    this.seps();
    while (!this.isOp("}")) {
      if (this.peek().t === "eof") this.fail();
      body.push(this.stmt());
      this.seps();
    }
    this.i++;
    return { s: "block", body };
  }

  private endSimple() {
    if (this.isOp(";") || this.peek().t === "nl") { this.i++; return; }
    if (this.isOp("}") || this.peek().t === "eof") return;
    this.fail();
  }

  private stmt(): Stmt {
    const t = this.peek();
    if (this.isOp("{")) return this.block();
    if (this.isOp(";")) { this.i++; return { s: "block", body: [] }; }
    if (t.t === "kw") {
      switch (t.v) {
        case "if": {
          this.i++; this.expectOp("("); const c = this.expr(false); this.expectOp(")"); this.nls();
          const then = this.stmt();
          const save = this.i;
          this.seps();
          if (this.isKw("else")) { this.i++; this.nls(); return { s: "if", c, then, else: this.stmt() }; }
          this.i = save;
          return { s: "if", c, then };
        }
        case "while": {
          this.i++; this.expectOp("("); const c = this.expr(false); this.expectOp(")");
          if (this.isOp(";")) { this.i++; return { s: "while", c, body: { s: "block", body: [] } }; }
          this.nls();
          return { s: "while", c, body: this.stmt() };
        }
        case "do": {
          this.i++; this.nls(); const body = this.stmt(); this.seps();
          if (!this.isKw("while")) this.fail();
          this.i++; this.expectOp("("); const c = this.expr(false); this.expectOp(")"); this.endSimple();
          return { s: "do", body, c };
        }
        case "for": {
          this.i++; this.expectOp("(");
          if (this.peek().t === "name" && this.isKw("in", 1) && this.peek(2).t === "name" && this.isOp(")", 3)) {
            const v = (this.next() as { v: string }).v; this.i++;
            const arr = (this.next() as { v: string }).v; this.i++;
            this.nls();
            return { s: "forin", v, arr, body: this.stmt() };
          }
          const init = this.isOp(";") ? undefined : this.expr(false);
          this.expectOp(";"); this.nls();
          const c = this.isOp(";") ? undefined : this.expr(false);
          this.expectOp(";"); this.nls();
          const step = this.isOp(")") ? undefined : this.expr(false);
          this.expectOp(")");
          if (this.isOp(";")) { this.i++; return { s: "for", init, c, step, body: { s: "block", body: [] } }; }
          this.nls();
          return { s: "for", init, c, step, body: this.stmt() };
        }
        case "next": this.i++; this.endSimple(); return { s: "next" };
        case "nextfile": this.i++; this.endSimple(); return { s: "nextfile" };
        case "break": this.i++; this.endSimple(); return { s: "break" };
        case "continue": this.i++; this.endSimple(); return { s: "continue" };
        case "exit": {
          this.i++;
          const e = this.isOp(";") || this.isOp("}") || this.peek().t === "nl" || this.peek().t === "eof" ? undefined : this.expr(false);
          this.endSimple();
          return { s: "exit", e };
        }
        case "delete": {
          this.i++;
          const n = this.next();
          if (n.t !== "name") this.fail();
          let subs: Expr[] | undefined;
          if (this.isOp("[")) { this.i++; subs = this.exprList(false); this.expectOp("]"); }
          this.endSimple();
          return { s: "delete", name: n.v, subs };
        }
        case "print": case "printf": {
          this.i++;
          let args: Expr[] = [];
          if (this.isOp("(")) {
            const save = this.i;
            this.i++;
            const list = this.exprList(false);
            if (this.isOp(")")) {
              this.i++;
              if (this.isOp(";") || this.isOp("}") || this.isOp(">") || this.isOp(">>") || this.isOp("|") || this.peek().t === "nl" || this.peek().t === "eof") args = list;
              else { this.i = save; args = this.exprList(true); }
            } else { this.i = save; args = this.exprList(true); }
          } else if (!(this.isOp(";") || this.isOp("}") || this.isOp(">") || this.isOp(">>") || this.isOp("|") || this.peek().t === "nl" || this.peek().t === "eof")) {
            args = this.exprList(true);
          }
          let dest: Dest | undefined;
          if (this.isOp(">") || this.isOp(">>") || this.isOp("|")) {
            const mode = this.next().v as Dest["mode"];
            dest = { mode, e: this.concat(true) };
          }
          this.endSimple();
          if (t.v === "printf" && args.length === 0) this.fail();
          return t.v === "print" ? { s: "print", args, dest } : { s: "printf", args, dest };
        }
        case "getline": throw new AwkError(`awk: line ${t.line}: getline is not available on this workstation`);
        case "return": throw new AwkError(`awk: line ${t.line}: return outside function body`);
        default: this.fail();
      }
    }
    const e = this.expr(false);
    this.endSimple();
    return { s: "expr", e };
  }

  private exprList(noGt: boolean): Expr[] {
    const out = [this.expr(noGt)];
    while (this.isOp(",")) { this.i++; this.nls(); out.push(this.expr(noGt)); }
    return out;
  }

  private isLValue(e: Expr) { return e.k === "var" || e.k === "field" || e.k === "idx"; }

  expr(noGt: boolean): Expr {
    const left = this.ternary(noGt);
    const t = this.peek();
    if (t.t === "op" && ["=", "+=", "-=", "*=", "/=", "%=", "^="].includes(t.v) && this.isLValue(left)) {
      this.i++; this.nls();
      return { k: "assign", op: t.v, target: left, e: this.expr(noGt) };
    }
    return left;
  }

  private ternary(noGt: boolean): Expr {
    const c = this.or(noGt);
    if (this.isOp("?")) {
      this.i++; this.nls();
      const a = this.ternary(noGt); this.nls();
      this.expectOp(":"); this.nls();
      return { k: "cond", c, a, b: this.ternary(noGt) };
    }
    return c;
  }

  private or(noGt: boolean): Expr {
    let a = this.and(noGt);
    while (this.isOp("||")) { this.i++; this.nls(); a = { k: "or", a, b: this.and(noGt) }; }
    return a;
  }

  private and(noGt: boolean): Expr {
    let a = this.inExpr(noGt);
    while (this.isOp("&&")) { this.i++; this.nls(); a = { k: "and", a, b: this.inExpr(noGt) }; }
    return a;
  }

  private inExpr(noGt: boolean): Expr {
    let a = this.matchExpr(noGt);
    while (this.isKw("in")) {
      this.i++;
      const n = this.next();
      if (n.t !== "name") this.fail();
      const subs = a.k === "group" && a.list ? a.list : [a];
      a = { k: "in", subs, name: n.v };
    }
    return a;
  }

  private matchExpr(noGt: boolean): Expr {
    let a = this.cmp(noGt);
    while (this.isOp("~") || this.isOp("!~")) {
      const neg = this.next().v === "!~";
      a = { k: "match", neg, a, re: this.cmp(noGt) };
    }
    return a;
  }

  private cmp(noGt: boolean): Expr {
    const a = this.concat(noGt);
    const t = this.peek();
    if (t.t === "op" && ["<", "<=", "==", "!=", ">=", ">"].includes(t.v) && !(noGt && t.v === ">")) {
      this.i++;
      return { k: "cmp", op: t.v, a, b: this.concat(noGt) };
    }
    return a;
  }

  private startsOperand(): boolean {
    const t = this.peek();
    if (t.t === "num" || t.t === "str" || t.t === "ere" || t.t === "name" || t.t === "func") return true;
    // "-" and "+" are binary here (print 1 -1 prints 0); "!" would read "a !b" as a negation.
    return t.t === "op" && (t.v === "$" || t.v === "(" || t.v === "++" || t.v === "--");
  }

  concat(_noGt: boolean): Expr {
    let a = this.additive();
    while (this.startsOperand() && !this.isKw("in")) a = { k: "cat", a, b: this.additive() };
    return a;
  }

  private additive(): Expr {
    let a = this.mul();
    while (this.isOp("+") || this.isOp("-")) { const op = String(this.next().v); a = { k: "bin", op, a, b: this.mul() }; }
    return a;
  }

  private mul(): Expr {
    let a = this.unary();
    while (this.isOp("*") || this.isOp("/") || this.isOp("%")) { const op = String(this.next().v); a = { k: "bin", op, a, b: this.unary() }; }
    return a;
  }

  private unary(): Expr {
    if (this.isOp("!") || this.isOp("-") || this.isOp("+")) { const op = String(this.next().v); return { k: "un", op, e: this.unary() }; }
    return this.pow();
  }

  private pow(): Expr {
    const a = this.postfix();
    if (this.isOp("^")) { this.i++; return { k: "bin", op: "^", a, b: this.unary() }; }
    return a;
  }

  private postfix(): Expr {
    const e = this.primary();
    if ((this.isOp("++") || this.isOp("--")) && this.isLValue(e)) {
      return { k: "incdec", op: this.next().v as "++" | "--", prefix: false, target: e };
    }
    return e;
  }

  private primary(): Expr {
    const t = this.next();
    switch (t.t) {
      case "num": return { k: "num", v: t.v };
      case "str": return { k: "str", v: t.v };
      case "ere": {
        try { return { k: "re", re: new RegExp(posixToJs(t.v, true)) }; }
        catch { throw new AwkError(`awk: line ${t.line}: regular expression compile failed (missing operand)\n${t.v}`); }
      }
      case "name": {
        if (this.isOp("[")) { this.i++; const subs = this.exprList(false); this.expectOp("]"); return { k: "idx", name: t.v, subs }; }
        return { k: "var", name: t.v };
      }
      case "func": {
        if (!this.isOp("(")) {
          if (t.v === "length") return { k: "call", name: "length", args: [] };
          this.i--;
          return this.fail();
        }
        this.i++;
        const args = this.isOp(")") ? [] : this.exprList(false);
        this.expectOp(")");
        return { k: "call", name: t.v, args };
      }
      case "op": {
        if (t.v === "(") {
          this.nls();
          const list = this.exprList(false);
          this.nls();
          this.expectOp(")");
          return list.length === 1 ? { k: "group", e: list[0] } : { k: "group", e: list[0], list };
        }
        if (t.v === "$") {
          // $ binds tighter than ++ and arithmetic: $NF, $(NF-1), $i
          const inner = this.isOp("++") || this.isOp("--") ? this.incPrefix() : this.isOp("-") ? (this.i++, { k: "un", op: "-", e: this.primary() } as Expr) : this.primary();
          return { k: "field", e: inner };
        }
        if (t.v === "++" || t.v === "--") { this.i--; return this.incPrefix(); }
        if (t.v === "-" || t.v === "!" || t.v === "+") { return { k: "un", op: t.v, e: this.unary() }; }
        this.i--;
        return this.fail();
      }
      case "kw":
        if (t.v === "getline") throw new AwkError(`awk: line ${t.line}: getline is not available on this workstation`);
        this.i--;
        return this.fail();
      default:
        this.i--;
        return this.fail();
    }
  }

  private incPrefix(): Expr {
    const op = this.next().v as "++" | "--";
    const target = this.primary();
    if (!this.isLValue(target)) this.fail();
    return { k: "incdec", op, prefix: true, target };
  }
}

// ─── Interpreter ─────────────────────────────────────────────────────────────

class Next {}
class NextFile {}
class Exit { constructor(readonly code: number) {} }
class Break {}
class Continue {}

export interface AwkIO {
  /** Input sources in order; `name` is what FILENAME holds ("" for stdin). */
  inputs: { name: string; text: string }[];
  /** -v assignments, in order. */
  assigns: [string, string][];
  /** -F value (already as typed). */
  fs?: string;
  /** Writes print/printf redirection output; returns an error message or null. */
  write: (path: string, text: string, append: boolean) => string | null;
}

const MAX_STEPS = 3_000_000;

export function runAwk(src: string, io: AwkIO): { out: string; err: string; code: number } {
  let prog: Program;
  try { prog = new Parser(lex(src)).program(); }
  catch (e) { return { out: "", err: (e as Error).message + "\n", code: 2 }; }

  const out: string[] = [];
  let err = "";
  const scalars = new Map<string, V>();
  const arrays = new Map<string, Map<string, V>>();
  let record = "";
  let fields: string[] | null = null; // fields[0] unused; lazily split
  let nf = 0;
  let steps = 0;
  let randSeed = 0, randState = 0;
  const reCache = new Map<string, RegExp>();
  const files = new Map<string, string[]>();

  const getVar = (n: string): V => {
    if (n === "NF") { split(); return nf; }
    return scalars.get(n) ?? "";
  };
  const FS = () => toStr(getVar("FS"));

  function setFS(raw: string) {
    let v = unescapeAwk(raw);
    if (raw === "t") v = "\t";
    scalars.set("FS", v);
  }

  scalars.set("FS", " "); scalars.set("OFS", " "); scalars.set("ORS", "\n"); scalars.set("RS", "\n");
  scalars.set("SUBSEP", "\x1c"); scalars.set("NR", 0); scalars.set("FNR", 0); scalars.set("FILENAME", "");
  scalars.set("RSTART", 0); scalars.set("RLENGTH", -1); scalars.set("CONVFMT", "%.6g"); scalars.set("OFMT", "%.6g");
  if (io.fs !== undefined) setFS(io.fs);
  for (const [k, v] of io.assigns) scalars.set(k, new SN(unescapeAwk(v)));

  function compileDyn(s: string): RegExp {
    let r = reCache.get(s);
    if (!r) {
      try { r = new RegExp(posixToJs(s, true)); } catch { throw new AwkError(`awk: run time error: regular expression compile failed (missing operand)\n${s}`); }
      reCache.set(s, r);
    }
    return r;
  }

  function splitWith(s: string, fs: string): string[] {
    if (fs === " ") { const t = s.trim(); return t ? t.split(/[ \t\n]+/) : []; }
    if (s === "") return [];
    if (fs.length === 1 && fs !== "\\") return s.split(fs);
    return s.split(compileDyn(fs));
  }

  function split() {
    if (fields) return;
    const parts = splitWith(record, FS());
    fields = ["", ...parts];
    nf = parts.length;
  }

  function setRecord(s: string) { record = s; fields = null; }

  /** After a field or NF changed: trim the field list to NF and rebuild $0 with OFS. */
  function rebuild() {
    fields = fields!.slice(0, nf + 1);
    record = fields.slice(1).join(toStr(getVar("OFS")));
  }

  function getField(i: number): V {
    if (i < 0) throw new AwkError(`awk: run time error: negative field index $${i}`);
    if (i === 0) return new SN(record);
    split();
    return i <= nf ? new SN(fields![i]) : "";
  }

  function setField(i: number, v: string) {
    if (i === 0) { setRecord(v); return; }
    split();
    while (nf < i) { fields!.push(""); nf++; }
    fields![i] = v;
    rebuild();
  }

  const subKey = (subs: Expr[]) => subs.map(s => toStr(evalE(s))).join(toStr(getVar("SUBSEP")));
  const arr = (name: string) => { let a = arrays.get(name); if (!a) { a = new Map(); arrays.set(name, a); } return a; };

  function assignTo(target: Expr, v: V) {
    if (target.k === "var") {
      if (target.name === "NF") {
        split();
        const n = Math.max(0, Math.trunc(toNum(v)));
        while (nf < n) { fields!.push(""); nf++; }
        nf = n;
        rebuild();
        return;
      }
      if (target.name === "FS") { scalars.set("FS", toStr(v)); return; }
      scalars.set(target.name, v);
    } else if (target.k === "field") setField(Math.trunc(toNum(evalE(target.e))), toStr(v));
    else if (target.k === "idx") arr(target.name).set(subKey(target.subs), v);
  }

  function regexOf(e: Expr): RegExp {
    if (e.k === "re") return e.re;
    return compileDyn(toStr(evalE(e)));
  }

  function subst(global: boolean, args: Expr[]): number {
    if (args.length < 2) throw new AwkError("awk: syntax error: sub/gsub need two arguments");
    const re = regexOf(args[0]);
    const repl = toStr(evalE(args[1]));
    const target = args[2] ?? { k: "field", e: { k: "num", v: 0 } } as Expr;
    const text = toStr(evalE(target));
    let count = 0;
    const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
    let result = "";
    let last = 0;
    let m: RegExpExecArray | null;
    while ((m = g.exec(text))) {
      result += text.slice(last, m.index);
      let r = "";
      for (let i = 0; i < repl.length; i++) {
        if (repl[i] === "\\" && repl[i + 1] === "&") { r += "&"; i++; }
        else if (repl[i] === "\\" && repl[i + 1] === "\\") { r += "\\"; i++; }
        else if (repl[i] === "&") r += m[0];
        else r += repl[i];
      }
      result += r;
      last = m.index + m[0].length;
      count++;
      if (m[0].length === 0) { if (g.lastIndex < text.length) result += text[g.lastIndex]; g.lastIndex++; last = g.lastIndex; }
      if (!global) break;
    }
    if (count) { result += text.slice(last); assignTo(target, result); }
    return count;
  }

  function call(name: string, args: Expr[]): V {
    const a = (i: number) => evalE(args[i]);
    switch (name) {
      case "length": {
        if (!args.length) return record.length;
        const e = args[0];
        if (e.k === "var" && arrays.has(e.name)) return arrays.get(e.name)!.size;
        return toStr(a(0)).length;
      }
      case "substr": {
        const s = toStr(a(0));
        let m = toNum(a(1));
        if (Number.isNaN(m)) m = 1;
        const start = Math.round(m);
        const len = args.length > 2 ? Math.round(toNum(a(2))) : Infinity;
        const from = Math.max(start, 1);
        const to = Math.min(start + len, s.length + 1);
        return to > from ? s.slice(from - 1, to - 1) : "";
      }
      case "index": { return toStr(a(0)).indexOf(toStr(a(1))) + 1; }
      case "split": {
        const s = toStr(a(0));
        const target = args[1];
        if (!target || target.k !== "var") throw new AwkError("awk: split: the second argument must be an array name");
        const fs = args.length > 2 ? (args[2].k === "re" ? null : toStr(a(2))) : FS();
        const parts = fs === null ? (s === "" ? [] : s.split((args[2] as { re: RegExp }).re)) : splitWith(s, fs);
        const m = new Map<string, V>();
        parts.forEach((p, i) => m.set(String(i + 1), new SN(p)));
        arrays.set(target.name, m);
        scalars.delete(target.name);
        return parts.length;
      }
      case "sub": return subst(false, args);
      case "gsub": return subst(true, args);
      case "match": {
        const s = toStr(a(0));
        const m = regexOf(args[1]).exec(s);
        scalars.set("RSTART", m ? m.index + 1 : 0);
        scalars.set("RLENGTH", m ? m[0].length : -1);
        return m ? m.index + 1 : 0;
      }
      case "sprintf": return args.length ? sprintf(toStr(a(0)), args.slice(1).map(evalE)) : "";
      case "tolower": return toStr(a(0)).toLowerCase();
      case "toupper": return toStr(a(0)).toUpperCase();
      case "int": return Math.trunc(toNum(a(0)));
      case "sqrt": return Math.sqrt(toNum(a(0)));
      case "exp": return Math.exp(toNum(a(0)));
      case "log": return Math.log(toNum(a(0)));
      case "sin": return Math.sin(toNum(a(0)));
      case "cos": return Math.cos(toNum(a(0)));
      case "atan2": return Math.atan2(toNum(a(0)), toNum(a(1)));
      case "rand": { randState = (randState * 1103515245 + 12345) % 2147483648; return randState / 2147483648; }
      case "srand": { const prev = randSeed; randSeed = args.length ? toNum(a(0)) : 0; randState = randSeed; return prev; }
      case "close": case "fflush": return 0;
      case "system": throw new AwkError("awk: system() is not available on this workstation");
    }
    throw new AwkError(`awk: function ${name} never defined`);
  }

  function arith(op: string, x: number, y: number): number {
    switch (op) {
      case "+": return x + y;
      case "-": return x - y;
      case "*": return x * y;
      case "/": if (y === 0) throw new AwkError("awk: division by zero"); return x / y;
      case "%": if (y === 0) throw new AwkError("awk: division by zero in %"); return x % y;
      case "^": return Math.pow(x, y);
    }
    return 0;
  }

  function evalE(e: Expr): V {
    if (++steps > MAX_STEPS) throw new AwkError("awk: the program ran too long and was stopped");
    switch (e.k) {
      case "num": return e.v;
      case "str": return e.v;
      case "re": return e.re.test(record) ? 1 : 0;
      case "var":
        if (arrays.has(e.name)) throw new AwkError(`awk: can't use array ${e.name} in scalar context`);
        return getVar(e.name);
      case "field": return getField(Math.trunc(toNum(evalE(e.e))));
      case "idx": {
        const k = subKey(e.subs);
        const m = arr(e.name);
        if (!m.has(k)) m.set(k, "");
        return m.get(k)!;
      }
      case "group": {
        if (e.list) throw new AwkError("awk: syntax error: a list in parentheses is only allowed before 'in'");
        return evalE(e.e);
      }
      case "assign": {
        let v = evalE(e.e);
        if (e.op !== "=") v = arith(e.op[0], toNum(evalE(e.target)), toNum(v));
        else if (v instanceof SN) v = new SN(v.s);
        assignTo(e.target, v);
        return v;
      }
      case "cond": return truthy(evalE(e.c)) ? evalE(e.a) : evalE(e.b);
      case "or": return truthy(evalE(e.a)) || truthy(evalE(e.b)) ? 1 : 0;
      case "and": return truthy(evalE(e.a)) && truthy(evalE(e.b)) ? 1 : 0;
      case "in": return arr(e.name).has(subKey(e.subs)) ? 1 : 0;
      case "match": {
        const ok = regexOf(e.re).test(toStr(evalE(e.a)));
        return ok !== e.neg ? 1 : 0;
      }
      case "cmp": {
        const c = compare(evalE(e.a), evalE(e.b));
        switch (e.op) {
          case "<": return c < 0 ? 1 : 0;
          case "<=": return c <= 0 ? 1 : 0;
          case ">": return c > 0 ? 1 : 0;
          case ">=": return c >= 0 ? 1 : 0;
          case "==": return c === 0 ? 1 : 0;
          default: return c !== 0 ? 1 : 0;
        }
      }
      case "cat": return toStr(evalE(e.a)) + toStr(evalE(e.b));
      case "bin": return arith(e.op, toNum(evalE(e.a)), toNum(evalE(e.b)));
      case "un": {
        const v = evalE(e.e);
        return e.op === "!" ? (truthy(v) ? 0 : 1) : e.op === "-" ? -toNum(v) : toNum(v);
      }
      case "incdec": {
        const old = toNum(evalE(e.target));
        const nv = e.op === "++" ? old + 1 : old - 1;
        assignTo(e.target, nv);
        return e.prefix ? nv : old;
      }
      case "call": return call(e.name, e.args);
    }
  }

  function emit(text: string, dest?: Dest) {
    if (!dest) { out.push(text); return; }
    const target = toStr(evalE(dest.e));
    if (dest.mode === "|") throw new AwkError("awk: output to a command is not available on this workstation");
    if (target === "/dev/stderr") { err += text; return; }
    if (target === "/dev/stdout" || target === "-") { out.push(text); return; }
    const prev = files.get(target);
    if (prev) prev.push(text);
    else files.set(target, [text]);
    const e = io.write(target, files.get(target)!.join(""), dest.mode === ">>");
    if (e) throw new AwkError(e);
  }

  function exec(st: Stmt): void {
    if (++steps > MAX_STEPS) throw new AwkError("awk: the program ran too long and was stopped");
    switch (st.s) {
      case "block": for (const s of st.body) exec(s); return;
      case "expr": evalE(st.e); return;
      case "print": {
        const ofs = toStr(getVar("OFS")), ors = toStr(getVar("ORS"));
        const text = st.args.length === 0 ? record : st.args.map(a => {
          const v = evalE(a);
          return typeof v === "number" ? numToStr(v, toStr(getVar("OFMT"))) : toStr(v);
        }).join(ofs);
        emit(text + ors, st.dest);
        return;
      }
      case "printf": {
        const vals = st.args.map(evalE);
        emit(sprintf(toStr(vals[0]), vals.slice(1)), st.dest);
        return;
      }
      case "if": if (truthy(evalE(st.c))) exec(st.then); else if (st.else) exec(st.else); return;
      case "while":
        while (truthy(evalE(st.c))) {
          try { exec(st.body); } catch (x) { if (x instanceof Break) break; if (x instanceof Continue) continue; throw x; }
        }
        return;
      case "do":
        do {
          try { exec(st.body); } catch (x) { if (x instanceof Break) break; if (x instanceof Continue) continue; throw x; }
        } while (truthy(evalE(st.c)));
        return;
      case "for":
        if (st.init) evalE(st.init);
        while (!st.c || truthy(evalE(st.c))) {
          try { exec(st.body); } catch (x) { if (x instanceof Break) break; if (!(x instanceof Continue)) throw x; }
          if (st.step) evalE(st.step);
        }
        return;
      case "forin": {
        const keys = [...arr(st.arr).keys()];
        for (const k of keys) {
          scalars.set(st.v, new SN(k));
          try { exec(st.body); } catch (x) { if (x instanceof Break) break; if (x instanceof Continue) continue; throw x; }
        }
        return;
      }
      case "next": throw new Next();
      case "nextfile": throw new NextFile();
      case "exit": throw new Exit(st.e ? Math.trunc(toNum(evalE(st.e))) : 0);
      case "break": throw new Break();
      case "continue": throw new Continue();
      case "delete":
        if (!st.subs) arr(st.name).clear();
        else arr(st.name).delete(subKey(st.subs));
        return;
    }
  }

  let code = 0;
  let exiting = false;
  try {
    try {
      for (const b of prog.begin) exec(b);
    } catch (x) { if (x instanceof Exit) { code = x.code; exiting = true; } else throw x; }

    if (!exiting && (prog.items.length > 0 || prog.end.length > 0)) {
      outer: for (const input of io.inputs) {
        scalars.set("FILENAME", input.name);
        scalars.set("FNR", 0);
        const lines = input.text.split("\n");
        if (lines.length && lines[lines.length - 1] === "") lines.pop();
        for (const line of lines) {
          setRecord(line);
          scalars.set("NR", toNum(getVar("NR")) + 1);
          scalars.set("FNR", toNum(getVar("FNR")) + 1);
          try {
            for (const it of prog.items) {
              let hit: boolean;
              if (it.pattern2) {
                if (!it.inRange) { hit = truthy(evalE(it.pattern!)); if (hit) it.inRange = !truthy(evalE(it.pattern2)); }
                else { hit = true; if (truthy(evalE(it.pattern2))) it.inRange = false; }
              } else hit = !it.pattern || truthy(evalE(it.pattern));
              if (!hit) continue;
              if (it.action) exec(it.action);
              else out.push(record + toStr(getVar("ORS")));
            }
          } catch (x) {
            if (x instanceof Next) continue;
            if (x instanceof NextFile) continue outer;
            if (x instanceof Exit) { code = x.code; exiting = true; break outer; }
            throw x;
          }
        }
      }
    }
    try {
      for (const b of prog.end) exec(b);
    } catch (x) { if (x instanceof Exit) code = x.code; else throw x; }
  } catch (x) {
    if (x instanceof AwkError) return { out: out.join(""), err: err + x.message + "\n", code: 2 };
    if (x instanceof Break || x instanceof Continue) return { out: out.join(""), err: err + "awk: break or continue outside a loop\n", code: 2 };
    throw x;
  }
  return { out: out.join(""), err, code };
}

/**
 * js-beautify (the npm package's CLI, v1.15) on the analysis workstation: a real,
 * deterministic JavaScript formatter. It tokenizes the input (strings, template
 * literals, regex literals, numbers, comments, punctuators) and prints it with the
 * package's DEFAULT options, which are what an analyst gets with no config file:
 *
 *   indent_size 4, indent_char " ", brace_style "collapse" (`) {` on one line,
 *   `} else {`), space_after_anon_function false (`function(a) {`), keep arrays and
 *   call arguments on one line, one statement per line, one object property per
 *   line, preserve blank lines between statements, end_with_newline false.
 *
 * Flags: -s N (indent size), -t (tabs), -x (unescape printable \xNN and \uNNNN in
 * strings, like --unescape-strings), -o FILE (only under /tmp), -r (refused: the
 * evidence is read-only), -f FILE or a bare FILE, "-" or no file for stdin.
 *
 * It formats; it never runs anything. That is the point of using it on a lure.
 */
import type { Tool } from "../context";

type TokType = "word" | "string" | "template" | "number" | "regex" | "punct" | "comment" | "linecomment";
interface Tok { t: TokType; v: string; nl: number }

const PUNCT = [">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
  "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**"];
const KEYWORDS = new Set(["var", "let", "const", "return", "typeof", "new", "delete", "void", "in", "of", "instanceof", "if", "else", "for", "while", "do", "switch", "case", "default", "break", "continue", "function", "try", "catch", "finally", "throw", "with", "yield", "await", "async", "class", "extends", "import", "export", "from"]);
/** After these, a `/` starts a regex and a `{` starts an object (an expression is expected). */
const EXPR_KEYWORDS = new Set(["return", "typeof", "new", "delete", "void", "in", "of", "instanceof", "case", "throw", "yield", "await"]);
const BINARY = new Set(["=", "==", "===", "!=", "!==", "+", "-", "*", "/", "%", "<", ">", "<=", ">=", "&&", "||", "??", "&", "|", "^", "<<", ">>", ">>>",
  "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "**", "**=", "&&=", "||=", "??=", "=>", "?", ":"]);

export function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0, nl = 0;
  const prevSignificant = () => { for (let k = out.length - 1; k >= 0; k--) if (out[k].t !== "comment" && out[k].t !== "linecomment") return out[k]; return undefined; };
  const regexAllowed = () => {
    const p = prevSignificant();
    if (!p) return true;
    if (p.t === "word") return EXPR_KEYWORDS.has(p.v);
    if (p.t === "punct") return ![")", "]", "}"].includes(p.v);
    return false;
  };
  while (i < src.length) {
    const c = src[i];
    if (c === "\n") { nl++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    const start = i;
    if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      out.push({ t: "linecomment", v: src.slice(start, i).trimEnd(), nl }); nl = 0; continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      i = end === -1 ? src.length : end + 2;
      out.push({ t: "comment", v: src.slice(start, i), nl }); nl = 0; continue;
    }
    if (c === "'" || c === "\"") {
      i++;
      while (i < src.length && src[i] !== c && src[i] !== "\n") { if (src[i] === "\\") i++; i++; }
      i++;
      out.push({ t: "string", v: src.slice(start, i), nl }); nl = 0; continue;
    }
    if (c === "`") {
      i++;
      let depth = 0;
      while (i < src.length) {
        if (src[i] === "\\") { i += 2; continue; }
        if (depth === 0 && src[i] === "`") break;
        if (src[i] === "$" && src[i + 1] === "{") { depth++; i += 2; continue; }
        if (depth > 0 && src[i] === "}") depth--;
        i++;
      }
      i++;
      out.push({ t: "template", v: src.slice(start, i), nl }); nl = 0; continue;
    }
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
      const m = /^(0[xX][0-9a-fA-F_]+n?|0[oO][0-7_]+n?|0[bB][01_]+n?|(\d[\d_]*\.?[\d_]*|\.\d[\d_]*)([eE][+-]?\d+)?n?)/.exec(src.slice(i))!;
      i += m[0].length;
      out.push({ t: "number", v: m[0], nl }); nl = 0; continue;
    }
    if (/[A-Za-z_$À-￿]/.test(c) || c === "\\") {
      const m = /^(?:[A-Za-z0-9_$À-￿]|\\u[0-9a-fA-F]{4})+/.exec(src.slice(i));
      const v = m ? m[0] : c;
      i += v.length;
      out.push({ t: "word", v, nl }); nl = 0; continue;
    }
    if (c === "/" && regexAllowed()) {
      i++;
      let inClass = false;
      while (i < src.length && src[i] !== "\n") {
        if (src[i] === "\\") { i += 2; continue; }
        if (src[i] === "[") inClass = true;
        else if (src[i] === "]") inClass = false;
        else if (src[i] === "/" && !inClass) break;
        i++;
      }
      i++;
      while (i < src.length && /[a-z]/i.test(src[i])) i++;
      out.push({ t: "regex", v: src.slice(start, i), nl }); nl = 0; continue;
    }
    const p = PUNCT.find(x => src.startsWith(x, i)) ?? c;
    i += p.length;
    out.push({ t: "punct", v: p, nl }); nl = 0;
  }
  return out;
}

/** --unescape-strings: \xNN and \uNNNN that are printable ASCII become the character, when ALL escapes of the string are. */
function unescapeString(s: string): string {
  const q = s[0], body = s.slice(1, -1);
  const esc = [...body.matchAll(/\\(x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))/g)];
  if (!esc.length) return s;
  if (esc.some(m => { const n = parseInt(m[2] ?? m[3], 16); return n < 0x20 || n > 0x7e; })) return s;
  const out = body.replace(/\\\\|\\(x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))/g, (m, _a, h2, h4) => {
    if (m === "\\\\") return m;
    const ch = String.fromCharCode(parseInt(h2 ?? h4, 16));
    return ch === q || ch === "\\" ? `\\${ch}` : ch;
  });
  return q + out + q;
}

interface Ctx { kind: "block" | "object" | "paren" | "bracket" | "switch"; isFor?: boolean; ternary: number; decl?: { assigned: boolean; broke: boolean }; inCase?: boolean }

export interface BeautifyOptions { indentSize?: number; indentChar?: string; unescapeStrings?: boolean }

export function beautify(src: string, opt: BeautifyOptions = {}): string {
  const unit = (opt.indentChar ?? " ").repeat(opt.indentChar === "\t" ? 1 : opt.indentSize ?? 4);
  const toks = tokenize(src.replace(/^﻿/, ""));
  const lines: string[] = [];
  let cur = "", indent = 0, extra = 0;
  const stack: Ctx[] = [{ kind: "block", ternary: 0 }];
  const top = () => stack[stack.length - 1];
  let prev: Tok | undefined;
  /** The token before `prev`, to tell `a -b` (binary) from `= -b` (unary). */
  let prevPrev: Tok | undefined;
  let statementStart = true;
  let lastSwitch = false, pendingSwitch = false, caseLabel = false;
  const doPending: number[] = [];

  const newline = () => {
    if (cur.trim() !== "") lines.push(cur.replace(/\s+$/, ""));
    cur = "";
  };
  const blank = () => { newline(); if (lines.length && lines[lines.length - 1] !== "") lines.push(""); };
  const write = (s: string, space: boolean) => {
    if (cur === "") cur = unit.repeat(Math.max(0, indent + extra));
    else if (space && !cur.endsWith(" ")) cur += " ";
    cur += s;
  };
  const isValueEnd = (t?: Tok) => !!t && (t.t === "word" ? !KEYWORDS.has(t.v) || ["this", "super"].includes(t.v) : t.t !== "punct" ? t.t !== "comment" && t.t !== "linecomment" : [")", "]", "}"].includes(t.v));
  const unaryContext = (t?: Tok) => !t || !isValueEnd(t) && !(t.t === "word" && !KEYWORDS.has(t.v));

  for (let k = 0; k < toks.length; k++) {
    let tok = toks[k];
    const next = toks[k + 1];
    if (tok.t === "string" && opt.unescapeStrings) tok = { ...tok, v: unescapeString(tok.v) };
    const v = tok.v;
    const ctx = top();
    if (tok.nl >= 2 && statementStart && lines.length) blank();

    if (tok.t === "linecomment") {
      write(v, true); newline();
      prev = tok; continue;
    }
    if (tok.t === "comment") {
      if (tok.nl && cur.trim() !== "") newline();
      write(v, true);
      if (tok.nl || (next?.nl ?? 0) > 0) newline();
      prev = tok; continue;
    }

    if (tok.t === "punct") {
      switch (v) {
        case "{": {
          const p = prev;
          const block = !p || statementStart || (p.t === "punct" && [")", "=>", ";", "{", "}"].includes(p.v))
            || (p.t === "word" && ["else", "try", "finally", "do"].includes(p.v)) || (p.t === "word" && !KEYWORDS.has(p.v) && ctx.kind !== "paren" && prevPrev?.t === "word" && ["class", "extends"].includes(prevPrev.v));
          const sw = p?.t === "punct" && p.v === ")" && lastSwitch;
          write("{", !(p?.t === "punct" && ["(", "["].includes(p.v)) && cur.trim() !== "");
          stack.push({ kind: sw ? "switch" : block ? "block" : "object", ternary: 0 });
          lastSwitch = false;
          if (next?.t === "punct" && next.v === "}") { /* {} stays on one line */ }
          else { indent++; newline(); }
          statementStart = true;
          break;
        }
        case "}": {
          const empty = prev?.t === "punct" && prev.v === "{";
          if (!empty) { newline(); indent = Math.max(0, indent - 1); if (top().kind === "switch" && top().inCase) indent = Math.max(0, indent - 1); }
          if (top().decl?.broke) extra = Math.max(0, extra - 1);
          if (stack.length > 1) stack.pop();
          write("}", false);
          const n = next;
          const glue = n && ((n.t === "punct" && [")", ",", ";", ".", "(", "]", "?.", ":"].includes(n.v)) || (n.t === "word" && ["else", "catch", "finally"].includes(n.v))
            || (n.t === "word" && n.v === "while" && doPending.length && doPending[doPending.length - 1] === stack.length));
          if (n?.t === "word" && n.v === "while" && doPending.length && doPending[doPending.length - 1] === stack.length) doPending.pop();
          const inExpr = ["paren", "bracket", "object"].includes(top().kind);
          if (!glue && !inExpr) { newline(); statementStart = true; } else statementStart = false;
          break;
        }
        case "(": case "[": {
          const p = prev;
          const space = p ? (p.t === "word" ? (KEYWORDS.has(p.v) && !["function", "this", "super", "import"].includes(p.v)) : p.t === "punct" ? !["(", "[", ")", "]", "}", "!", "~", ".", "?.", "++", "--"].includes(p.v) && !(["-", "+"].includes(p.v) && unaryContext(prevPrev)) || (v === "[" && false) : false) : false;
          const member = v === "[" && isValueEnd(p);
          write(v, member ? false : space || (v === "[" && !!p && p.t === "punct" && [",", "=", ":", "?", "=>"].includes(p.v)));
          stack.push({ kind: v === "(" ? "paren" : "bracket", isFor: v === "(" && p?.t === "word" && p.v === "for", ternary: 0 });
          if (v === "(" && p?.t === "word" && p.v === "switch") pendingSwitch = true;
          statementStart = false;
          break;
        }
        case ")": case "]": {
          if (stack.length > 1 && ["paren", "bracket"].includes(top().kind)) stack.pop();
          write(v, false);
          if (v === ")" && pendingSwitch && top().kind !== "paren") { lastSwitch = true; pendingSwitch = false; }
          statementStart = false;
          break;
        }
        case ";": {
          write(";", false);
          if (ctx.kind === "paren" && ctx.isFor) { statementStart = false; break; }
          if (ctx.decl) { if (ctx.decl.broke) extra = Math.max(0, extra - 1); ctx.decl = undefined; }
          if (next && !(next.t === "punct" && next.v === "}") && !(next.t === "linecomment" && next.nl === 0)) newline();
          else if (next?.t === "punct" && next.v === "}") newline();
          statementStart = true;
          break;
        }
        case ",": {
          write(",", false);
          if (ctx.kind === "object") newline();
          else if (ctx.decl?.assigned && ["block", "switch"].includes(ctx.kind)) {
            if (!ctx.decl.broke) { extra++; ctx.decl.broke = true; }
            newline();
          }
          statementStart = false;
          break;
        }
        case ".": case "?.":
          write(v, false); statementStart = false; break;
        case "++": case "--": {
          const postfix = isValueEnd(prev) && !(tok.nl > 0);
          write(v, postfix ? false : !!prev && !(prev.t === "punct" && ["(", "[", "!", "~"].includes(prev.v)) && cur.trim() !== "");
          statementStart = false;
          break;
        }
        case "!": case "~":
          write(v, !!prev && !(prev.t === "punct" && ["(", "[", "!", "~", "-", "+"].includes(prev.v)) && cur.trim() !== "");
          statementStart = false;
          break;
        case "-": case "+": {
          if (unaryContext(prev)) write(v, !!prev && !(prev.t === "punct" && ["(", "[", "!", "~"].includes(prev.v)) && cur.trim() !== "");
          else write(v, true);
          statementStart = false;
          break;
        }
        case "?":
          ctx.ternary++; write("?", true); statementStart = false; break;
        case ":": {
          if (ctx.ternary > 0) { ctx.ternary--; write(":", true); }
          else if (ctx.kind === "switch" && caseLabel) { write(":", false); newline(); indent++; ctx.inCase = true; caseLabel = false; statementStart = true; break; }
          else write(":", false);
          statementStart = false;
          break;
        }
        case "=":
          if (ctx.decl) ctx.decl.assigned = true;
          write("=", true); statementStart = false; break;
        default:
          write(v, cur.trim() !== "" && !(prev?.t === "punct" && ["(", "["].includes(prev.v) && !BINARY.has(v)));
          statementStart = false;
      }
    } else {
      // words, strings, numbers, regexes, templates
      const p = prev;
      let space = cur.trim() !== "";
      if (p?.t === "punct" && ["(", "[", ".", "?.", "!", "~"].includes(p.v)) space = false;
      if (p?.t === "punct" && ["++", "--"].includes(p.v) && !isValueEnd(prevPrev)) space = false;
      if (p?.t === "punct" && ["-", "+"].includes(p.v) && unaryContext(prevPrev)) space = false;
      if (tok.t === "word" && (v === "case" || (v === "default" && next?.t === "punct" && next.v === ":")) && ctx.kind === "switch") {
        newline();
        if (ctx.inCase) indent = Math.max(0, indent - 1);
        ctx.inCase = false; caseLabel = true;
        write(v, false);
        prevPrev = p; prev = tok; statementStart = false;
        continue;
      }
      write(v, space);
      if (tok.t === "word" && ["var", "let", "const"].includes(v) && statementStart && ["block", "switch"].includes(ctx.kind)) ctx.decl = { assigned: false, broke: false };
      if (tok.t === "word" && v === "do") doPending.push(stack.length);
      statementStart = false;
    }
    prevPrev = prev;
    prev = tok;
  }
  newline();
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.join("\n");
}

const HELP = `Usage:
  js-beautify [options] <infile> [<infile> ...]
  js-beautify [options] -

CLI Options:
  -f, --file       Input file(s) (Pass '-' for stdin)
  -r, --replace    Write output in-place, replacing input
  -o, --outfile    Write output to file (default stdout)
  --type           [js|css|html] ["js"]
  -q, --quiet      Suppress logging to stdout
  -h, --help       Show this help
  -v, --version    Show the version

Beautifier Options:
  -s, --indent-size             Indentation size [4]
  -c, --indent-char             Indentation character [" "]
  -t, --indent-with-tabs        Indent with tabs, overrides -s and -c
  -x, --unescape-strings        Decode printable characters encoded in xNN notation

Every other beautifier option keeps its default on this workstation.
`;

export const jsBeautify: Tool = (args, stdin, ctx) => {
  let size = 4, tabs = false, unesc = false, outFile: string | undefined, replace = false;
  const files: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const val = () => { const x = args[++i]; if (x === undefined) throw new Error(`Missing value for ${a}`); return x; };
    try {
      if (a === "-h" || a === "--help") return { out: HELP };
      if (a === "-v" || a === "--version") return { out: "1.15.1\n" };
      if (a === "-s" || a === "--indent-size") { size = Number(val()); if (!Number.isInteger(size) || size < 0) return { out: "", err: `Error: indent-size must be a number\n`, code: 1 }; continue; }
      if (a.startsWith("--indent-size=")) { size = Number(a.slice(14)); continue; }
      if (a === "-c" || a === "--indent-char") { val(); continue; }
      if (a === "-t" || a === "--indent-with-tabs") { tabs = true; continue; }
      if (a === "-x" || a === "--unescape-strings") { unesc = true; continue; }
      if (a === "-q" || a === "--quiet") continue;
      if (a === "-o" || a === "--outfile") { outFile = val(); continue; }
      if (a === "-r" || a === "--replace") { replace = true; continue; }
      if (a === "-f" || a === "--file") { files.push(val()); continue; }
      if (a === "--type") { const t = val(); if (t !== "js") return { out: "", err: `Error: --type ${t}: only the JavaScript beautifier is installed on this workstation\n`, code: 1 }; continue; }
      if (a === "-") { files.push("-"); continue; }
      if (/^-[a-zA-Z]{2,}$/.test(a) && [...a.slice(1)].every(ch => "txq".includes(ch))) { for (const ch of a.slice(1)) { if (ch === "t") tabs = true; if (ch === "x") unesc = true; } continue; }
      if (a.startsWith("-")) return { out: "", err: `Error: Unrecognized option: ${a}\n${HELP}`, code: 1 };
      files.push(a);
    } catch (e) { return { out: "", err: `Error: ${(e as Error).message}\n`, code: 1 }; }
  }
  const opt: BeautifyOptions = { indentSize: size, indentChar: tabs ? "\t" : " ", unescapeStrings: unesc };
  const inputs: { name: string; text: string }[] = [];
  if (!files.length || files.includes("-")) {
    if (stdin === null) return { out: "", err: `Must pass a file or '-' (stdin).\n${HELP}`, code: 1 };
    inputs.push({ name: "-", text: stdin });
  }
  for (const f of files.filter(x => x !== "-")) {
    const r = ctx.read("js-beautify", f);
    if (!r.ok) return { out: "", err: `Error: Unable to open path "${f}"\n`, code: 1 };
    if (r.file.binary) return { out: "", err: `Error: ${f}: binary file, not JavaScript\n`, code: 1 };
    inputs.push({ name: f, text: r.text });
  }
  if (replace) return { out: "", err: `Error: EROFS: read-only file system, open '${inputs[0]?.name ?? ""}' (write the result to /tmp with -o instead)\n`, code: 1 };
  const text = inputs.map(x => beautify(x.text, opt)).join("\n");
  if (outFile) {
    const abs = ctx.resolve(outFile);
    const e = ctx.write(abs, text + "\n", false);
    if (e) return { out: "", err: `Error: ${e}: ${outFile}\n`, code: 1 };
    return { out: `beautified ${inputs.map(x => x.name).join(", ")} - ${outFile}\n` };
  }
  return { out: text + "\n" };
};

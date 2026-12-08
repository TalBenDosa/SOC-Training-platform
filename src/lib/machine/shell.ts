/**
 * The workstation's shell: a pure, deterministic interpreter.
 *
 *   run(line, state) => { output, state }
 *
 * Supports single/double quotes and backslash escapes, $VAR and ~, globbing
 * (* ? [..]) on paths, pipes |, lists ; && ||, and redirection: > >> to files
 * under /tmp (the session's scratch space; anywhere else is "Read-only file
 * system", like a mounted evidence image), 2>/dev/null, 2>&1, &> and < FILE.
 * Command substitution, subshells and background jobs are not available.
 */
import type { Ctx } from "./context";
import type { CmdResult, MachineImage, RunResult, ShellState } from "./types";
import { BUILTINS } from "./coreutils";
import { DOMAIN_TOOLS, domainTool } from "./tools";
import { Vfs, basename, contentOf, dirname, expandGlob, hasGlob, normalize, resolvePath } from "./vfs";

export const MAX_OUTPUT_LINES = 3000;
const MAX_TMP_CHARS = 8_000_000;

export function createShell(image: MachineImage): ShellState {
  return { image, cwd: image.cwd, history: [], tmp: {}, status: 0 };
}

/** The prompt: analyst@casebench:/cases/cold-bastion$ */
export function prompt(state: ShellState): string {
  const home = state.image.home;
  const where = state.cwd === home ? "~" : state.cwd.startsWith(home + "/") ? "~" + state.cwd.slice(home.length) : state.cwd;
  return `${state.image.user}@${state.image.host}:${where}$`;
}

// ─── Tokenizer ───────────────────────────────────────────────────────────────

type Part = { lit: string; quoted: boolean } | { v: string; quoted: boolean };
interface Word { kind: "word"; parts: Part[] }
interface Op { kind: "op"; op: string }
type Tok = Word | Op;

class ShellError extends Error {}

function tokenize(line: string): Tok[] {
  const toks: Tok[] = [];
  let cur: Part[] | null = null;
  const lit = (s: string, quoted: boolean) => {
    if (!cur) cur = [];
    const lastPart = cur[cur.length - 1];
    if (lastPart && "lit" in lastPart && lastPart.quoted === quoted) lastPart.lit += s;
    else cur.push({ lit: s, quoted });
  };
  const end = () => { if (cur) { toks.push({ kind: "word", parts: cur }); cur = null; } };
  const op = (o: string) => { end(); toks.push({ kind: "op", op: o }); };
  const readVar = (i: number, quoted: boolean): number => {
    // line[i] === "$"
    const rest = line.slice(i + 1);
    if (rest.startsWith("((")) throw new ShellError("bash: arithmetic expansion $(( )) is not available on this workstation");
    if (rest.startsWith("(")) throw new ShellError("bash: command substitution $( ) is not available on this workstation: run the inner command first, then use its output");
    let m = /^\{([A-Za-z_][A-Za-z0-9_]*|[?$#0-9])\}/.exec(rest);
    if (m) { if (!cur) cur = []; cur.push({ v: m[1], quoted }); return i + 1 + m[0].length; }
    m = /^([A-Za-z_][A-Za-z0-9_]*|[?$#0-9])/.exec(rest);
    if (m) { if (!cur) cur = []; cur.push({ v: m[1], quoted }); return i + 1 + m[0].length; }
    lit("$", quoted);
    return i + 1;
  };
  let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (c === " " || c === "\t" || c === "\n" || c === "\r") { end(); i++; continue; }
    if (c === "#" && !cur) break;
    if (c === "'") {
      const j = line.indexOf("'", i + 1);
      if (j === -1) throw new ShellError("bash: unexpected EOF while looking for matching `''");
      lit(line.slice(i + 1, j), true);
      if (!cur) cur = [];
      i = j + 1;
      continue;
    }
    if (c === "\"") {
      let j = i + 1;
      if (!cur) cur = [];
      let closed = false;
      while (j < line.length) {
        const d = line[j];
        if (d === "\"") { closed = true; j++; break; }
        if (d === "\\" && j + 1 < line.length && "$`\"\\\n".includes(line[j + 1])) { lit(line[j + 1], true); j += 2; continue; }
        if (d === "$") { j = readVar(j, true); continue; }
        if (d === "`") throw new ShellError("bash: command substitution with backquotes is not available on this workstation");
        lit(d, true);
        j++;
      }
      if (!closed) throw new ShellError("bash: unexpected EOF while looking for matching `\"'");
      i = j;
      continue;
    }
    if (c === "\\") {
      if (i + 1 < line.length) lit(line[i + 1], true);
      i += 2;
      continue;
    }
    if (c === "$") { i = readVar(i, false); continue; }
    if (c === "`") throw new ShellError("bash: command substitution with backquotes is not available on this workstation");
    if (c === "|") { if (line[i + 1] === "|") { op("||"); i += 2; } else if (line[i + 1] === "&") { op("|&"); i += 2; } else { op("|"); i++; } continue; }
    if (c === "&") {
      if (line[i + 1] === "&") { op("&&"); i += 2; continue; }
      if (line[i + 1] === ">") { op(line[i + 2] === ">" ? "&>>" : "&>"); i += line[i + 2] === ">" ? 3 : 2; continue; }
      throw new ShellError("bash: background jobs (&) are not available on this workstation");
    }
    if (c === ";") { if (line[i + 1] === ";") throw new ShellError("bash: syntax error near unexpected token `;;'"); op(";"); i++; continue; }
    if (c === ">" || c === "<") {
      // "2>" / "2>>" / "2>&1": a bare unquoted 2 right before the operator is the fd.
      const fd2 = (() => {
        const cw = cur as Part[] | null;
        if (!cw || cw.length !== 1) return false;
        const p0 = cw[0];
        return "lit" in p0 && !p0.quoted && p0.lit === "2";
      })();
      if (c === "<") {
        if (line[i + 1] === "<") throw new ShellError("bash: here-documents (<<) are not available on this workstation");
        op("<"); i++; continue;
      }
      if (fd2) cur = null;
      if (line[i + 1] === ">") { op(fd2 ? "2>>" : ">>"); i += 2; continue; }
      if (line[i + 1] === "&") {
        const m = /^>&(\d)/.exec(line.slice(i));
        if (m && fd2 && m[1] === "1") { op("2>&1"); i += 3; continue; }
        if (m && !fd2 && m[1] === "2") { op(">&2"); i += 3; continue; }
        throw new ShellError("bash: that redirection is not available on this workstation");
      }
      op(fd2 ? "2>" : ">");
      i++;
      continue;
    }
    if (c === "(" || c === ")") throw new ShellError(`bash: syntax error near unexpected token \`${c}' (subshells are not available on this workstation)`);
    lit(c, false);
    i++;
  }
  end();
  return toks;
}

// ─── Parser ──────────────────────────────────────────────────────────────────

type RedirOp = ">" | ">>" | "2>" | "2>>" | "2>&1" | "<" | "&>" | "&>>" | ">&2";
interface Redir { op: RedirOp; target?: Word }
interface Simple { words: Word[]; redirs: Redir[]; mergeErr?: boolean }
interface Item { conn: ";" | "&&" | "||" | null; pipeline: Simple[] }

function parse(toks: Tok[]): Item[] {
  const items: Item[] = [];
  let pipeline: Simple[] = [];
  let simple: Simple = { words: [], redirs: [] };
  let conn: Item["conn"] = null;
  const unexpected = (t: string) => new ShellError(`bash: syntax error near unexpected token \`${t}'`);
  const endSimple = (t: string) => {
    if (!simple.words.length && !simple.redirs.length) throw unexpected(t);
    pipeline.push(simple);
    simple = { words: [], redirs: [] };
  };
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.kind === "word") { simple.words.push(t); continue; }
    switch (t.op) {
      case "|": case "|&":
        if (t.op === "|&") simple.mergeErr = true;
        endSimple(t.op);
        break;
      case ";": case "&&": case "||":
        if (!simple.words.length && !simple.redirs.length && !pipeline.length) { if (t.op === ";" && !items.length && i === 0) throw unexpected(t.op); if (t.op !== ";") throw unexpected(t.op); break; }
        endSimple(t.op);
        items.push({ conn, pipeline });
        pipeline = [];
        conn = t.op === ";" ? ";" : t.op as "&&" | "||";
        break;
      case "2>&1": case ">&2":
        simple.redirs.push({ op: t.op });
        break;
      default: {
        const next = toks[i + 1];
        if (!next || next.kind !== "word") throw unexpected(next ? (next as Op).op : "newline");
        simple.redirs.push({ op: t.op as RedirOp, target: next });
        i++;
      }
    }
  }
  if (simple.words.length || simple.redirs.length) pipeline.push(simple);
  else if (pipeline.length) throw new ShellError("bash: syntax error: unexpected end of file");
  if (pipeline.length) items.push({ conn, pipeline });
  else if (conn === "&&" || conn === "||") throw new ShellError("bash: syntax error: unexpected end of file");
  return items;
}

// ─── Expansion ───────────────────────────────────────────────────────────────

function envOf(state: ShellState, vars: Record<string, string>): Record<string, string> {
  return {
    HOME: state.image.home, USER: state.image.user, LOGNAME: state.image.user, PWD: state.cwd, OLDPWD: state.oldpwd ?? "",
    HOSTNAME: state.image.host, SHELL: "/bin/bash", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    TERM: "xterm-256color", LANG: "C.UTF-8", TZ: "UTC", "?": String(state.status), $: "4242", "#": "0", "0": "bash",
    ...vars,
  };
}

function expandWord(w: Word, state: ShellState, vars: Record<string, string>, vfs: Vfs): string[] {
  const env = envOf(state, vars);
  let text = "", glob = "";
  let onlyUnquotedVars = true;
  w.parts.forEach((p, idx) => {
    if ("lit" in p) {
      onlyUnquotedVars = false;
      let s = p.lit;
      if (idx === 0 && !p.quoted && (s === "~" || s.startsWith("~/"))) { s = state.image.home + s.slice(1); }
      text += s;
      glob += p.quoted ? s.replace(/[\s\S]/g, ch => "\\" + ch) : s.replace(/\\/g, "\\\\");
    } else {
      if (p.quoted) onlyUnquotedVars = false;
      const v = env[p.v] ?? "";
      text += v;
      glob += v.replace(/[\s\S]/g, ch => "\\" + ch);
    }
  });
  if (onlyUnquotedVars && text === "") return [];
  if (hasGlob(glob)) return expandGlob(glob, vfs, state.cwd, state.image.home);
  return [text];
}

// ─── Execution ───────────────────────────────────────────────────────────────

const SHELL_ONLY: Record<string, string> = {
  sudo: "sudo: the analyst account has no sudo on this workstation, and reading the evidence does not need it",
  su: "su: switching users is not available on this workstation",
  vi: "the evidence is read-only: read files with less, head, tail or grep", vim: "the evidence is read-only: read files with less, head, tail or grep",
  nano: "the evidence is read-only: read files with less, head, tail or grep", emacs: "the evidence is read-only: read files with less, head, tail or grep",
  ssh: "network tools are disabled: this workstation is isolated, and the case host is evidence, not a live system",
  scp: "network tools are disabled: this workstation is isolated", curl: "network tools are disabled: this workstation is isolated (do not fetch attacker URLs from an analysis box)",
  wget: "network tools are disabled: this workstation is isolated (do not fetch attacker URLs from an analysis box)", ping: "network tools are disabled: this workstation is isolated",
  nc: "network tools are disabled: this workstation is isolated", dig: "network tools are disabled: this workstation is isolated", nslookup: "network tools are disabled: this workstation is isolated",
  python3: "python3 is not installed on this workstation: the shell tools are enough for this case", python: "python is not installed on this workstation",
  perl: "perl is not installed on this workstation", bash: "nested shells are not available: you are already in one", sh: "nested shells are not available: you are already in one",
  chmod: "the evidence is read-only", chown: "the evidence is read-only", mv: "the evidence is read-only", mkdir: "mkdir: write files straight into /tmp (sub-folders are not available)",
  man: "man: no manual pages on this workstation: type 'help', or '<command> --help'",
  journalctl: "journalctl: this is an analysis workstation, not the case host: the case's logs are files under /cases",
  systemctl: "systemctl: this is an analysis workstation, not the case host",
};

function makeCtx(state: ShellState, vfs: Vfs, tty: boolean, setVfs: () => Vfs): Ctx {
  const resolve = (p: string) => resolvePath(state.cwd, p, state.image.home);
  const ctx: Ctx = {
    image: state.image, vfs, state, cwd: state.cwd, home: state.image.home, tty,
    now: new Date(state.image.now ?? "2026-01-01T00:00:00Z"),
    resolve,
    read(cmd, operand) {
      const abs = resolve(operand);
      if (ctx.vfs.isDir(abs)) return { ok: false, err: `${cmd}: ${operand}: Is a directory` };
      const f = ctx.vfs.file(abs);
      if (!f) return { ok: false, err: `${cmd}: ${operand}: No such file or directory` };
      return { ok: true, text: contentOf(f), file: f, abs };
    },
    write(abs, text, append) {
      const r = writeFile(state, ctx.vfs, abs, text, append);
      ctx.vfs = setVfs();
      return r;
    },
    setCwd(abs) { state.oldpwd = state.cwd; state.cwd = abs; ctx.cwd = abs; },
  };
  return ctx;
}

function writeFile(state: ShellState, vfs: Vfs, abs: string, text: string, append: boolean): string | null {
  if (abs === "/dev/null") return null;
  if (vfs.isDir(abs)) return "Is a directory";
  const parent = dirname(abs);
  if (!vfs.isDir(parent)) return "No such file or directory";
  if (!(abs.startsWith("/tmp/"))) return "Read-only file system";
  const prev = state.tmp[abs] ?? "";
  const next = append ? prev + text : text;
  const total = Object.values(state.tmp).reduce((a, s) => a + s.length, 0) - prev.length + next.length;
  if (total > MAX_TMP_CHARS) return "No space left on device";
  state.tmp[abs] = next;
  return null;
}

function scratchCmd(name: string, args: string[], state: ShellState, vfs: Vfs): CmdResult | null {
  const resolve = (p: string) => resolvePath(state.cwd, p, state.image.home);
  if (name === "rm") {
    const ops = args.filter(a => !a.startsWith("-"));
    if (!ops.length) return { out: "", err: "rm: missing operand\nTry 'rm --help' for more information.\n", code: 1 };
    let err = "";
    for (const op of ops) {
      const abs = resolve(op);
      if (abs.startsWith("/tmp/") && Object.prototype.hasOwnProperty.call(state.tmp, abs)) delete state.tmp[abs];
      else if (!vfs.exists(abs)) err += `rm: cannot remove '${op}': No such file or directory\n`;
      else err += `rm: cannot remove '${op}': Read-only file system\n`;
    }
    return { out: "", err, code: err ? 1 : 0 };
  }
  if (name === "touch") {
    let err = "";
    for (const op of args.filter(a => !a.startsWith("-"))) {
      const abs = resolve(op);
      if (vfs.exists(abs)) { if (!abs.startsWith("/tmp/")) err += `touch: cannot touch '${op}': Read-only file system\n`; continue; }
      const e = writeFile(state, vfs, abs, "", true);
      if (e) err += `touch: cannot touch '${op}': ${e}\n`;
    }
    return { out: "", err, code: err ? 1 : 0 };
  }
  if (name === "cp") {
    const ops = args.filter(a => !a.startsWith("-"));
    if (ops.length !== 2) return { out: "", err: "cp: copy one file at a time here: cp SOURCE /tmp/NAME\n", code: 1 };
    const src = resolve(ops[0]);
    if (vfs.isDir(src)) return { out: "", err: `cp: -r not specified; omitting directory '${ops[0]}'\n`, code: 1 };
    const f = vfs.file(src);
    if (!f) return { out: "", err: `cp: cannot stat '${ops[0]}': No such file or directory\n`, code: 1 };
    let dest = resolve(ops[1]);
    if (vfs.isDir(dest)) dest = normalize(`${dest}/${basename(src)}`);
    const e = writeFile(state, vfs, dest, contentOf(f), false);
    return e ? { out: "", err: `cp: cannot create regular file '${ops[1]}': ${e}\n`, code: 1 } : { out: "" };
  }
  return null;
}

function commandNames(image: MachineImage): string[] {
  return [...Object.keys(BUILTINS), ...(image.tools ?? []).filter(t => t in DOMAIN_TOOLS), "rm", "touch", "cp", "which", "export", "unset"].sort();
}

function capOutput(text: string): string {
  const lines = text.split("\n");
  if (lines.length <= MAX_OUTPUT_LINES + 1) return text;
  const more = lines.length - MAX_OUTPUT_LINES - (lines[lines.length - 1] === "" ? 1 : 0);
  return lines.slice(0, MAX_OUTPUT_LINES).join("\n") + `\n[output truncated: ${more} more lines. Narrow it with grep, head or tail, or save it with > /tmp/out.txt]\n`;
}

export function run(line: string, prev: ShellState): RunResult {
  const state: ShellState = { ...prev, history: [...prev.history], tmp: { ...prev.tmp } };
  const vars: Record<string, string> = { ...(prev.vars ?? {}) };
  if (!line.trim()) return { output: "", state };
  state.history.push(line.replace(/\s+$/, ""));
  let items: Item[];
  try { items = parse(tokenize(line)); }
  catch (e) {
    if (e instanceof ShellError) { state.status = 2; return { output: e.message, state }; }
    throw e;
  }
  let terminal = "";
  let clear = false;
  let vfs = new Vfs(state.image, state.tmp);
  const refresh = () => (vfs = new Vfs(state.image, state.tmp));

  for (const item of items) {
    if (item.conn === "&&" && state.status !== 0) continue;
    if (item.conn === "||" && state.status === 0) continue;
    let stdin: string | null = null;
    item.pipeline.forEach((simple, idx) => {
      const isLast = idx === item.pipeline.length - 1;
      const argv = simple.words.flatMap(w => expandWord(w, state, vars, vfs));
      // Assignments: NAME=value (alone on the command line).
      if (argv.length && argv.every(a => /^[A-Za-z_][A-Za-z0-9_]*=/.test(a))) {
        for (const a of argv) { const k = a.slice(0, a.indexOf("=")); vars[k] = a.slice(a.indexOf("=") + 1); }
        state.status = 0;
        return;
      }
      // Redirections first: a bad target means the command does not run.
      let outTarget: { abs: string; shown: string; append: boolean } | null = null;
      let errTarget: { abs: string; shown: string; append: boolean } | null = null;
      let errToOut = !!simple.mergeErr, outToErr = false;
      let redirError = "";
      for (const r of simple.redirs) {
        if (r.op === "2>&1") { errToOut = true; continue; }
        if (r.op === ">&2") { outToErr = true; continue; }
        const t = expandWord(r.target!, state, vars, vfs);
        if (t.length !== 1) { redirError = `bash: ${r.target!.parts.map(p => ("lit" in p ? p.lit : "$" + p.v)).join("")}: ambiguous redirect`; break; }
        const abs = resolvePath(state.cwd, t[0], state.image.home);
        if (r.op === "<") {
          if (vfs.isDir(abs)) { redirError = `bash: ${t[0]}: Is a directory`; break; }
          const f = vfs.file(abs);
          if (!f) { redirError = `bash: ${t[0]}: No such file or directory`; break; }
          stdin = contentOf(f);
          continue;
        }
        const target = { abs, shown: t[0], append: r.op.endsWith(">>") };
        // Truncate/create now, like bash, so the error shows before the command runs.
        const e = writeFile(state, vfs, abs, target.append ? "" : "", true);
        if (!target.append && !e && abs !== "/dev/null") state.tmp[abs] = "";
        if (e) { redirError = `bash: ${t[0]}: ${e}`; break; }
        refresh();
        if (r.op === ">" || r.op === ">>") outTarget = target;
        else if (r.op === "2>" || r.op === "2>>") errTarget = target;
        else { outTarget = target; errToOut = true; }
      }
      if (redirError) {
        terminal += redirError + "\n";
        state.status = 1;
        stdin = isLast ? null : "";
        return;
      }
      if (!argv.length) { state.status = 0; stdin = isLast ? null : ""; return; }
      const [name, ...args] = argv;
      const tty = isLast && !outTarget;
      let res: CmdResult;
      const builtin = Object.prototype.hasOwnProperty.call(BUILTINS, name) ? BUILTINS[name] : null;
      const tool = builtin ? null : domainTool(state.image, name);
      const ctx = makeCtx(state, vfs, tty, refresh);
      try {
        if (name === "which" || name === "type") {
          const known = commandNames(state.image);
          const outs = args.map(a => known.includes(a) ? (name === "type" ? `${a} is /usr/bin/${a}` : `/usr/bin/${a}`) : null);
          res = { out: outs.filter(Boolean).map(o => o + "\n").join(""), err: args.filter((_a, k) => !outs[k]).map(a => name === "type" ? `bash: type: ${a}: not found\n` : "").join(""), code: outs.every(Boolean) ? 0 : 1 };
        } else if (name === "export") {
          for (const a of args) { const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(a); if (m) vars[m[1]] = m[2]; }
          res = { out: "" };
        } else if (name === "unset") {
          for (const a of args) delete vars[a];
          res = { out: "" };
        } else if (builtin) res = args.includes("--help") ? { out: `${name}: the options this workstation supports are listed by 'help'.\n` } : builtin(args, stdin, ctx);
        else if (tool) res = tool(args, stdin, ctx);
        else res = scratchCmd(name, args, state, vfs)
          ?? (SHELL_ONLY[name] ? { out: "", err: `${SHELL_ONLY[name]}\n`, code: 1 } : { out: "", err: `bash: ${name}: command not found\n`, code: 127 });
      } catch (e) {
        res = { out: "", err: `${name}: ${(e as Error).message}\n`, code: 1 };
      }
      refresh();
      if (res.clear) { clear = true; terminal = ""; }
      let out = res.out;
      let err = res.err ?? "";
      if (outToErr) { err += out; out = ""; }
      if (errToOut) { out = err + out; err = ""; }
      if (errTarget) {
        const e = writeFile(state, vfs, errTarget.abs, err, true);
        err = e ? `bash: ${errTarget.shown}: ${e}\n` : "";
      }
      if (outTarget) {
        const e = writeFile(state, vfs, outTarget.abs, out, true);
        if (e) err += `bash: ${outTarget.shown}: ${e}\n`;
        out = "";
      }
      refresh();
      terminal += err;
      if (isLast) terminal += out;
      else stdin = out;
      state.status = res.code ?? 0;
    });
  }
  state.vars = vars;
  const output = capOutput(terminal).replace(/\n$/, "");
  return clear ? { output, state, clear: true } : { output, state };
}

// ─── Tab completion ──────────────────────────────────────────────────────────

/**
 * Completes the last word of `line`: a command name at the start of a command,
 * otherwise a path. Returns the new line and, when ambiguous, the candidates.
 */
export function complete(line: string, state: ShellState): { line: string; options: string[] } {
  const m = /(^|[\s|;&<>])([^\s|;&<>]*)$/.exec(line);
  const raw = m ? m[2] : "";
  // A path with $ in it ('C/$MFT') is completed inside single quotes, so the shell does not expand it.
  const quoted = raw.startsWith("'") && !raw.slice(1).includes("'");
  const word = quoted ? raw.slice(1) : raw;
  const before = line.slice(0, line.length - raw.length);
  const q = (text: string, end: "open" | "close") => (quoted || text.includes("$") ? `'${text}${end === "close" ? "'" : ""}` : text);
  if (quoted || word.includes("$")) {
    const vfs0 = new Vfs(state.image, state.tmp);
    const slash = word.lastIndexOf("/");
    const dirPart = slash === -1 ? "" : word.slice(0, slash + 1);
    const abs = resolvePath(state.cwd, dirPart || ".", state.image.home);
    const c = vfs0.isDir(abs) ? vfs0.list(abs).filter(n => n.startsWith(word.slice(slash + 1))).map(n => ({ text: dirPart + n, dir: vfs0.isDir(normalize(`${abs}/${n}`)) })) : [];
    if (!c.length) return { line, options: [] };
    if (c.length === 1) return { line: before + (c[0].dir ? q(c[0].text + "/", "open") : q(c[0].text, "close") + " "), options: [] };
    let common = c[0].text;
    for (const x of c) while (!x.text.startsWith(common)) common = common.slice(0, -1);
    return { line: before + q(common.length > word.length ? common : word, "open"), options: c.map(x => x.text.slice(x.text.lastIndexOf("/") + 1) + (x.dir ? "/" : "")) };
  }
  const firstWord = before.trim() === "" || /[|;&]\s*$/.test(before);
  const vfs = new Vfs(state.image, state.tmp);
  let cands: { text: string; dir: boolean }[] = [];
  if (firstWord && !word.includes("/")) {
    cands = commandNames(state.image).filter(c => c.startsWith(word)).map(c => ({ text: c, dir: false }));
  } else {
    const slash = word.lastIndexOf("/");
    const dirPart = slash === -1 ? "" : word.slice(0, slash + 1);
    const prefix = word.slice(slash + 1);
    const abs = resolvePath(state.cwd, dirPart || ".", state.image.home);
    if (vfs.isDir(abs)) {
      cands = vfs.list(abs)
        .filter(n => n.startsWith(prefix) && (prefix.startsWith(".") || !n.startsWith(".")))
        .map(n => ({ text: dirPart + n, dir: vfs.isDir(normalize(`${abs}/${n}`)) }));
    }
  }
  if (!cands.length) return { line, options: [] };
  if (cands.length === 1) {
    const t = cands[0].text + (cands[0].dir ? "/" : "");
    return { line: before + (t.includes("$") ? q(t, cands[0].dir ? "open" : "close") : t) + (cands[0].dir ? "" : " "), options: [] };
  }
  let common = cands[0].text;
  for (const c of cands) while (!c.text.startsWith(common)) common = common.slice(0, -1);
  const short = (t: string) => t.slice(t.lastIndexOf("/", t.length - 2) + 1) ;
  return { line: before + (common.length > word.length ? common : word), options: cands.map(c => short(c.text) + (c.dir ? "/" : "")) };
}

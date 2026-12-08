/**
 * The workstation's built-in commands, each a pure function over the context.
 * Output formats and error messages follow GNU coreutils, grep, findutils,
 * mawk and file as Ubuntu 22.04 ships them, as closely as is practical.
 */
import type { Ctx } from "./context";
import type { CmdResult, MachineFile } from "./types";
import { parseOpts, has, last, all, type Parsed } from "./opts";
import { compilePosix } from "./regex";
import { runAwk, sprintf } from "./awk";
import { base64Decode, base64Encode, bytesToUtf8, fileBytes, latin1, md5, sha1, sha256, utf8 } from "./bytes";
import { contentOf, isBinary, lsCompare, normalize, basename, dirname, escapeRe } from "./vfs";
import { strftime, dateDefault, parseDateArg } from "./time";

type Cmd = (args: string[], stdin: string | null, ctx: Ctx) => CmdResult;

// ─── Helpers ─────────────────────────────────────────────────────────────────

export function splitLines(text: string): string[] {
  if (text === "") return [];
  const l = text.split("\n");
  if (l[l.length - 1] === "") l.pop();
  return l;
}
const joinLines = (l: string[]) => l.map(x => x + "\n").join("");
const usageErr = (cmd: string, msg: string, code = 1): CmdResult => ({ out: "", err: `${msg}\nTry '${cmd} --help' for more information.\n`, code });
const isGz = (p: string) => /\.gz$/.test(p);

interface Input { name: string; text: string; file?: MachineFile; abs?: string }

/**
 * The inputs of a filter: its file operands, or stdin when there are none ("-" is stdin too).
 * `fmt` words the error the way the command does.
 */
function inputs(cmd: string, operands: string[], stdin: string | null, ctx: Ctx, fmt: (op: string, why: string) => string = (op, why) => `${cmd}: ${op}: ${why}`): { list: Input[]; err: string } {
  const list: Input[] = [];
  let err = "";
  const ops = operands.length ? operands : ["-"];
  for (const op of ops) {
    if (op === "-") { list.push({ name: "(standard input)", text: stdin ?? "" }); continue; }
    const abs = ctx.resolve(op);
    if (ctx.vfs.isDir(abs)) { err += fmt(op, "Is a directory") + "\n"; continue; }
    const f = ctx.vfs.file(abs);
    if (!f) { err += fmt(op, "No such file or directory") + "\n"; continue; }
    list.push({ name: op, text: contentOf(f), file: f, abs });
  }
  return { list, err };
}

function ownerGroup(owner: string | undefined): [string, string] {
  const o = owner ?? "root:root";
  const [u, g] = o.split(":");
  return [u, g ?? u];
}

function sizeOf(f: MachineFile): number {
  return f.size ?? (isBinary(f) ? contentOf(f).length : utf8(f.content).length);
}

function human(n: number): string {
  if (n < 1024) return String(n);
  const units = ["K", "M", "G", "T"];
  let v = n, i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < units.length - 1);
  return v < 10 ? `${(Math.ceil(v * 10) / 10).toFixed(1)}${units[i]}` : `${Math.ceil(v)}${units[i]}`;
}

/** The binary-file notice the workstation prints instead of raw bytes. */
function binaryNotice(cmd: string, name: string, gz: boolean): string {
  return gz
    ? `${cmd}: ${name}: gzip-compressed file, not shown (read it with zcat, zgrep or zless)\n`
    : `${cmd}: ${name}: binary file, not shown (try strings, xxd, file, or the tool that reads this format)\n`;
}

// ─── help ────────────────────────────────────────────────────────────────────

export const HELP_LINES: [string, string][] = [
  ["pwd, cd, ls [-lahRtSr1dcu] [--full-time]", "where you are, move, list (ls -la shows owners, sizes and times; -c change time, -u access time)"],
  ["cat, less, more, head, tail", "print files; head/tail -n N, tail -n +N"],
  ["zcat, zgrep, zless", "read and search .gz files (rotated logs)"],
  ["grep [-ivcnowEFrlhHABCmx] [-e P]", "search lines (egrep = grep -E, fgrep = grep -F)"],
  ["wc [-lwc]", "count lines, words, bytes"],
  ["sort [-nrufh] [-k N[,M]] [-t C]", "sort lines (sort -nr for biggest first)"],
  ["uniq [-cdu]", "collapse repeated adjacent lines (sort first); -c counts"],
  ["cut -d C -f LIST / -c LIST", "pick fields or characters"],
  ["tr [-ds] SET1 [SET2]", "translate or delete characters"],
  ["awk [-F FS] [-v V=X] 'PROGRAM'", "fields, patterns, counting: awk '{print $1}'"],
  ["sed [-nE] 'Np' / 's/A/B/g'", "print lines or substitute text"],
  ["find [PATH] -name/-type/-newer/-newermt/-newerct/-mmin/-cmin", "find files by name, type or time (m modified, c changed)"],
  ["file, stat [-c FMT], strings [-n N], xxd [-l N]", "what a file is, its metadata and times, its printable text, its bytes"],
  ["sha256sum, sha1sum, md5sum", "hash files"],
  ["base64 [-d]", "encode or decode base64"],
  ["echo, printf, date [-d D] [+FMT]", "print text; dates in UTC"],
  ["history, clear, whoami, hostname, id, uname -a", "session and system"],
  ["tee FILE, > FILE, >> FILE", "save output (only under /tmp: the evidence is read-only)"],
];

const help: Cmd = (_a, _s, ctx) => {
  const tools = (ctx.image.tools ?? []);
  const w = 46;
  let out = "Commands on this workstation (pipes |, ; && ||, quotes, globs * ? and > /tmp/file work):\n\n";
  out += HELP_LINES.map(([c, d]) => `  ${c.padEnd(w)} ${d}`).join("\n") + "\n";
  if (tools.length) out += `\nCase tools:\n  ${tools.join(", ")}\n`;
  out += "\nKeys: Up/Down history, Tab completes paths, Ctrl+L clears.\n";
  return { out };
};

// ─── Navigation and listing ──────────────────────────────────────────────────

const pwd: Cmd = (_a, _s, ctx) => ({ out: ctx.cwd + "\n" });

const cd: Cmd = (args, _s, ctx) => {
  const ops = args.filter(a => a !== "--");
  if (ops.length > 1) return { out: "", err: "bash: cd: too many arguments\n", code: 1 };
  let target = ops[0] ?? ctx.home;
  if (target === "-") {
    if (!ctx.state.oldpwd) return { out: "", err: "bash: cd: OLDPWD not set\n", code: 1 };
    target = ctx.state.oldpwd;
    const abs = ctx.resolve(target);
    ctx.setCwd(abs);
    return { out: abs + "\n" };
  }
  const abs = ctx.resolve(target);
  if (ctx.vfs.isFile(abs)) return { out: "", err: `bash: cd: ${target}: Not a directory\n`, code: 1 };
  if (!ctx.vfs.isDir(abs)) return { out: "", err: `bash: cd: ${target}: No such file or directory\n`, code: 1 };
  ctx.setCwd(abs);
  return { out: "" };
};

/**
 * A file's metadata. mtime/atime/ctime/birth are milliseconds; `exactTimes` holds the ISO
 * strings (with any fractional seconds) when the image recorded atime, ctime or birth, so
 * stat can print them to the nanosecond like ext4 does.
 */
interface Entry {
  name: string; abs: string; dir: boolean; mode: string; owner: string; group: string; size: number; mtime: number; nlink: number;
  atime: number; ctime: number; birth: number | null; exactTimes?: { m?: string; a?: string; c?: string; w?: string };
}

function timesOf(m: { mtime?: string; atime?: string; ctime?: string; birth?: string }, fallback: number) {
  const mtime = m.mtime ? Date.parse(m.mtime) : fallback;
  const exact = m.atime || m.ctime || m.birth ? { m: m.mtime, a: m.atime ?? m.mtime, c: m.ctime ?? m.mtime, w: m.birth } : undefined;
  return { mtime, atime: m.atime ? Date.parse(m.atime) : mtime, ctime: m.ctime ? Date.parse(m.ctime) : mtime, birth: m.birth ? Date.parse(m.birth) : null, exactTimes: exact };
}

function statEntry(ctx: Ctx, abs: string, name: string): Entry | null {
  const fallback = Date.parse(ctx.image.now ?? "2026-01-01T00:00:00Z");
  if (ctx.vfs.isDir(abs)) {
    const m = ctx.vfs.dirMeta(abs);
    const [owner, group] = ownerGroup(m.owner);
    const subdirs = ctx.vfs.list(abs).filter(c => ctx.vfs.isDir(normalize(`${abs}/${c}`))).length;
    return { name, abs, dir: true, mode: m.mode ?? "drwxr-xr-x", owner, group, size: 4096, nlink: 2 + subdirs, ...timesOf(m, fallback) };
  }
  const f = ctx.vfs.file(abs);
  if (!f) return null;
  const [owner, group] = ownerGroup(f.owner);
  return { name, abs, dir: false, mode: f.mode ?? "-rw-r--r--", owner, group, size: sizeOf(f), nlink: 1, ...timesOf(f, fallback) };
}

function lsDate(ms: number, now: number): string {
  const d = new Date(ms);
  const sixMonths = 15778476000;
  return now - ms > sixMonths || ms - now > 3600000 ? strftime("%b %e  %Y", d) : strftime("%b %e %H:%M", d);
}

/** The nine fractional digits of an ISO time ("...:54.318842113Z" -> "318842113"); zeros when it has none. */
function nanos(iso: string | undefined, ms: number): string {
  const m = iso ? /\.(\d+)/.exec(iso) : null;
  return m ? m[1].slice(0, 9).padEnd(9, "0") : String(((ms % 1000) + 1000) % 1000).padStart(3, "0") + "000000";
}

/** ls --full-time and stat: "2026-11-23 03:27:12.441829112 +0000". */
function fullIso(ms: number, iso?: string): string {
  return `${strftime("%Y-%m-%d %H:%M:%S", new Date(ms))}.${nanos(iso, ms)} +0000`;
}

function columns(names: string[], width = 80): string {
  if (!names.length) return "";
  for (let cols = Math.min(names.length, Math.floor(width / 3)); cols >= 1; cols--) {
    const rows = Math.ceil(names.length / cols);
    const used = Math.ceil(names.length / rows);
    const widths: number[] = [];
    for (let c = 0; c < used; c++) widths.push(Math.max(...names.slice(c * rows, c * rows + rows).map(n => n.length)));
    const total = widths.reduce((a, w) => a + w, 0) + 2 * (used - 1);
    if (total <= width || cols === 1) {
      const lines: string[] = [];
      for (let r = 0; r < rows; r++) {
        let line = "";
        for (let c = 0; c < used; c++) {
          const n = names[c * rows + r];
          if (n === undefined) continue;
          line += c === used - 1 || names[(c + 1) * rows + r] === undefined ? n : n.padEnd(widths[c] + 2);
        }
        lines.push(line.replace(/\s+$/, ""));
      }
      return joinLines(lines);
    }
  }
  return joinLines(names);
}

const ls: Cmd = (args, _s, ctx) => {
  const p = parseOpts("ls", args, { flags: "laRhtrSd1AFicu", long: { all: "a", "almost-all": "A", recursive: "R", "human-readable": "h", reverse: "r", directory: "d", classify: "F", "full-time": "T" } });
  if (p.error) return usageErr("ls", p.error, 2);
  const fullTime = has(p, "T");
  const long = has(p, "l") || fullTime, showAll = has(p, "a"), almost = has(p, "A"), rec = has(p, "R"), hum = has(p, "h");
  const byTime = has(p, "t"), bySize = has(p, "S"), rev = has(p, "r"), dirSelf = has(p, "d"), one = has(p, "1"), classify = has(p, "F");
  // -c shows (and with -t sorts by) the inode change time, -u the access time; the last one given wins.
  const which = [...p.list].reverse().find(([k]) => k === "c" || k === "u")?.[0];
  const timeOf = (e: Entry) => (which === "c" ? e.ctime : which === "u" ? e.atime : e.mtime);
  // GNU ls: -c or -u without -l (and with no other sort) also sorts by that time; with -l alone it sorts by name.
  const sortTime = byTime || (which !== undefined && !long && !bySize);
  const exactOf = (e: Entry) => (which === "c" ? e.exactTimes?.c : which === "u" ? e.exactTimes?.a : e.exactTimes?.m);
  const now = ctx.now.getTime();
  let err = "", code = 0;
  const ops = p.operands.length ? p.operands : ["."];

  const order = (es: Entry[]) => {
    const sorted = [...es].sort((a, b) => {
      if (sortTime && timeOf(a) !== timeOf(b)) return timeOf(b) - timeOf(a);
      if (bySize && a.size !== b.size) return b.size - a.size;
      return lsCompare(a.name, b.name);
    });
    return rev ? sorted.reverse() : sorted;
  };
  const label = (e: Entry) => e.name + (classify && e.dir ? "/" : classify && /x/.test(e.mode) ? "*" : "");
  const render = (es: Entry[], total: boolean): string => {
    if (!long) return ctx.tty && !one ? columns(es.map(label)) : joinLines(es.map(label));
    const wl = Math.max(...es.map(e => String(e.nlink).length), 1);
    const wo = Math.max(...es.map(e => e.owner.length), 1);
    const wg = Math.max(...es.map(e => e.group.length), 1);
    const sz = (e: Entry) => (hum ? human(e.size) : String(e.size));
    const ws = Math.max(...es.map(e => sz(e).length), 1);
    let out = "";
    if (total) {
      const kb = es.reduce((a, e) => a + (e.dir ? 4 : Math.ceil(e.size / 4096) * 4), 0);
      out += `total ${hum ? human(kb * 1024) : kb}\n`;
    }
    const date = (e: Entry) => (fullTime ? fullIso(timeOf(e), exactOf(e)) : lsDate(timeOf(e), now));
    for (const e of es) out += `${e.mode} ${String(e.nlink).padStart(wl)} ${e.owner.padEnd(wo)} ${e.group.padEnd(wg)} ${sz(e).padStart(ws)} ${date(e)} ${label(e)}\n`;
    return out;
  };
  const listDir = (abs: string): Entry[] => {
    const names = ctx.vfs.list(abs).filter(n => showAll || almost || !n.startsWith("."));
    const es = names.map(n => statEntry(ctx, normalize(`${abs}/${n}`), n)).filter((e): e is Entry => !!e);
    if (showAll) {
      const dot = statEntry(ctx, abs, "."), dotdot = statEntry(ctx, dirname(abs), "..");
      return [dot!, dotdot!, ...order(es)];
    }
    return order(es);
  };

  const files: Entry[] = [];
  const dirs: { shown: string; abs: string }[] = [];
  for (const op of ops) {
    const abs = ctx.resolve(op);
    const e = statEntry(ctx, abs, op);
    if (!e) { err += `ls: cannot access '${op}': No such file or directory\n`; code = 2; continue; }
    if (e.dir && !dirSelf) dirs.push({ shown: op, abs });
    else files.push(e);
  }
  const blocks: string[] = [];
  if (files.length) blocks.push(render(order(files), false));
  const header = dirs.length + files.length > 1 || rec;
  const walk = (shown: string, abs: string) => {
    const es = listDir(abs);
    blocks.push((header ? `${shown}:\n` : "") + render(es, true));
    if (rec) for (const e of es) if (e.dir && e.name !== "." && e.name !== "..") walk(shown === "/" ? `/${e.name}` : `${shown}/${e.name}`, e.abs);
  };
  for (const d of order(dirs.map(d => ({ ...statEntry(ctx, d.abs, d.shown)!, name: d.shown })))) walk(d.name, d.abs);
  return { out: blocks.join("\n"), err, code };
};

// ─── Reading files ───────────────────────────────────────────────────────────

function catLike(cmd: string, zmode: boolean): Cmd {
  return (args, stdin, ctx) => {
    const p = parseOpts(cmd, args, { flags: "nAvETbsf", long: { number: "n" } });
    if (p.error) return usageErr(cmd, p.error);
    const { list, err: e0 } = inputs(cmd, p.operands, stdin, ctx);
    let err = e0, out = "";
    for (const inp of list) {
      if (inp.file) {
        if (zmode && !isGz(inp.name) && !isBinary(inp.file)) { out += inp.text; continue; }
        if (zmode && !isGz(inp.name)) { err += `gzip: ${inp.name}: not in gzip format\n`; continue; }
        if (!zmode && (isGz(inp.name) || isBinary(inp.file))) { err += binaryNotice(cmd, inp.name, isGz(inp.name)); continue; }
      }
      out += inp.text;
    }
    if (has(p, "n")) out = joinLines(splitLines(out).map((l, i) => `${String(i + 1).padStart(6)}\t${l}`));
    return { out, err, code: err ? 1 : 0 };
  };
}

function headTail(cmd: "head" | "tail"): Cmd {
  return (args, stdin, ctx) => {
    const p = parseOpts(cmd, args, { flags: "qvfF", values: "nc", numeric: true, long: { "lines=": "n", "bytes=": "c", quiet: "q", verbose: "v", follow: "f" } });
    if (p.error) return usageErr(cmd, p.error);
    let spec = last(p, "n") ?? p.num ?? "10";
    const bytes = last(p, "c");
    const fromStart = cmd === "tail" && spec.startsWith("+");
    if (!/^[+-]?\d+$/.test(bytes ?? spec)) return { out: "", err: `${cmd}: invalid number of ${bytes ? "bytes" : "lines"}: '${bytes ?? spec}'\n`, code: 1 };
    spec = spec.replace(/^\+/, "");
    const n = Number(spec);
    const { list, err: e0 } = inputs(cmd, p.operands, stdin, ctx, (op, why) => why === "Is a directory" ? `${cmd}: error reading '${op}': Is a directory` : `${cmd}: cannot open '${op}' for reading: ${why}`);
    let err = e0, out = "";
    const multi = (list.length > 1 || has(p, "v")) && !has(p, "q");
    list.forEach((inp, i) => {
      if (multi) out += `${i ? "\n" : ""}==> ${inp.name} <==\n`;
      if (inp.file && (isGz(inp.name) || isBinary(inp.file))) { err += binaryNotice(cmd, inp.name, isGz(inp.name)); return; }
      if (bytes !== undefined) {
        const b = Number(bytes.replace(/^\+/, ""));
        if (cmd === "head") out += inp.text.slice(0, b);
        else out += bytes.startsWith("+") ? inp.text.slice(Math.max(0, b - 1)) : b === 0 ? "" : inp.text.slice(-Math.abs(b));
        return;
      }
      const lines = splitLines(inp.text);
      let pick: string[];
      if (cmd === "head") pick = n < 0 || spec.startsWith("-") ? lines.slice(0, Math.max(0, lines.length - Math.abs(n))) : lines.slice(0, n);
      else pick = fromStart ? lines.slice(Math.max(0, n - 1)) : n === 0 ? [] : lines.slice(-Math.abs(n));
      out += joinLines(pick);
    });
    return { out, err, code: err ? 1 : 0 };
  };
}

// ─── grep ────────────────────────────────────────────────────────────────────

function grepLike(cmd: string, mode: "G" | "E" | "F", zmode: boolean): Cmd {
  return (args, stdin, ctx) => {
    const p = parseOpts(cmd, args, {
      flags: "ivcnowEFGPhHrRlLsxqaIyZ",
      values: "efmABC",
      numeric: true,
      long: {
        "ignore-case": "i", "invert-match": "v", count: "c", "line-number": "n", "only-matching": "o", "word-regexp": "w",
        "extended-regexp": "E", "fixed-strings": "F", "basic-regexp": "G", "perl-regexp": "P", "no-filename": "h", "with-filename": "H",
        recursive: "r", "dereference-recursive": "R", "files-with-matches": "l", "files-without-match": "L", "no-messages": "s",
        "line-regexp": "x", quiet: "q", silent: "q", text: "a", "regexp=": "e", "file=": "f", "max-count=": "m",
        "after-context=": "A", "before-context=": "B", "context=": "C", "color=": "_", "colour=": "_", color: "_", colour: "_", "include=": "+", "exclude=": "-",
      },
    });
    if (p.error) return { out: "", err: `${p.error}\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n`, code: 2 };
    let flavour = mode;
    for (const [k] of p.list) if (k === "E") flavour = "E"; else if (k === "F") flavour = "F"; else if (k === "G") flavour = "G";
    const perl = has(p, "P");
    const ops = [...p.operands];
    let patterns = all(p, "e");
    if (has(p, "f")) return { out: "", err: `${cmd}: -f is not available on this workstation: use -e for each pattern\n`, code: 2 };
    if (!patterns.length) {
      if (!ops.length) return { out: "", err: "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", code: 2 };
      patterns = [ops.shift()!];
    }
    const pats = patterns.flatMap(x => x.split("\n"));
    const icase = has(p, "i") || has(p, "y");
    const res: RegExp[] = [];
    for (const pat of pats) {
      const r = compilePosix(pat, { extended: flavour === "E", fixed: flavour === "F", perl, icase, word: has(p, "w"), line: has(p, "x") });
      if (r instanceof Error) return { out: "", err: `${cmd}: ${r.message}\n`, code: 2 };
      res.push(r);
    }
    const globalRes = res.map(r => new RegExp(r.source, r.flags + "g"));
    const invert = has(p, "v"), count = has(p, "c"), num = has(p, "n"), only = has(p, "o"), quiet = has(p, "q");
    const listFiles = has(p, "l"), listMissing = has(p, "L"), noMsg = has(p, "s"), text = has(p, "a");
    const recursive = has(p, "r") || has(p, "R");
    const maxCount = last(p, "m") !== undefined ? Number(last(p, "m")) : Infinity;
    const ctxN = (k: string) => { const v = last(p, k); return v !== undefined ? Number(v) : undefined; };
    const after = ctxN("A") ?? ctxN("C") ?? (p.num !== undefined ? Number(p.num) : 0);
    const before = ctxN("B") ?? ctxN("C") ?? (p.num !== undefined ? Number(p.num) : 0);
    const include = all(p, "+"), exclude = all(p, "-");
    const globRe = (g: string) => new RegExp("^" + g.split("").map(c => c === "*" ? ".*" : c === "?" ? "." : escapeRe(c)).join("") + "$");
    const nameOk = (abs: string) => (!include.length || include.some(g => globRe(g).test(basename(abs)))) && !exclude.some(g => globRe(g).test(basename(abs)));

    let err = "", out = "", matchedAny = false, hadError = false;
    const targets: Input[] = [];
    const srcOps = ops.length ? ops : recursive ? ["."] : ["-"];
    const walk = (shown: string, abs: string) => {
      for (const name of ctx.vfs.list(abs)) {
        const childAbs = normalize(`${abs}/${name}`);
        const childShown = shown === "." && !ops.length ? name : shown.endsWith("/") ? shown + name : `${shown}/${name}`;
        if (ctx.vfs.isDir(childAbs)) walk(childShown, childAbs);
        else if (nameOk(childAbs)) { const f = ctx.vfs.file(childAbs)!; targets.push({ name: childShown, text: contentOf(f), file: f, abs: childAbs }); }
      }
    };
    for (const op of srcOps) {
      if (op === "-") { targets.push({ name: "(standard input)", text: stdin ?? "" }); continue; }
      const abs = ctx.resolve(op);
      if (ctx.vfs.isDir(abs)) {
        if (recursive) walk(op, abs);
        else { if (!noMsg) err += `${cmd}: ${op}: Is a directory\n`; }
        continue;
      }
      const f = ctx.vfs.file(abs);
      if (!f) { if (!noMsg) err += `${cmd}: ${op}: No such file or directory\n`; hadError = true; continue; }
      targets.push({ name: op, text: contentOf(f), file: f, abs });
    }
    const withName = !has(p, "h") && (has(p, "H") || targets.length > 1 || recursive);

    for (const t of targets) {
      const gz = !!t.file && isGz(t.name);
      if (gz && !zmode) {
        // grep on a .gz file reads compressed bytes: no text match, as on a real system.
        if (listMissing) out += t.name + "\n";
        else if (count) out += (withName ? `${t.name}:` : "") + "0\n";
        continue;
      }
      const binary = !!t.file && !text && (isBinary(t.file) || t.text.includes("\0"));
      const lines = splitLines(binary ? t.text.replace(/[^\x20-\x7e\t\n]+/g, "\n") : t.text);
      const isMatch = (l: string) => res.some(r => r.test(l)) !== invert;
      const hits: number[] = [];
      for (let i = 0; i < lines.length && hits.length < maxCount; i++) if (isMatch(lines[i])) hits.push(i);
      if (hits.length) matchedAny = true;
      if (quiet) { if (matchedAny) break; continue; }
      if (listFiles) { if (hits.length) out += t.name + "\n"; continue; }
      if (listMissing) { if (!hits.length) out += t.name + "\n"; continue; }
      if (count) { out += (withName ? `${t.name}:` : "") + hits.length + "\n"; continue; }
      if (binary) { if (hits.length) err += `${cmd}: ${t.name}: binary file matches\n`; continue; }
      const pre = (i: number, sep: string) => (withName ? t.name + sep : "") + (num ? `${i + 1}${sep}` : "");
      if (only) {
        if (invert) continue;
        for (const i of hits) {
          const found: { at: number; s: string }[] = [];
          for (const g of globalRes) {
            g.lastIndex = 0;
            let m: RegExpExecArray | null;
            while ((m = g.exec(lines[i]))) { if (m[0]) found.push({ at: m.index, s: m[0] }); else g.lastIndex++; }
          }
          found.sort((a, b) => a.at - b.at);
          for (const f of found) out += pre(i, ":") + f.s + "\n";
        }
        continue;
      }
      if (!before && !after) { for (const i of hits) out += pre(i, ":") + lines[i] + "\n"; continue; }
      // Context: every hit with `before` lines above and `after` below; gaps print "--" like GNU grep.
      const hitSet = new Set(hits);
      const shown = new Set<number>();
      for (const h of hits) for (let i = Math.max(0, h - before); i <= Math.min(lines.length - 1, h + after); i++) shown.add(i);
      let lastPrinted = -2;
      for (const i of [...shown].sort((a, b) => a - b)) {
        if (lastPrinted >= 0 && i > lastPrinted + 1) out += "--\n";
        out += pre(i, hitSet.has(i) ? ":" : "-") + lines[i] + "\n";
        lastPrinted = i;
      }
    }
    return { out, err, code: hadError && !(quiet && matchedAny) ? 2 : matchedAny ? 0 : 1 };
  };
}

// ─── Counting and sorting ────────────────────────────────────────────────────

const wc: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("wc", args, { flags: "lwcmL", long: { lines: "l", words: "w", bytes: "c", chars: "m", "max-line-length": "L" } });
  if (p.error) return usageErr("wc", p.error);
  let sel = ["l", "w", "c", "m", "L"].filter(k => has(p, k));
  if (!sel.length) sel = ["l", "w", "c"];
  const { list, err } = inputs("wc", p.operands, stdin, ctx);
  const rows = list.map(inp => {
    const bytes = inp.file && isBinary(inp.file) ? inp.text.length : utf8(inp.text).length;
    const counts: Record<string, number> = {
      l: (inp.text.match(/\n/g) ?? []).length,
      w: inp.text.split(/\s+/).filter(Boolean).length,
      c: bytes, m: inp.text.length,
      L: Math.max(0, ...inp.text.split("\n").map(l => l.length)),
    };
    return { name: p.operands.length ? inp.name : "", counts, regular: !!inp.file };
  });
  if (rows.length > 1) {
    const t: Record<string, number> = {};
    for (const k of ["l", "w", "c", "m", "L"]) t[k] = k === "L" ? Math.max(...rows.map(r => r.counts.L)) : rows.reduce((a, r) => a + r.counts[k], 0);
    rows.push({ name: "total", counts: t, regular: true });
  }
  let width = 1;
  if (!(sel.length === 1 && list.length === 1)) {
    const regular = rows.filter(r => r.regular && r.name !== "total").reduce((a, r) => a + r.counts.c, 0);
    width = Math.max(String(regular).length, rows.some(r => !r.regular) ? 7 : 1);
  }
  const out = rows.map(r => sel.map(k => String(r.counts[k]).padStart(width)).join(" ") + (r.name ? ` ${r.name}` : "") + "\n").join("");
  return { out, err, code: err ? 1 : 0 };
};

interface SortKey { start: number; end?: number; opts: string }

function parseKey(spec: string): SortKey | null {
  const m = /^(\d+)(?:\.\d+)?([bdfgiMhnRrV]*)(?:,(\d+)(?:\.\d+)?([bdfgiMhnRrV]*))?$/.exec(spec);
  if (!m || Number(m[1]) < 1) return null;
  return { start: Number(m[1]), end: m[3] ? Number(m[3]) : undefined, opts: (m[2] ?? "") + (m[4] ?? "") };
}

const HUMAN_MULT: Record<string, number> = { "": 1, K: 1e3, k: 1e3, M: 1e6, G: 1e9, T: 1e12 };
function numVal(s: string, humanMode: boolean): number {
  const m = /^\s*(-?\d+(?:\.\d+)?)([KkMGT]?)/.exec(s);
  if (!m) return 0;
  return Number(m[1]) * (humanMode ? HUMAN_MULT[m[2]] ?? 1 : 1);
}

const sort: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("sort", args, { flags: "nrufbhsVgcMR", values: "ktoS", long: { numeric: "n", "numeric-sort": "n", reverse: "r", unique: "u", "ignore-case": "f", "human-numeric-sort": "h", "key=": "k", "field-separator=": "t", "output=": "o", stable: "s", "general-numeric-sort": "g", "version-sort": "V" } });
  if (p.error) return usageErr("sort", p.error, 2);
  const keys: SortKey[] = [];
  for (const k of all(p, "k")) {
    const key = parseKey(k);
    if (!key) return { out: "", err: `sort: invalid number at field start: invalid count at start of '${k}'\n`, code: 2 };
    keys.push(key);
  }
  const sep = last(p, "t");
  if (sep !== undefined && sep.length !== 1) return { out: "", err: `sort: multi-character tab '${sep}'\n`, code: 2 };
  const G = { n: has(p, "n") || has(p, "g"), h: has(p, "h"), r: has(p, "r"), f: has(p, "f") };
  const { list, err } = inputs("sort", p.operands, stdin, ctx, (op, why) => `sort: cannot read: ${op}: ${why}`);
  if (err) return { out: "", err, code: 2 };
  const lines = list.flatMap(i => splitLines(i.text));
  const fieldsOf = (l: string) => (sep !== undefined ? l.split(sep) : l.trim().split(/[ \t]+/));
  const extract = (l: string, k: SortKey) => {
    const f = fieldsOf(l);
    return f.slice(k.start - 1, k.end ?? f.length).join(sep ?? " ");
  };
  const cmpText = (a: string, b: string, o: { n: boolean; h: boolean; f: boolean }) => {
    if (o.n || o.h) { const x = numVal(a, o.h), y = numVal(b, o.h); return x < y ? -1 : x > y ? 1 : 0; }
    const x = o.f ? a.toUpperCase() : a, y = o.f ? b.toUpperCase() : b;
    return x < y ? -1 : x > y ? 1 : 0;
  };
  const keyCmp = (a: string, b: string): number => {
    if (!keys.length) {
      const c = cmpText(a, b, G);
      return G.r ? -c : c;
    }
    for (const k of keys) {
      const o = k.opts ? { n: /[ng]/.test(k.opts), h: k.opts.includes("h"), f: k.opts.includes("f"), r: k.opts.includes("r") } : G;
      const c = cmpText(extract(a, k), extract(b, k), o);
      if (c) return o.r ? -c : c;
    }
    return 0;
  };
  const full = (a: string, b: string) => {
    const c = keyCmp(a, b);
    if (c || has(p, "s") || has(p, "u")) return c;
    const l = a < b ? -1 : a > b ? 1 : 0;
    return G.r ? -l : l;
  };
  let sorted = [...lines].sort(full);
  if (has(p, "u")) sorted = sorted.filter((l, i) => i === 0 || keyCmp(sorted[i - 1], l) !== 0);
  const text = joinLines(sorted);
  const o = last(p, "o");
  if (o !== undefined) {
    const e = ctx.write(ctx.resolve(o), text, false);
    if (e) return { out: "", err: `sort: open failed: ${o}: ${e}\n`, code: 2 };
    return { out: "" };
  }
  return { out: text };
};

const uniq: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("uniq", args, { flags: "cdui", values: "fs", long: { count: "c", repeated: "d", unique: "u", "ignore-case": "i", "skip-fields=": "f", "skip-chars=": "s" } });
  if (p.error) return usageErr("uniq", p.error);
  if (p.operands.length > 1) return { out: "", err: "uniq: writing to a second file is not available here: the evidence is read-only\n", code: 1 };
  const { list, err } = inputs("uniq", p.operands, stdin, ctx);
  if (err) return { out: "", err, code: 1 };
  const skipF = Number(last(p, "f") ?? 0), skipC = Number(last(p, "s") ?? 0);
  const key = (l: string) => {
    let s = l;
    if (skipF) s = s.replace(new RegExp(`^(\\s*\\S+){${skipF}}`), "");
    if (skipC) s = s.slice(skipC);
    return has(p, "i") ? s.toLowerCase() : s;
  };
  const lines = splitLines(list[0]?.text ?? "");
  const groups: { line: string; n: number }[] = [];
  for (const l of lines) {
    const g = groups[groups.length - 1];
    if (g && key(g.line) === key(l)) g.n++;
    else groups.push({ line: l, n: 1 });
  }
  const keep = groups.filter(g => (!has(p, "d") || g.n > 1) && (!has(p, "u") || g.n === 1));
  return { out: joinLines(keep.map(g => (has(p, "c") ? `${String(g.n).padStart(7)} ${g.line}` : g.line))) };
};

function parseList(spec: string): ((n: number) => boolean) | null {
  const parts = spec.split(",");
  const ranges: [number, number][] = [];
  for (const part of parts) {
    const m = /^(\d*)(-?)(\d*)$/.exec(part);
    if (!m || (!m[1] && !m[3])) return null;
    const a = m[1] ? Number(m[1]) : 1;
    const b = m[2] ? (m[3] ? Number(m[3]) : Infinity) : a;
    if (a < 1) return null;
    ranges.push([a, b]);
  }
  return (n: number) => ranges.some(([a, b]) => n >= a && n <= b);
}

const cut: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("cut", args, { flags: "sn", values: "dfcb", long: { "delimiter=": "d", "fields=": "f", "characters=": "c", "bytes=": "b", "only-delimited": "s", complement: "!", "output-delimiter=": "O" } });
  if (p.error) return usageErr("cut", p.error);
  const f = last(p, "f"), c = last(p, "c") ?? last(p, "b");
  if (!f && !c) return usageErr("cut", "cut: you must specify a list of bytes, characters, or fields");
  const d = last(p, "d") ?? "\t";
  if (d.length !== 1) return usageErr("cut", "cut: the delimiter must be a single character");
  const sel = parseList((f ?? c)!);
  if (!sel) return usageErr("cut", f ? "cut: invalid field range" : "cut: invalid byte or character range");
  const complement = has(p, "!");
  const pick = (n: number) => sel(n) !== complement;
  const outD = last(p, "O") ?? d;
  const { list, err } = inputs("cut", p.operands, stdin, ctx);
  const out: string[] = [];
  for (const inp of list) for (const line of splitLines(inp.text)) {
    if (c) { out.push([...line].filter((_ch, i) => pick(i + 1)).join("")); continue; }
    if (!line.includes(d)) { if (!has(p, "s")) out.push(line); continue; }
    out.push(line.split(d).filter((_x, i) => pick(i + 1)).join(outD));
  }
  return { out: joinLines(out), err, code: err ? 1 : 0 };
};

function expandSet(s: string): string[] | null {
  const CL: Record<string, string> = {
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", lower: "abcdefghijklmnopqrstuvwxyz", digit: "0123456789",
    space: " \t\n\r\f\v", blank: " \t", alpha: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    alnum: "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", punct: "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    xdigit: "0123456789ABCDEFabcdef",
  };
  const toks: ({ c: string } | { cls: string })[] = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "[" && s[i + 1] === ":") {
      const end = s.indexOf(":]", i + 2);
      if (end !== -1 && CL[s.slice(i + 2, end)] !== undefined) { toks.push({ cls: s.slice(i + 2, end) }); i = end + 1; continue; }
    }
    if (s[i] === "\\" && i + 1 < s.length) {
      const e = s[++i];
      toks.push({ c: e === "n" ? "\n" : e === "t" ? "\t" : e === "r" ? "\r" : e });
      continue;
    }
    toks.push({ c: s[i] });
  }
  const out: string[] = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if ("cls" in t) { out.push(...CL[t.cls]); continue; }
    const dash = toks[i + 1], end = toks[i + 2];
    if (dash && "c" in dash && dash.c === "-" && end && "c" in end) {
      const a = t.c.charCodeAt(0), b = end.c.charCodeAt(0);
      if (b < a) return null;
      for (let x = a; x <= b; x++) out.push(String.fromCharCode(x));
      i += 2;
      continue;
    }
    out.push(t.c);
  }
  return out;
}

const tr: Cmd = (args, stdin) => {
  const p = parseOpts("tr", args, { flags: "dscC", long: { delete: "d", "squeeze-repeats": "s", complement: "c" } });
  if (p.error) return usageErr("tr", p.error);
  const del = has(p, "d"), squeeze = has(p, "s"), comp = has(p, "c") || has(p, "C");
  const [a, b, extra] = p.operands;
  if (a === undefined) return usageErr("tr", "tr: missing operand");
  if (extra !== undefined || (del && !squeeze && b !== undefined)) return usageErr("tr", `tr: extra operand '${extra ?? b}'`);
  if (!del && !squeeze && b === undefined) return usageErr("tr", `tr: missing operand after '${a}'\nTwo strings must be given when translating.`);
  const s1 = expandSet(a), s2 = b !== undefined ? expandSet(b) : [];
  if (!s1 || !s2) return { out: "", err: "tr: range-endpoints are in reverse collating sequence order\n", code: 1 };
  const in1 = (ch: string) => s1.includes(ch) !== comp;
  const text = stdin ?? "";
  let out = "";
  if (del) {
    for (const ch of text) if (!in1(ch)) out += ch;
    if (squeeze && s2.length) out = out.replace(new RegExp(`([${s2.map(escapeRe).join("")}])\\1+`, "g"), "$1");
    return { out };
  }
  const map = new Map<string, string>();
  if (b !== undefined && s2.length) s1.forEach((ch, i) => map.set(ch, s2[Math.min(i, s2.length - 1)]));
  const sqSet = new Set(b !== undefined ? s2 : s1);
  let prev = "";
  for (const ch of text) {
    let o = ch;
    if (b !== undefined) o = comp ? (in1(ch) ? s2[s2.length - 1] : ch) : (map.get(ch) ?? ch);
    if (squeeze && o === prev && sqSet.has(o)) continue;
    out += o;
    prev = o;
  }
  return { out };
};

// ─── awk and sed ─────────────────────────────────────────────────────────────

const awk: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("awk", args, { values: "Fvf", stopAtOperand: true });
  if (p.error) return { out: "", err: `${p.error.replace("awk: invalid option", "awk: not an option")}\n`, code: 2 };
  const ops = [...p.operands];
  let prog: string;
  const progFile = last(p, "f");
  if (progFile) {
    const r = ctx.read("awk", progFile);
    if (!r.ok) return { out: "", err: `awk: couldn't open file ${progFile}\n`, code: 2 };
    prog = r.text;
  } else {
    if (!ops.length) return { out: "", err: "usage: awk [-F value] [-v var=value] [--] 'program text' [file ...]\n", code: 2 };
    prog = ops.shift()!;
  }
  const assigns: [string, string][] = [];
  for (const v of all(p, "v")) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(v);
    if (!m) return { out: "", err: `awk: improper assignment: -v ${v}\n`, code: 2 };
    assigns.push([m[1], m[2]]);
  }
  const ins: { name: string; text: string }[] = [];
  let err = "";
  for (const op of ops) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(op);
    if (m) { assigns.push([m[1], m[2]]); continue; }
    if (op === "-") { ins.push({ name: "", text: stdin ?? "" }); continue; }
    const r = ctx.read("awk", op);
    if (!r.ok) { err += `awk: cannot open ${op} (${/directory/.test(r.err) ? "Is a directory" : "No such file or directory"})\n`; return { out: "", err, code: 2 }; }
    if (isBinary(r.file) || isGz(op)) ins.push({ name: op, text: r.text.replace(/[^\x20-\x7e\t\n]+/g, "\n") });
    else ins.push({ name: op, text: r.text });
  }
  if (!ins.length) ins.push({ name: "", text: stdin ?? "" });
  const res = runAwk(prog, { inputs: ins, assigns, fs: last(p, "F"), write: (path, text, append) => ctx.write(ctx.resolve(path), text, append) });
  return { out: res.out, err: err + res.err, code: res.code };
};

interface SedCmd { a1?: SedAddr; a2?: SedAddr; neg: boolean; c: string; re?: RegExp; rep?: string; global?: boolean; nth?: number; print?: boolean; text?: string }
type SedAddr = { line: number } | { lastLine: true } | { re: RegExp };

function parseSed(script: string, ere: boolean): SedCmd[] | string {
  const cmds: SedCmd[] = [];
  let i = 0;
  const s = script;
  const readRe = (delim: string): string | null => {
    let out = "";
    while (i < s.length && s[i] !== delim) {
      if (s[i] === "\\" && i + 1 < s.length) {
        if (s[i + 1] === delim) { out += delim; i += 2; continue; }
        if (s[i + 1] === "n") { out += "\\n"; i += 2; continue; }
        out += s[i] + s[i + 1]; i += 2; continue;
      }
      out += s[i++];
    }
    if (i >= s.length) return null;
    i++;
    return out;
  };
  const readAddr = (): SedAddr | undefined | string => {
    if (/\d/.test(s[i] ?? "")) { const m = /^\d+/.exec(s.slice(i))!; i += m[0].length; return { line: Number(m[0]) }; }
    if (s[i] === "$") { i++; return { lastLine: true }; }
    if (s[i] === "/" || s[i] === "\\") {
      const delim = s[i] === "\\" ? s[++i] : "/";
      i++;
      const src = readRe(delim);
      if (src === null) return "unterminated address regex";
      const r = compilePosix(src, { extended: ere });
      if (r instanceof Error) return r.message;
      return { re: r };
    }
    return undefined;
  };
  while (i < s.length) {
    while (i < s.length && /[\s;]/.test(s[i])) i++;
    if (i >= s.length) break;
    const cmd: SedCmd = { neg: false, c: "" };
    const a1 = readAddr();
    if (typeof a1 === "string") return `sed: -e expression #1, char ${i}: ${a1}`;
    cmd.a1 = a1;
    if (a1 && s[i] === ",") { i++; const a2 = readAddr(); if (typeof a2 === "string" || !a2) return `sed: -e expression #1, char ${i}: unexpected \`,'`; cmd.a2 = a2; }
    while (s[i] === " ") i++;
    if (s[i] === "!") { cmd.neg = true; i++; }
    const c = s[i++];
    if (!c) return `sed: -e expression #1, char ${i}: missing command`;
    cmd.c = c;
    if (c === "s") {
      const delim = s[i++];
      const src = readRe(delim);
      if (src === null) return `sed: -e expression #1, char ${s.length}: unterminated \`s' command`;
      const rep = readRe(delim);
      if (rep === null) return `sed: -e expression #1, char ${s.length}: unterminated \`s' command`;
      let flags = "";
      while (i < s.length && /[gpiI0-9]/.test(s[i])) flags += s[i++];
      const r = compilePosix(src, { extended: ere, icase: /[iI]/.test(flags), global: true });
      if (r instanceof Error) return `sed: -e expression #1, char ${i}: ${r.message}`;
      cmd.re = r; cmd.rep = rep; cmd.global = flags.includes("g"); cmd.print = flags.includes("p");
      const nth = /\d+/.exec(flags); if (nth) cmd.nth = Number(nth[0]);
    } else if (c === "y") return "sed: the y command is not available on this workstation: use tr";
    else if (c === "w" || c === "r" || c === "e") return `sed: the ${c} command is not available on this workstation`;
    else if (c === "a" || c === "i" || c === "c") {
      while (s[i] === " " || s[i] === "\\") i++;
      let t = "";
      while (i < s.length && s[i] !== "\n" && s[i] !== ";") t += s[i++];
      cmd.text = t;
    } else if (!"pdq=".includes(c)) {
      return `sed: -e expression #1, char ${i}: unknown command: \`${c}'`;
    }
    cmds.push(cmd);
  }
  return cmds;
}

function sedReplace(line: string, c: SedCmd): { s: string; did: boolean } {
  const re = c.re!;
  re.lastIndex = 0;
  let n = 0, did = false;
  const s = line.replace(re, (...m: unknown[]) => {
    n++;
    const whole = m[0] as string;
    if ((c.nth && n !== c.nth) || (!c.global && !c.nth && n > 1)) return whole;
    did = true;
    const groups = m.slice(1, -2) as (string | undefined)[];
    let out = "";
    const r = c.rep!;
    for (let i = 0; i < r.length; i++) {
      if (r[i] === "\\" && i + 1 < r.length) {
        const d = r[++i];
        if (/[1-9]/.test(d)) out += groups[Number(d) - 1] ?? "";
        else if (d === "n") out += "\n";
        else if (d === "t") out += "\t";
        else out += d;
      } else if (r[i] === "&") out += whole;
      else out += r[i];
    }
    return out;
  });
  return { s, did };
}

const sed: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("sed", args, { flags: "nErsiz", values: "e", long: { quiet: "n", silent: "n", "regexp-extended": "E", "expression=": "e", "in-place": "i" } });
  if (p.error) return usageErr("sed", p.error);
  const ops = [...p.operands];
  const scripts = all(p, "e");
  if (!scripts.length) { if (!ops.length) return { out: "", err: "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n", code: 1 }; scripts.push(ops.shift()!); }
  if (has(p, "i")) return { out: "", err: `sed: couldn't edit ${ops[0] ?? "file"}: the evidence is read-only (write to /tmp with > instead)\n`, code: 4 };
  const parsed = parseSed(scripts.join("\n"), has(p, "E") || has(p, "r"));
  if (typeof parsed === "string") return { out: "", err: parsed + "\n", code: 1 };
  const quiet = has(p, "n");
  const { list, err } = inputs("sed", ops, stdin, ctx, (op, why) => `sed: can't read ${op}: ${why}`);
  const lines = list.flatMap(i => splitLines(i.text));
  const out: string[] = [];
  const active = parsed.map(() => false);
  const matchAddr = (a: SedAddr, n: number, l: string) => ("line" in a ? a.line === n : "lastLine" in a ? n === lines.length : a.re.test(l));
  lineLoop: for (let li = 0; li < lines.length; li++) {
    let line = lines[li];
    const n = li + 1;
    let deleted = false;
    for (let ci = 0; ci < parsed.length; ci++) {
      const c = parsed[ci];
      let sel: boolean;
      if (!c.a1) sel = true;
      else if (!c.a2) sel = matchAddr(c.a1, n, line);
      else if (active[ci]) {
        sel = true;
        const end = c.a2;
        if ("line" in end ? n >= end.line : matchAddr(end, n, line)) active[ci] = false;
      } else if (matchAddr(c.a1, n, line)) {
        sel = true;
        const end = c.a2;
        active[ci] = !("line" in end && end.line <= n);
      } else sel = false;
      if (sel === c.neg) continue;
      switch (c.c) {
        case "p": out.push(line); break;
        case "d": deleted = true; break;
        case "=": out.push(String(n)); break;
        case "q": if (!quiet) out.push(line); break lineLoop;
        case "s": { const r = sedReplace(line, c); line = r.s; if (r.did && c.print) out.push(line); break; }
        case "a": if (!quiet) out.push(line); out.push(c.text ?? ""); deleted = true; break;
        case "i": out.push(c.text ?? ""); break;
        case "c": out.push(c.text ?? ""); deleted = true; break;
      }
      if (deleted) break;
    }
    if (!deleted && !quiet) out.push(line);
  }
  return { out: joinLines(out), err, code: err ? 2 : 0 };
};

// ─── find, file, stat ────────────────────────────────────────────────────────

type Pred = (abs: string, e: Entry, depth: number) => boolean;

const find: Cmd = (args, _s, ctx) => {
  const starts: string[] = [];
  let i = 0;
  while (i < args.length && /^-[HLP]$/.test(args[i])) i++;
  while (i < args.length && !args[i].startsWith("-") && args[i] !== "(" && args[i] !== "!") starts.push(args[i++]);
  if (!starts.length) starts.push(".");
  const toks = args.slice(i);
  let maxdepth = Infinity, mindepth = 0;
  const now = ctx.now.getTime();
  let pos = 0;
  const fail = (m: string): never => { throw new Error(m); };
  const mtimeOf = (op: string) => {
    const e = statEntry(ctx, ctx.resolve(op), op);
    if (!e) fail(`find: '${op}': No such file or directory`);
    return e!.mtime;
  };
  const cmpN = (spec: string, v: number) => (spec.startsWith("+") ? v > Number(spec.slice(1)) : spec.startsWith("-") ? v < Number(spec.slice(1)) : v === Number(spec));
  const globRe = (g: string, icase: boolean) => new RegExp("^" + g.split("").map(c => c === "*" ? ".*" : c === "?" ? "." : escapeRe(c)).join("") + "$", icase ? "i" : "");
  const primary = (): Pred => {
    const t = toks[pos++];
    const arg = () => { const v = toks[pos++]; if (v === undefined) fail(`find: missing argument to \`${t}'`); return v!; };
    switch (t) {
      case "(": { const p = orExpr(); if (toks[pos++] !== ")") fail("find: invalid expression; I was expecting to find a ')' somewhere but did not see one."); return p; }
      case "!": case "-not": { const p = primary(); return (a, e, d) => !p(a, e, d); }
      case "-name": case "-iname": { const re = globRe(arg(), t === "-iname"); return (a) => re.test(basename(a)); }
      case "-path": case "-ipath": case "-wholename": { const re = globRe(arg(), t === "-ipath"); return (_a, e) => re.test(e.name); }
      case "-type": { const v = arg(); if (!/^[fd]$/.test(v)) fail(`find: Unknown argument to -type: ${v}`); return (_a, e) => (v === "d" ? e.dir : !e.dir); }
      case "-newer": { const m = mtimeOf(arg()); return (_a, e) => e.mtime > m; }
      case "-newermt": { const v = arg(); const d = parseDateArg(v, ctx.now); if (!d) fail(`find: I cannot figure out how to interpret '${v}' as a date or time`); return (_a, e) => e.mtime > d!.getTime(); }
      case "-mmin": { const v = arg(); return (_a, e) => cmpN(v, Math.ceil((now - e.mtime) / 60000)); }
      case "-mtime": { const v = arg(); return (_a, e) => cmpN(v, Math.floor((now - e.mtime) / 86400000)); }
      case "-cmin": { const v = arg(); return (_a, e) => cmpN(v, Math.ceil((now - e.ctime) / 60000)); }
      case "-ctime": { const v = arg(); return (_a, e) => cmpN(v, Math.floor((now - e.ctime) / 86400000)); }
      case "-amin": { const v = arg(); return (_a, e) => cmpN(v, Math.ceil((now - e.atime) / 60000)); }
      case "-atime": { const v = arg(); return (_a, e) => cmpN(v, Math.floor((now - e.atime) / 86400000)); }
      case "-newerat": case "-newerct": case "-newerBt": {
        // -newerXt DATE: the file's X time (a access, c change, B birth) is after DATE (-newermt is above).
        const v = arg(); const d = parseDateArg(v, ctx.now);
        if (!d) fail(`find: I cannot figure out how to interpret '${v}' as a date or time`);
        const x = t[6];
        return (_a, e) => { const tm = x === "a" ? e.atime : x === "c" ? e.ctime : e.birth; return tm !== null && tm > d!.getTime(); };
      }
      case "-user": { const v = arg(); return (_a, e) => e.owner === v; }
      case "-group": { const v = arg(); return (_a, e) => e.group === v; }
      case "-empty": return (_a, e) => (e.dir ? ctx.vfs.list(e.abs).length === 0 : e.size === 0);
      case "-maxdepth": maxdepth = Number(arg()); return () => true;
      case "-mindepth": mindepth = Number(arg()); return () => true;
      case "-print": case "-true": return () => true;
      case "-false": return () => false;
      case "-exec": case "-execdir": case "-ok": case "-delete": case "-fprint":
        return fail(`find: ${t} is not available on this workstation (the evidence is read-only): pipe the list into another command instead`);
      default:
        return fail(t === undefined ? "find: expected an expression" : t.startsWith("-") ? `find: unknown predicate \`${t}'` : `find: paths must precede expression: \`${t}'`);
    }
  };
  const andExpr = (): Pred => {
    let p = primary();
    while (pos < toks.length && toks[pos] !== "-o" && toks[pos] !== "-or" && toks[pos] !== ")") {
      if (toks[pos] === "-a" || toks[pos] === "-and") pos++;
      const q = primary(), prev = p;
      p = (a, e, d) => prev(a, e, d) && q(a, e, d);
    }
    return p;
  };
  const orExpr = (): Pred => {
    let p = andExpr();
    while (toks[pos] === "-o" || toks[pos] === "-or") { pos++; const q = andExpr(), prev = p; p = (a, e, d) => prev(a, e, d) || q(a, e, d); }
    return p;
  };
  let pred: Pred = () => true;
  try {
    if (toks.length) { pred = orExpr(); if (pos < toks.length) fail(`find: paths must precede expression: \`${toks[pos]}'`); }
  } catch (e) { return { out: "", err: (e as Error).message + "\n", code: 1 }; }
  const out: string[] = [];
  let err = "";
  const visit = (shown: string, abs: string, depth: number) => {
    const e = statEntry(ctx, abs, shown);
    if (!e) return;
    if (depth >= mindepth && pred(abs, e, depth)) out.push(shown);
    if (e.dir && depth < maxdepth) for (const name of ctx.vfs.list(abs)) visit(shown.endsWith("/") ? shown + name : `${shown}/${name}`, normalize(`${abs}/${name}`), depth + 1);
  };
  for (const s of starts) {
    const abs = ctx.resolve(s);
    if (!ctx.vfs.exists(abs)) { err += `find: '${s}': No such file or directory\n`; continue; }
    visit(s, abs, 0);
  }
  return { out: joinLines(out), err, code: err ? 1 : 0 };
};

function fileType(ctx: Ctx, op: string): string {
  const abs = ctx.resolve(op);
  if (ctx.vfs.isDir(abs)) return "directory";
  const f = ctx.vfs.file(abs);
  if (!f) return `cannot open \`${op}' (No such file or directory)`;
  if (f.magic) return f.magic;
  const text = contentOf(f);
  if (isGz(op)) {
    return `gzip compressed data, was "${basename(op).replace(/\.gz$/, "")}", last modified: ${strftime("%a %b %e %H:%M:%S %Y", new Date(Date.parse(f.mtime ?? ctx.image.now ?? "2026-01-01T00:00:00Z")))}, from Unix, original size modulo 2^32 ${utf8(text).length}`;
  }
  if (isBinary(f) || text.includes("\0")) return "data";
  if (!text.length) return "empty";
  const first = text.split("\n", 1)[0];
  const ascii = !/[^\x00-\x7f]/.test(text);
  const enc = ascii ? "ASCII text" : "Unicode text, UTF-8 text";
  const long = Math.max(...text.split("\n").map(l => l.length));
  const longNote = long > 300 ? `, with very long lines (${long})` : "";
  if (/^#!\s*\/(usr\/)?bin\/(env )?bash/.test(first)) return `Bourne-Again shell script, ${enc} executable${longNote}`;
  if (/^#!\s*\/(usr\/)?bin\/(env )?sh/.test(first)) return `POSIX shell script, ${enc} executable${longNote}`;
  if (/^#!\s*\/(usr\/)?bin\/(env )?python/.test(first)) return `Python script, ${enc} executable${longNote}`;
  if (/^ssh-ed25519 /.test(first) && splitLines(text).length === 1) return "OpenSSH ED25519 public key";
  if (/^ssh-rsa /.test(first) && splitLines(text).length === 1) return "OpenSSH RSA public key";
  if (/^\s*[{[]/.test(text) && /[}\]]\s*$/.test(text)) { try { JSON.parse(text); return "JSON data"; } catch { /* not JSON */ } }
  return enc + longNote;
}

const file: Cmd = (args, _s, ctx) => {
  const p = parseOpts("file", args, { flags: "bLz", long: { brief: "b" } });
  if (p.error) return usageErr("file", p.error);
  if (!p.operands.length) return { out: "", err: "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n", code: 1 };
  const w = Math.max(...p.operands.map(o => o.length + 1));
  const out = p.operands.map(op => (has(p, "b") ? "" : `${(op + ":").padEnd(w)} `) + fileType(ctx, op) + "\n").join("");
  return { out };
};

const UIDS: Record<string, number> = { root: 0, daemon: 1, bin: 2, sys: 3, adm: 4, tty: 5, disk: 6, lp: 7, mail: 8, news: 9, uucp: 10, man: 12, proxy: 13, kmem: 15, "www-data": 33, backup: 34, list: 38, irc: 39, shadow: 42, utmp: 43, syslog: 104, crontab: 108, sudo: 27 };

const stat: Cmd = (args, _s, ctx) => {
  const p = parseOpts("stat", args, { flags: "Lt", values: "c", long: { "format=": "c", "printf=": "P", dereference: "L", terse: "t" } });
  if (p.error) return usageErr("stat", p.error);
  if (!p.operands.length) return usageErr("stat", "stat: missing operand");
  let out = "", err = "";
  const octal = (mode: string) => {
    const bits = mode.slice(1).split("").map(c => (c === "-" ? 0 : 1));
    const val = (i: number) => bits[i] * 4 + bits[i + 1] * 2 + bits[i + 2];
    return `0${val(0)}${val(3)}${val(6)}`;
  };
  const uid = (n: string) => UIDS[n] ?? (/^(admin\.|svc-|mc|ansible)/.test(n) ? 1000 : 1000);
  // A stable inode number per path (FNV-1a), so two files never share one.
  const inode = (abs: string) => { let h = 0x811c9dc5; for (let i = 0; i < abs.length; i++) { h ^= abs.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return 1048576 + (h % 2900000); };
  const fmt = last(p, "c") ?? last(p, "P");
  for (const op of p.operands) {
    const e = statEntry(ctx, ctx.resolve(op), op);
    if (!e) { err += `stat: cannot statx '${op}': No such file or directory\n`; continue; }
    const ex = e.exactTimes;
    const tA = fullIso(e.atime, ex?.a), tM = fullIso(e.mtime, ex?.m), tC = fullIso(e.ctime, ex?.c);
    const tW = e.birth === null ? "-" : fullIso(e.birth, ex?.w);
    const blocks = e.dir ? 8 : Math.ceil(e.size / 4096) * 8;
    const type = e.dir ? "directory" : e.size ? "regular file" : "regular empty file";
    if (fmt !== undefined) {
      const secs = (ms: number) => String(Math.floor(ms / 1000));
      const map: Record<string, string> = {
        n: op, N: `'${op}'`, s: String(e.size), b: String(blocks), a: octal(e.mode).slice(1), A: e.mode, U: e.owner, G: e.group,
        u: String(uid(e.owner)), g: String(uid(e.group)), i: String(inode(e.abs)), h: String(e.nlink), F: type,
        x: tA, X: secs(e.atime), y: tM, Y: secs(e.mtime), z: tC, Z: secs(e.ctime), w: tW, W: e.birth === null ? "0" : secs(e.birth), "%": "%",
      };
      const body = (last(p, "P") !== undefined ? echoEscapes(fmt).s : fmt).replace(/%(.)/g, (m, c: string) => map[c] ?? m);
      out += body + (last(p, "P") !== undefined ? "" : "\n");
      continue;
    }
    out += `  File: ${op}\n  Size: ${String(e.size).padEnd(15)}\tBlocks: ${String(blocks).padEnd(10)} IO Block: 4096   ${type}\n`
      + `Device: 803h/2051d\tInode: ${String(inode(e.abs)).padEnd(11)} Links: ${e.nlink}\n`
      + `Access: (${octal(e.mode)}/${e.mode})  Uid: (${String(uid(e.owner)).padStart(5)}/${e.owner.padStart(8)})   Gid: (${String(uid(e.group)).padStart(5)}/${e.group.padStart(8)})\n`
      + `Access: ${tA}\nModify: ${tM}\nChange: ${tC}\n Birth: ${tW}\n`;
  }
  return { out, err, code: err ? 1 : 0 };
};

// ─── Bytes: strings, xxd, hashes, base64 ─────────────────────────────────────

function bytesOf(inp: Input): Uint8Array {
  return inp.file ? fileBytes({ content: inp.text, binary: isBinary(inp.file) }) : utf8(inp.text);
}

const strings: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("strings", args, { flags: "afw", values: "nte", numeric: true, long: { "bytes=": "n", all: "a", "radix=": "t" } });
  if (p.error) return usageErr("strings", p.error);
  const min = Number(last(p, "n") ?? p.num ?? 4);
  if (!Number.isFinite(min) || min < 1) return { out: "", err: `strings: invalid minimum string length ${last(p, "n") ?? p.num}\n`, code: 1 };
  const radix = last(p, "t");
  const { list, err } = inputs("strings", p.operands, stdin, ctx, (op, why) => why === "Is a directory" ? `strings: Warning: '${op}' is a directory` : `strings: '${op}': No such file`);
  let out = "";
  for (const inp of list) {
    const b = bytesOf(inp);
    let run = "", start = 0;
    const flush = () => {
      if (run.length >= min) out += (radix ? `${(radix === "x" ? start.toString(16) : radix === "o" ? start.toString(8) : String(start)).padStart(7)} ` : "") + run + "\n";
      run = "";
    };
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      if ((c >= 0x20 && c < 0x7f) || c === 9) { if (!run) start = i; run += String.fromCharCode(c); }
      else flush();
    }
    flush();
  }
  return { out, err, code: err ? 1 : 0 };
};

const xxd: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("xxd", args, { flags: "pu", values: "lscg" });
  if (p.error) return usageErr("xxd", p.error);
  const { list, err } = inputs("xxd", p.operands.slice(0, 1), stdin, ctx, (op, why) => `xxd: ${op}: ${why}`);
  if (err) return { out: "", err, code: 2 };
  let b = bytesOf(list[0]);
  const skip = Number(last(p, "s") ?? 0), len = last(p, "l") !== undefined ? Number(last(p, "l")) : Infinity;
  b = b.subarray(skip, Math.min(b.length, skip + len));
  const upper = has(p, "u");
  const hx = (n: number) => { const s = n.toString(16).padStart(2, "0"); return upper ? s.toUpperCase() : s; };
  if (has(p, "p")) {
    const hexes = Array.from(b, hx).join("");
    return { out: (hexes.match(/.{1,60}/g) ?? []).join("\n") + (hexes ? "\n" : "") };
  }
  const cols = Number(last(p, "c") ?? 16), group = Number(last(p, "g") ?? 2);
  const lines: string[] = [];
  for (let off = 0; off < b.length; off += cols) {
    const chunk = b.subarray(off, off + cols);
    let hexPart = "";
    for (let i = 0; i < cols; i++) {
      hexPart += i < chunk.length ? hx(chunk[i]) : "  ";
      if ((i + 1) % group === 0 && i < cols - 1) hexPart += " ";
    }
    const ascii = Array.from(chunk, c => (c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : ".")).join("");
    lines.push(`${(off + skip).toString(16).padStart(8, "0")}: ${hexPart}  ${ascii}`);
  }
  return { out: joinLines(lines) };
};

function hashCmd(cmd: string, fn: (b: Uint8Array) => string): Cmd {
  return (args, stdin, ctx) => {
    const p = parseOpts(cmd, args, { flags: "bctwz", long: { binary: "b", check: "c", text: "t", tag: "T" } });
    if (p.error) return usageErr(cmd, p.error);
    if (has(p, "c")) return { out: "", err: `${cmd}: --check is not available on this workstation: compare the hashes by eye or with grep\n`, code: 1 };
    const { list, err } = inputs(cmd, p.operands, stdin, ctx);
    const out = list.map(inp => `${fn(bytesOf(inp))}  ${inp.name === "(standard input)" ? "-" : inp.name}\n`).join("");
    return { out, err, code: err ? 1 : 0 };
  };
}

const base64: Cmd = (args, stdin, ctx) => {
  const p = parseOpts("base64", args, { flags: "di", values: "w", long: { decode: "d", "ignore-garbage": "i", "wrap=": "w" } });
  if (p.error) return usageErr("base64", p.error);
  const { list, err } = inputs("base64", p.operands.slice(0, 1), stdin, ctx);
  if (err) return { out: "", err, code: 1 };
  const inp = list[0];
  if (has(p, "d")) {
    const dec = base64Decode(has(p, "i") ? inp.text.replace(/[^A-Za-z0-9+/=]/g, "") : inp.text);
    if (!dec) return { out: "", err: "base64: invalid input\n", code: 1 };
    const asUtf8 = bytesToUtf8(dec);
    return { out: asUtf8.includes("�") ? Array.from(dec, c => String.fromCharCode(c)).join("") : asUtf8 };
  }
  const enc = base64Encode(bytesOf(inp));
  const wrap = Number(last(p, "w") ?? 76);
  return { out: (wrap > 0 ? (enc.match(new RegExp(`.{1,${wrap}}`, "g")) ?? []).join("\n") : enc) + (enc ? "\n" : "") };
};

// ─── Small things ────────────────────────────────────────────────────────────

function echoEscapes(s: string): { s: string; stop: boolean } {
  const re = /\\(0[0-7]{0,3}|x[0-9a-fA-F]{1,2}|.)/g;
  let out = "", lastI = 0, m: RegExpExecArray | null;
  while ((m = re.exec(s))) {
    out += s.slice(lastI, m.index);
    lastI = m.index + m[0].length;
    const c = m[1];
    if (c === "c") return { s: out, stop: true };
    if (c[0] === "0") out += String.fromCharCode(parseInt(c.slice(1) || "0", 8));
    else if (c[0] === "x" && c.length > 1) out += String.fromCharCode(parseInt(c.slice(1), 16));
    else out += ({ n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", f: "\f", v: "\v", e: "\x1b", "\\": "\\" } as Record<string, string>)[c] ?? "\\" + c;
  }
  return { s: out + s.slice(lastI), stop: false };
}

const echo: Cmd = (args) => {
  let i = 0, nl = true, esc = false;
  while (i < args.length && /^-[neE]+$/.test(args[i])) {
    for (const c of args[i].slice(1)) { if (c === "n") nl = false; else if (c === "e") esc = true; else esc = false; }
    i++;
  }
  let text = args.slice(i).join(" ");
  if (esc) { const r = echoEscapes(text); text = r.s; if (r.stop) nl = false; }
  return { out: text + (nl ? "\n" : "") };
};

const printf: Cmd = (args) => {
  if (!args.length) return { out: "", err: "bash: printf: usage: printf [-v var] format [arguments]\n", code: 2 };
  const fmt = echoEscapes(args[0]).s;
  const rest = args.slice(1);
  const nConv = (fmt.match(/%[-+ #0]*(\*|\d+)?(\.(\*|\d*))?[diouxXeEfFgGcs]/g) ?? []).length;
  let out = "";
  if (!nConv || !rest.length) out = sprintf(fmt, rest);
  else for (let i = 0; i < rest.length; i += nConv) out += sprintf(fmt, rest.slice(i, i + nConv).map(v => (/^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v)));
  return { out };
};

const history: Cmd = (args, _s, ctx) => {
  if (args[0] === "-c") { ctx.state.history.length = 0; return { out: "" }; }
  const n = args[0] !== undefined ? Number(args[0]) : Infinity;
  if (args[0] !== undefined && !Number.isFinite(n)) return { out: "", err: `bash: history: ${args[0]}: numeric argument required\n`, code: 1 };
  const h = ctx.state.history;
  const from = Math.max(0, h.length - n);
  return { out: h.slice(from).map((l, i) => `${String(from + i + 1).padStart(5)}  ${l}\n`).join("") };
};

const date: Cmd = (args, _s, ctx) => {
  let d = ctx.now, fmt: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-u" || a === "--utc" || a === "-R") { if (a === "-R") fmt = "%a, %d %b %Y %H:%M:%S +0000"; continue; }
    if (a === "-d" || a === "--date") {
      const v = args[++i];
      const parsed = v !== undefined ? parseDateArg(v, ctx.now) : null;
      if (!parsed) return { out: "", err: `date: invalid date '${v ?? ""}'\n`, code: 1 };
      d = parsed;
      continue;
    }
    if (a.startsWith("--date=")) { const parsed = parseDateArg(a.slice(7), ctx.now); if (!parsed) return { out: "", err: `date: invalid date '${a.slice(7)}'\n`, code: 1 }; d = parsed; continue; }
    if (a === "-I" || a === "--iso-8601") { fmt = "%F"; continue; }
    if (a.startsWith("+")) { fmt = a.slice(1); continue; }
    return { out: "", err: `date: invalid date '${a}'\n`, code: 1 };
  }
  return { out: (fmt !== undefined ? strftime(fmt, d) : dateDefault(d)) + "\n" };
};

const uname: Cmd = (args, _s, ctx) => {
  const k = ctx.image.kernel ?? "5.15.0-91-generic";
  const parts = { s: "Linux", n: ctx.image.host, r: k, v: "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", m: "x86_64", p: "x86_64", i: "x86_64", o: "GNU/Linux" };
  const flags = args.join("").replace(/-/g, "");
  if (flags.includes("a")) return { out: Object.values(parts).join(" ") + "\n" };
  const pick = (["s", "n", "r", "v", "m", "p", "i", "o"] as const).filter(f => flags.includes(f));
  return { out: (pick.length ? pick.map(f => parts[f]) : [parts.s]).join(" ") + "\n" };
};

const tee: Cmd = (args, stdin, ctx) => {
  const append = args.includes("-a");
  let err = "";
  for (const op of args.filter(a => !a.startsWith("-"))) {
    const e = ctx.write(ctx.resolve(op), stdin ?? "", append);
    if (e) err += `tee: ${op}: ${e}\n`;
  }
  return { out: stdin ?? "", err, code: err ? 1 : 0 };
};

export const BUILTINS: Record<string, Cmd> = {
  help,
  pwd, cd, ls,
  cat: catLike("cat", false), less: catLike("less", false), more: catLike("more", false),
  zcat: catLike("zcat", true), zless: catLike("zless", true), zmore: catLike("zmore", true),
  head: headTail("head"), tail: headTail("tail"),
  grep: grepLike("grep", "G", false), egrep: grepLike("egrep", "E", false), fgrep: grepLike("fgrep", "F", false),
  zgrep: grepLike("zgrep", "G", true), zegrep: grepLike("zegrep", "E", true),
  wc, sort, uniq, cut, tr, awk, mawk: awk, gawk: awk, sed, find, file, stat, strings, xxd,
  sha256sum: hashCmd("sha256sum", sha256), sha1sum: hashCmd("sha1sum", sha1), md5sum: hashCmd("md5sum", md5),
  base64, echo, printf, history, date, uname, tee,
  clear: () => ({ out: "", clear: true }),
  whoami: (_a, _s, ctx) => ({ out: ctx.image.user + "\n" }),
  hostname: (_a, _s, ctx) => ({ out: ctx.image.host + "\n" }),
  id: (args, _s, ctx) => {
    const u = ctx.image.user, uid = ctx.image.uid ?? 1000;
    if (args.length && args[args.length - 1] !== u && !args[args.length - 1].startsWith("-")) return { out: "", err: `id: '${args[args.length - 1]}': no such user\n`, code: 1 };
    return { out: `uid=${uid}(${u}) gid=${uid}(${u}) groups=${ctx.image.groups ?? `${uid}(${u})`}\n` };
  },
  true: () => ({ out: "" }),
  false: () => ({ out: "", code: 1 }),
  exit: () => ({ out: "", err: "exit: this workstation stays open for the case; close the panel instead\n", code: 1 }),
};

/** Keep the parsed-option type exported for tools that reuse the parser. */
export type { Parsed };
export { latin1 };

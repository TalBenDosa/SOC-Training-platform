/**
 * wtmp / btmp: the binary login records (struct utmp, 384 bytes each on x86_64)
 * and the tools that read them: `last`, `lastb` and `utmpdump`, printing what
 * util-linux 2.37 (Ubuntu 22.04) prints.
 *
 * An image stores the records structured (UtmpRecord[]) on the file; the file's
 * bytes are encoded from them on demand (encodeUtmp), so the image JSON stays
 * small while strings, xxd and sha256sum still see a real utmp file.
 */
import type { Ctx, Tool } from "../context";
import type { UtmpRecord } from "../types";
import { parseOpts, has, last as lastOpt } from "../opts";
import { strftime } from "../time";
const basename = (p: string) => p.replace(/\/+$/, "").split("/").pop() || p;

export const UTMP_TYPES = { RUN_LVL: 1, BOOT_TIME: 2, LOGIN_PROCESS: 6, USER_PROCESS: 7, DEAD_PROCESS: 8 } as const;

export interface RawUtmp {
  type: UtmpRecord["type"];
  pid: number;
  line: string;
  id: string;
  user: string;
  host: string;
  /** IPv4 dotted address or "0.0.0.0". */
  addr: string;
  /** Milliseconds since the epoch. */
  ms: number;
  usec: number;
}

/** A stable, realistic-looking microsecond part for a record that does not carry one. */
const usecFor = (ms: number, pid: number) => Math.abs((Math.floor(ms / 1000) * 7919 + pid * 104729) % 1000000);

const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

/** ut_id as OpenSSH's line_abbrevname makes it: drop "tty", keep the last 4 characters ("pts/1" -> "ts/1"). */
function idFor(line: string): string {
  const s = line.startsWith("tty") ? line.slice(3) : line;
  return s.length > 4 ? s.slice(s.length - 4) : s;
}

/** Raw records in file order (oldest first); session shorthands become their USER/DEAD pair. */
export function expandRecords(records: UtmpRecord[]): RawUtmp[] {
  const out: RawUtmp[] = [];
  for (const r of records) {
    const t = r.time ?? r.login;
    if (!t) continue;
    const ms = Date.parse(t);
    const base: RawUtmp = {
      type: r.type, pid: r.pid ?? 0, line: r.tty, id: r.id ?? (r.type === "BOOT_TIME" || r.type === "RUN_LVL" ? "~~" : idFor(r.tty)),
      user: r.user, host: r.host, addr: isIp(r.host) ? r.host : "0.0.0.0", ms, usec: r.usec ?? usecFor(ms, r.pid ?? 7),
    };
    out.push(base);
    if (r.type === "USER_PROCESS" && r.logout) {
      const lms = Date.parse(r.logout);
      out.push({ ...base, type: "DEAD_PROCESS", user: "", host: "", addr: "0.0.0.0", ms: lms, usec: usecFor(lms, (r.pid ?? 11) + 1) });
    }
  }
  return out.sort((a, b) => a.ms - b.ms);
}

/** The file's bytes, as a latin1 string. */
export function encodeUtmp(records: UtmpRecord[]): string {
  const raw = expandRecords(records);
  const buf = new Uint8Array(raw.length * 384);
  const dv = new DataView(buf.buffer);
  const put = (off: number, s: string, max: number) => { for (let i = 0; i < Math.min(s.length, max); i++) buf[off + i] = s.charCodeAt(i) & 0xff; };
  raw.forEach((r, n) => {
    const o = n * 384;
    dv.setInt16(o, UTMP_TYPES[r.type], true);
    dv.setInt32(o + 4, r.pid, true);
    put(o + 8, r.line, 32);
    put(o + 40, r.id, 4);
    put(o + 44, r.user, 32);
    put(o + 76, r.host, 256);
    dv.setInt32(o + 336, 0, true); // ut_session
    dv.setInt32(o + 340, Math.floor(r.ms / 1000), true);
    dv.setInt32(o + 344, r.usec, true);
    if (r.addr !== "0.0.0.0") r.addr.split(".").forEach((x, i) => { buf[o + 348 + i] = Number(x); });
  });
  let s = "";
  for (let i = 0; i < buf.length; i += 8192) s += String.fromCharCode(...buf.subarray(i, i + 8192));
  return s;
}

function recordsOf(ctx: Ctx, cmd: string, path: string): { raw: RawUtmp[]; mtime: number } | { err: string } {
  const abs = ctx.resolve(path);
  if (ctx.vfs.isDir(abs)) return { err: `${cmd}: ${path}: Is a directory` };
  const f = ctx.vfs.file(abs);
  if (!f) return { err: `${cmd}: cannot open ${path}: No such file or directory` };
  const recs = Array.isArray(f.records) ? f.records as UtmpRecord[] : [];
  return { raw: expandRecords(recs), mtime: Date.parse(f.mtime ?? ctx.image.now ?? "1970-01-01T00:00:00Z") };
}

const fmtShort = (ms: number) => strftime("%a %b %e %H:%M", new Date(ms));
const fmtFull = (ms: number) => strftime("%a %b %e %H:%M:%S %Y", new Date(ms));
const hm = (ms: number) => strftime("%H:%M", new Date(ms));

function duration(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const days = Math.floor(s / 86400), hours = Math.floor((s % 86400) / 3600), mins = Math.floor((s % 3600) / 60);
  return days ? `(${days}+${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")})` : ` (${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")})`;
}

type Why = "normal" | "now" | "down" | "crash" | "running";

function makeLast(btmp: boolean): Tool {
  const cmd = btmp ? "lastb" : "last";
  return (args, _stdin, ctx) => {
    const p = parseOpts(cmd, args, { flags: "FiwRxadh", values: "fnst", numeric: true, long: { "file=": "f", fullnames: "w", "fulltimes": "F", ip: "i", nohostname: "R", system: "x", "limit=": "n" } });
    if (p.error) return { out: "", err: `${p.error}\nTry '${cmd} --help' for more information.\n`, code: 1 };
    if (has(p, "h")) return { out: `Usage:\n ${cmd} [options] [<username>...] [<tty>...]\n\nShow a listing of ${btmp ? "failed" : "last"} logged in users.\n\nOptions:\n -<number>            how many lines to show\n -f, --file <file>    use a specific file instead of /var/log/${btmp ? "btmp" : "wtmp"}\n -F, --fulltimes      print full login and logout times and dates\n -i, --ip             display IP numbers in numbers-and-dots notation\n -n, --limit <number> how many lines to show\n -R, --nohostname     don't display the hostname field\n -w, --fullnames      display full user and domain names\n -x, --system         display system shutdown entries and run level changes\n` };
    const file = lastOpt(p, "f") ?? (btmp ? "/var/log/btmp" : "/var/log/wtmp");
    const got = recordsOf(ctx, cmd, file);
    if ("err" in got) return { out: "", err: got.err + "\n", code: 1 };
    const limitRaw = lastOpt(p, "n") ?? p.num;
    const limit = limitRaw !== undefined ? Number(limitRaw) : Infinity;
    if (!Number.isFinite(limit) && limitRaw !== undefined) return { out: "", err: `${cmd}: failed to parse number: '${limitRaw}'\n`, code: 1 };
    const full = has(p, "F"), ip = has(p, "i"), wide = has(p, "w"), noHost = has(p, "R"), sys = has(p, "x");
    const filters = p.operands;
    const nameLen = wide ? 32 : 8, hostLen = wide ? 256 : 16;
    const inW = full ? 24 : 16, outW = full ? 26 : 7;
    const now = ctx.now.getTime();

    const lines: string[] = [];
    const row = (user: string, line: string, host: string, loginMs: number, logoutMs: number, why: Why) => {
      let logout: string, length: string;
      if (why === "now") { logout = full ? "  still logged in" : "  still"; length = full ? "" : "logged in"; }
      else if (why === "running") { logout = full ? "  still running" : "  still"; length = full ? "" : "running"; }
      else {
        logout = why === "crash" ? "- crash" : why === "down" ? "- down " : `- ${full ? fmtFull(logoutMs) : hm(logoutMs)}`;
        length = duration((logoutMs - loginMs) / 1000);
      }
      const u = user.slice(0, nameLen).padEnd(8);
      const l = line.slice(0, 12).padEnd(12);
      const h = host.slice(0, hostLen).padEnd(16);
      const li = (full ? fmtFull(loginMs) : fmtShort(loginMs)).padEnd(inW);
      const lo = logout.padEnd(outW);
      lines.push((noHost ? `${u} ${l} ${li} ${lo} ${length}` : `${u} ${l} ${h} ${li} ${lo} ${length}`).replace(/\s+$/, ""));
    };
    const listed = (r: RawUtmp, user: string) => !filters.length || filters.some(f => f === user || f === r.line || `tty${f}` === r.line || (f === "reboot" && r.type === "BOOT_TIME"));
    const hostOf = (r: RawUtmp) => (ip ? r.addr : r.host);

    let lastdown = now, lastboot = 0;
    let down = false;
    const logouts = new Map<string, number>();
    for (let i = got.raw.length - 1; i >= 0 && lines.length < limit; i--) {
      const r = got.raw[i];
      if (btmp) {
        if (listed(r, r.user)) row(r.user, r.line, hostOf(r), r.ms, r.ms, "normal");
        continue;
      }
      switch (r.type) {
        case "RUN_LVL":
          if (r.user === "shutdown") {
            if (sys && listed(r, "shutdown")) row("shutdown", "system down", hostOf(r), r.ms, lastdown, lastdown === now ? "running" : "normal");
            lastdown = r.ms; down = true; logouts.clear();
          }
          break;
        case "BOOT_TIME":
          if (listed(r, "reboot")) row("reboot", "system boot", hostOf(r), r.ms, lastdown, lastdown === now ? "running" : "normal");
          lastboot = r.ms; lastdown = r.ms; down = true; logouts.clear();
          break;
        case "DEAD_PROCESS":
          if (r.line) logouts.set(r.line, r.ms);
          break;
        case "USER_PROCESS": {
          const out = logouts.get(r.line);
          if (out !== undefined) { if (listed(r, r.user)) row(r.user, r.line, hostOf(r), r.ms, out, "normal"); logouts.delete(r.line); }
          else if (down) { if (listed(r, r.user)) row(r.user, r.line, hostOf(r), r.ms, lastboot || lastdown, lastboot ? "crash" : "down"); }
          else if (listed(r, r.user)) row(r.user, r.line, hostOf(r), r.ms, now, "now");
          break;
        }
        default: break;
      }
    }
    const begin = got.raw.length ? got.raw[0].ms : got.mtime;
    return { out: lines.map(l => l + "\n").join("") + `\n${basename(file)} begins ${fmtFull(begin)}\n` };
  };
}

export const last: Tool = makeLast(false);
export const lastb: Tool = makeLast(true);

export const utmpdump: Tool = (args, stdin, ctx) => {
  const p = parseOpts("utmpdump", args, { flags: "rh", values: "o", long: { reverse: "r", "output=": "o", help: "h" } });
  if (p.error) return { out: "", err: `${p.error}\nTry 'utmpdump --help' for more information.\n`, code: 1 };
  if (has(p, "h")) return { out: "Usage:\n utmpdump [options] [filename]\n\nDump UTMP and WTMP files in raw format.\n\nOptions:\n -o, --output <file>  write to file instead of standard output\n -r, --reverse        write back dumped data into utmp file\n" };
  if (has(p, "r")) return { out: "", err: "utmpdump: writing back a utmp file is not possible: the evidence is read-only\n", code: 1 };
  const file = p.operands[0];
  if (!file) return { out: "", err: stdin ? "utmpdump: stdin is text, not a utmp file: give the file name\n" : "Utmp dump of stdin\n", code: stdin ? 1 : 0 };
  const got = recordsOf(ctx, "utmpdump", file);
  if ("err" in got) return { out: "", err: got.err + "\n", code: 1 };
  const iso = (r: RawUtmp) => `${strftime("%Y-%m-%dT%H:%M:%S", new Date(r.ms))},${String(r.usec).padStart(6, "0")}+00:00`;
  const pad = (s: string, w: number) => s.padEnd(w);
  const out = got.raw.map(r =>
    `[${UTMP_TYPES[r.type]}] [${String(r.pid).padStart(5, "0")}] [${pad(r.id.slice(0, 4), 4)}] [${pad(r.user, 8)}] [${pad(r.line, 12)}] [${pad(r.host, 20)}] [${pad(r.addr, 15)}] [${iso(r)}]\n`).join("");
  const target = lastOpt(p, "o");
  if (target) {
    const e = ctx.write(ctx.resolve(target), out, false);
    if (e) return { out: "", err: `utmpdump: ${target}: ${e}\n`, code: 1 };
    return { out: "", err: `Utmp dump of ${file}\n` };
  }
  return { out, err: `Utmp dump of ${file}\n` };
};

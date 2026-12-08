/**
 * The read-only evidence filesystem plus the session's writable /tmp overlay.
 * Directories are implied by file paths (every ancestor of a file is a
 * directory) and by the image's explicit `dirs`.
 */
import type { MachineDir, MachineFile, MachineImage, UtmpRecord } from "./types";
import { encodeUtmp } from "./tools/wtmp";

const ENCODED = new WeakMap<MachineFile, string>();

/** A file's content (latin1 bytes for binary files), materialising encoded ones once. */
export function contentOf(f: MachineFile): string {
  if (f.encoding !== "utmp") return f.content;
  let s = ENCODED.get(f);
  if (s === undefined) { s = encodeUtmp(Array.isArray(f.records) ? f.records as UtmpRecord[] : []); ENCODED.set(f, s); }
  return s;
}

export const isBinary = (f: MachineFile) => !!f.binary || f.encoding === "utmp";

export function normalize(path: string): string {
  const out: string[] = [];
  for (const seg of path.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return "/" + out.join("/");
}

export function resolvePath(cwd: string, p: string, home: string): string {
  if (p === "~" || p.startsWith("~/")) p = home + p.slice(1);
  return normalize(p.startsWith("/") ? p : `${cwd}/${p}`);
}

export function basename(p: string): string {
  const t = p.replace(/\/+$/, "");
  if (!t) return "/";
  return t.slice(t.lastIndexOf("/") + 1);
}

export function dirname(p: string): string {
  const n = normalize(p);
  const i = n.lastIndexOf("/");
  return i <= 0 ? "/" : n.slice(0, i);
}

interface Index { dirs: Map<string, Set<string>> }
const INDEX = new WeakMap<MachineImage, Index>();

function addPath(dirs: Map<string, Set<string>>, path: string, isDir: boolean) {
  const n = normalize(path);
  if (isDir && !dirs.has(n)) dirs.set(n, new Set());
  let child = n;
  while (child !== "/") {
    const parent = dirname(child);
    if (!dirs.has(parent)) dirs.set(parent, new Set());
    dirs.get(parent)!.add(basename(child));
    child = parent;
  }
}

function indexOf(image: MachineImage): Index {
  let ix = INDEX.get(image);
  if (ix) return ix;
  const dirs = new Map<string, Set<string>>([["/", new Set()]]);
  for (const p of Object.keys(image.dirs ?? {})) addPath(dirs, p, true);
  for (const p of Object.keys(image.files)) addPath(dirs, p, false);
  ix = { dirs };
  INDEX.set(image, ix);
  return ix;
}

export const TMP_FILE_MODE = "-rw-rw-r--";

export class Vfs {
  private dirs: Map<string, Set<string>>;
  constructor(readonly image: MachineImage, private tmp: Record<string, string>) {
    const base = indexOf(image).dirs;
    if (Object.keys(tmp).length === 0) { this.dirs = base; return; }
    // Overlay: copy only the sets the /tmp files touch.
    this.dirs = new Map(base);
    for (const p of Object.keys(tmp)) {
      let child = p;
      while (child !== "/") {
        const parent = dirname(child);
        const set = new Set(this.dirs.get(parent) ?? []);
        set.add(basename(child));
        this.dirs.set(parent, set);
        child = parent;
      }
    }
  }

  isDir(p: string): boolean { return this.dirs.has(p); }
  isFile(p: string): boolean { return Object.prototype.hasOwnProperty.call(this.tmp, p) || Object.prototype.hasOwnProperty.call(this.image.files, p); }
  exists(p: string): boolean { return this.isDir(p) || this.isFile(p); }

  file(p: string): MachineFile | undefined {
    if (Object.prototype.hasOwnProperty.call(this.tmp, p)) {
      return { content: this.tmp[p], mode: TMP_FILE_MODE, owner: `${this.image.user}:${this.image.user}`, mtime: this.image.now };
    }
    return Object.prototype.hasOwnProperty.call(this.image.files, p) ? this.image.files[p] : undefined;
  }

  dirMeta(p: string): MachineDir {
    const d = this.image.dirs?.[p];
    if (p === "/tmp" || p.startsWith("/tmp/")) return { mode: "drwxrwxrwt", owner: "root:root", mtime: this.image.now, ...d };
    return d ?? {};
  }

  /** Child names, sorted the way `ls` lists them. */
  list(dir: string): string[] {
    return [...(this.dirs.get(dir) ?? [])].sort(lsCompare);
  }
}

/** ls order: case-insensitive, leading dots ignored (en_US-like), then bytewise. */
export function lsCompare(a: string, b: string): number {
  const ka = a.replace(/^\.+/, "").toLowerCase(), kb = b.replace(/^\.+/, "").toLowerCase();
  if (ka !== kb) return ka < kb ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

// ─── Globbing ────────────────────────────────────────────────────────────────

/**
 * A glob source: the word's text where every QUOTED character is preceded by a
 * backslash, so `"*".txt` matches a literal star. Returns null when the word has
 * no unquoted glob character (no expansion).
 */
export function hasGlob(src: string): boolean {
  for (let i = 0; i < src.length; i++) {
    if (src[i] === "\\") { i++; continue; }
    if (src[i] === "*" || src[i] === "?" || src[i] === "[") return true;
  }
  return false;
}

/** Literal text of a glob source (backslashes removed). */
export function unescapeGlob(src: string): string {
  return src.replace(/\\(.)/g, "$1");
}

function segmentRegex(seg: string): RegExp {
  let re = "";
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i];
    if (c === "\\" && i + 1 < seg.length) { re += escapeRe(seg[++i]); continue; }
    if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else if (c === "[") {
      const end = seg.indexOf("]", i + 2);
      if (end === -1) { re += "\\["; continue; }
      let body = seg.slice(i + 1, end);
      if (body.startsWith("!") || body.startsWith("^")) body = "^" + body.slice(1);
      re += "[" + body.replace(/\\/g, "\\\\") + "]";
      i = end;
    } else re += escapeRe(c);
  }
  return new RegExp(`^${re}$`);
}

export function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
}

/** Expands a glob source against the filesystem; no match leaves the word as typed (bash default). */
export function expandGlob(src: string, vfs: Vfs, cwd: string, home: string): string[] {
  if (!hasGlob(src)) return [unescapeGlob(src)];
  let text = src;
  if (text === "~" || text.startsWith("~/")) text = home + text.slice(1);
  const absolute = text.startsWith("/");
  const segs = text.split("/").filter((s, i) => s !== "" || i === 0).filter(s => s !== "");
  // Each candidate: [display prefix, absolute dir]
  let cands: { shown: string; abs: string }[] = [{ shown: absolute ? "/" : "", abs: absolute ? "/" : cwd }];
  for (let si = 0; si < segs.length; si++) {
    const seg = segs[si];
    const last = si === segs.length - 1;
    const next: { shown: string; abs: string }[] = [];
    for (const c of cands) {
      const join = (name: string) => ({
        shown: c.shown === "" ? name : c.shown.endsWith("/") ? c.shown + name : `${c.shown}/${name}`,
        abs: normalize(`${c.abs}/${name}`),
      });
      if (!hasGlob(seg)) {
        const name = unescapeGlob(seg);
        const j = join(name);
        if (name === "." || name === ".." || vfs.exists(j.abs)) next.push(j);
        continue;
      }
      if (!vfs.isDir(c.abs)) continue;
      const re = segmentRegex(seg);
      const dotOk = unescapeGlob(seg).startsWith(".");
      for (const name of vfs.list(c.abs)) {
        if (name.startsWith(".") && !dotOk) continue;
        if (!re.test(name)) continue;
        const j = join(name);
        if (!last && !vfs.isDir(j.abs)) continue;
        next.push(j);
      }
    }
    cands = next;
    if (!cands.length) break;
  }
  const out = cands.map(c => c.shown + (text.endsWith("/") && !c.shown.endsWith("/") ? "/" : ""));
  return out.length ? out.sort() : [unescapeGlob(src)];
}

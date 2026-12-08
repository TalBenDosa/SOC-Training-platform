/**
 * wp: WP-CLI (2.x) on the analysis workstation, reading a WordPress copy from the
 * evidence. The site's files come from the image's filesystem (plugin and theme
 * headers, wp-includes/version.php); its database comes from the structured
 * `records` of the collected dump (a MachineFile whose records have kind "wp-db"
 * and whose `path` is the WordPress folder), the same rows the .sql text shows.
 *
 * Output follows WP-CLI's own formatter: an ASCII table on a terminal, tab-separated
 * rows WITH the header line when piped (php-cli-tools picks the Tabular renderer when
 * stdout is not a TTY), csv through fputcsv rules, json, ids and count. Commands:
 *
 *   wp user list [--role=R] [--field=F | --fields=A,B] [--orderby=F] [--order=asc|desc] [--format=F]
 *   wp user get <id|login|email> [--field=F] [--format=F]
 *   wp user meta list <user> [--keys=a,b] [--unserialize] [--format=F]
 *   wp user application-password list <user> [--FIELD=VALUE] [--field=F | --fields=A,B] [--orderby=F] [--order=asc|desc] [--format=F]
 *   wp widget list <sidebar-id> [--fields=A,B] [--format=F]
 *   wp plugin list [--status=S] [--field=F | --fields=A,B] [--format=F]
 *   wp theme list [--status=S] [--fields=A,B] [--format=F]
 *   wp option get <name> [--format=json]
 *   wp option list [--search=PATTERN] [--fields=A,B] [--format=F]
 *   wp core version
 *
 * Global: --path=<dir> (otherwise the folder holding wp-load.php at or above the
 * current directory), --allow-root, --skip-plugins, --skip-themes, --url (ignored).
 */
import type { Ctx, Tool } from "../context";
import type { CmdResult } from "../types";
import { contentOf, normalize } from "../vfs";

// ─── PHP serialize / unserialize (the formats wp_options and wp_usermeta store) ───

export type PhpValue = string | number | boolean | null | PhpValue[] | { [k: string]: PhpValue } | PhpObject;
/** A PHP object (stdClass and friends) keeps its class name and property order. */
export interface PhpObject { __class: string; props: [string, PhpValue][] }
/** An associative PHP array that must keep its keys and order: [key, value] pairs. */
export interface PhpAssoc { __assoc: [string | number, PhpValue][] }

const isObj = (v: unknown): v is PhpObject => !!v && typeof v === "object" && "__class" in (v as object);
const isAssoc = (v: unknown): v is PhpAssoc => !!v && typeof v === "object" && "__assoc" in (v as object);

/** PHP's serialize(). Strings count BYTES (UTF-8), like PHP. */
export function phpSerialize(v: PhpValue | PhpAssoc): string {
  const bytes = (s: string) => new TextEncoder().encode(s).length;
  const key = (k: string | number) => (typeof k === "number" || /^(0|-?[1-9]\d*)$/.test(String(k)) ? `i:${k};` : `s:${bytes(String(k))}:"${k}";`);
  if (v === null) return "N;";
  if (typeof v === "boolean") return `b:${v ? 1 : 0};`;
  if (typeof v === "number") return Number.isInteger(v) ? `i:${v};` : `d:${v};`;
  if (typeof v === "string") return `s:${bytes(v)}:"${v}";`;
  if (isObj(v)) return `O:${v.__class.length}:"${v.__class}":${v.props.length}:{${v.props.map(([k, x]) => key(k) + phpSerialize(x)).join("")}}`;
  if (isAssoc(v)) return `a:${v.__assoc.length}:{${v.__assoc.map(([k, x]) => key(k) + phpSerialize(x as PhpValue)).join("")}}`;
  if (Array.isArray(v)) return `a:${v.length}:{${v.map((x, i) => `i:${i};` + phpSerialize(x)).join("")}}`;
  const ents = Object.entries(v);
  return `a:${ents.length}:{${ents.map(([k, x]) => key(k) + phpSerialize(x)).join("")}}`;
}

/** The parsed form keeps order: arrays become [key, value] pair lists. */
export type Php = { t: "s"; v: string } | { t: "i"; v: number } | { t: "d"; v: number } | { t: "b"; v: boolean } | { t: "N" }
  | { t: "a"; v: [string | number, Php][] } | { t: "O"; cls: string; v: [string, Php][] };

/** PHP's unserialize(), or null when the text is not serialized data (maybe_unserialize keeps the string). */
export function phpUnserialize(text: string): Php | null {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b = enc.encode(text);
  let i = 0;
  const ch = () => String.fromCharCode(b[i]);
  const until = (c: string) => { const s = i; while (i < b.length && ch() !== c) i++; const r = dec.decode(b.subarray(s, i)); i++; return r; };
  const val = (): Php => {
    const t = ch(); i += 2; // "x:"
    if (t === "N") { return { t: "N" }; }
    if (t === "b") return { t: "b", v: until(";") === "1" };
    if (t === "i") return { t: "i", v: Number(until(";")) };
    if (t === "d") return { t: "d", v: Number(until(";")) };
    if (t === "s") { const n = Number(until(":")); i++; const s = dec.decode(b.subarray(i, i + n)); i += n + 2; return { t: "s", v: s }; }
    if (t === "a") {
      const n = Number(until(":")); i++;
      const out: [string | number, Php][] = [];
      for (let k = 0; k < n; k++) { const kk = val(); out.push([kk.t === "i" ? kk.v : (kk as { v: string }).v, val()]); }
      i++;
      return { t: "a", v: out };
    }
    if (t === "O") {
      until(":"); i++; const cls = until('"'); i++; const n = Number(until(":")); i++;
      const out: [string, Php][] = [];
      for (let k = 0; k < n; k++) { const kk = val(); out.push([String((kk as { v: string | number }).v), val()]); }
      i++;
      return { t: "O", cls, v: out };
    }
    throw new Error("bad");
  };
  if (!/^(?:[aOsibdN][:;])/.test(text.trim())) return null;
  try { const r = val(); return i >= b.length - 1 ? r : null; } catch { return null; }
}

const toJsonValue = (p: Php): unknown => {
  switch (p.t) {
    case "N": return null;
    case "a": {
      const list = p.v.every(([k], n) => k === n);
      return list ? p.v.map(([, x]) => toJsonValue(x)) : Object.fromEntries(p.v.map(([k, x]) => [String(k), toJsonValue(x)]));
    }
    case "O": return Object.fromEntries(p.v.map(([k, x]) => [k, toJsonValue(x)]));
    default: return p.v;
  }
};

const phpStr = (s: string) => `'${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;

/** PHP 8.1 var_export(), which `wp option get` uses for arrays and objects. */
function varExport(p: Php, indent = ""): string {
  switch (p.t) {
    case "N": return "NULL";
    case "b": return p.v ? "true" : "false";
    case "i": return String(p.v);
    case "d": return Number.isInteger(p.v) ? `${p.v}.0` : String(p.v);
    case "s": return phpStr(p.v);
    case "a": {
      let s = "array (\n";
      for (const [k, x] of p.v) {
        const kk = typeof k === "number" ? String(k) : phpStr(k);
        s += x.t === "a" || x.t === "O" ? `${indent}  ${kk} => \n${indent}  ${varExport(x, indent + "  ")},\n` : `${indent}  ${kk} => ${varExport(x, indent + "  ")},\n`;
      }
      return s + `${indent})`;
    }
    case "O": {
      // PHP >= 7.3 exports stdClass as a cast array, properties indented by three spaces.
      let s = p.cls === "stdClass" ? "(object) array(\n" : `\\${p.cls}::__set_state(array(\n`;
      for (const [k, x] of p.v) {
        s += x.t === "a" || x.t === "O" ? `${indent}   ${phpStr(k)} => \n${indent}  ${varExport(x, indent + "  ")},\n` : `${indent}   ${phpStr(k)} => ${varExport(x, indent + "  ")},\n`;
      }
      return s + `${indent})${p.cls === "stdClass" ? "" : ")"}`;
    }
  }
}

// ─── The database dump's records ──────────────────────────────────────────────

export interface WpUserRow { ID: number; user_login: string; user_pass: string; user_nicename: string; user_email: string; user_url: string; user_registered: string; user_activation_key: string; user_status: number; display_name: string }
export interface WpMetaRow { umeta_id: number; user_id: number; meta_key: string; meta_value: string }
export interface WpOptionRow { option_id: number; option_name: string; option_value: string; autoload: string }
export interface WpDbRecords { kind: "wp-db"; path: string; prefix: string; users: WpUserRow[]; usermeta: WpMetaRow[]; options: WpOptionRow[] }

// ─── Output formatting (WP-CLI's Formatter) ───────────────────────────────────

type Row = Record<string, string | number | boolean | null>;

function cell(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "boolean") return v ? "1" : "";
  return String(v);
}

function csvField(s: string): string {
  // PHP's fputcsv encloses a field that holds the delimiter, a quote, a backslash or any whitespace.
  return /[,"\s\\]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function format(rows: Row[], fields: string[], fmt: string, tty: boolean, idField = "ID"): CmdResult {
  switch (fmt) {
    case "count": return { out: `${rows.length}\n` };
    case "ids": return { out: rows.map(r => cell(r[idField])).join(" ") + (rows.length ? "\n" : "") };
    case "json": return { out: JSON.stringify(rows.map(r => Object.fromEntries(fields.map(f => [f, r[f] ?? null])))).replace(/\//g, "\\/") + "\n" };
    case "csv": return { out: [fields.join(","), ...rows.map(r => fields.map(f => csvField(cell(r[f]))).join(","))].map(l => l + "\n").join("") };
    case "yaml": return { out: "---\n" + rows.map(r => fields.map((f, i) => `${i === 0 ? "- " : "  "}${f}: ${JSON.stringify(cell(r[f])).replace(/^"(.*)"$/, (_m, x: string) => (/^[\w.@\-/: ]*$/.test(x) && x !== "" && !/^\d+$/.test(x) ? x : `"${x}"`))}`).join("\n")).join("\n") + "\n" };
    case "table": default: {
      const data = rows.map(r => fields.map(f => cell(r[f])));
      if (!tty) return { out: [fields, ...data].map(l => l.join("\t") + "\n").join("") };
      const w = fields.map((f, i) => Math.max(f.length, ...data.map(d => d[i].length)));
      const border = "+" + w.map(n => "-".repeat(n + 2)).join("+") + "+";
      const line = (cells: string[]) => "| " + cells.map((c, i) => c.padEnd(w[i])).join(" | ") + " |";
      return { out: [border, line(fields), border, ...data.map(line), border].map(l => l + "\n").join("") };
    }
  }
}

// ─── Arguments ────────────────────────────────────────────────────────────────

interface Args { pos: string[]; assoc: Record<string, string>; flags: Set<string> }

function parse(args: string[]): Args {
  const out: Args = { pos: [], assoc: {}, flags: new Set() };
  for (const a of args) {
    const m = /^--([a-z0-9_-]+)(?:=(.*))?$/is.exec(a);
    if (m) { if (m[2] === undefined) out.flags.add(m[1]); else out.assoc[m[1]] = m[2]; }
    else out.pos.push(a);
  }
  return out;
}

const err = (msg: string): CmdResult => ({ out: "", err: `Error: ${msg}\n`, code: 1 });

// ─── Locating the install and its database ────────────────────────────────────

function findInstall(ctx: Ctx, a: Args): { path: string } | CmdResult {
  if (a.assoc.path !== undefined) {
    const p = normalize(ctx.resolve(a.assoc.path));
    if (!ctx.vfs.file(`${p}/wp-load.php`)) return err(`This does not seem to be a WordPress installation.\nThe used path is: ${p}/\nPass --path=\`path/to/wordpress\` or run \`wp core download\`.`);
    return { path: p };
  }
  for (let d = ctx.cwd; ; d = d.slice(0, d.lastIndexOf("/")) || "/") {
    if (ctx.vfs.file(normalize(`${d}/wp-load.php`))) return { path: normalize(d) };
    if (d === "/") break;
  }
  return err(`This does not seem to be a WordPress installation.\nThe used path is: ${ctx.cwd.replace(/\/?$/, "/")}\nPass --path=\`path/to/wordpress\` or run \`wp core download\`.`);
}

function dbFor(ctx: Ctx, path: string): WpDbRecords | null {
  for (const f of Object.values(ctx.image.files)) {
    const r = f.records as WpDbRecords | undefined;
    if (r && typeof r === "object" && !Array.isArray(r) && r.kind === "wp-db" && normalize(r.path) === path) return r;
  }
  return null;
}

const option = (db: WpDbRecords, name: string) => db.options.find(o => o.option_name === name);
const optArray = (db: WpDbRecords, name: string): string[] => {
  const o = option(db, name);
  const p = o ? phpUnserialize(o.option_value) : null;
  return p && p.t === "a" ? p.v.map(([, x]) => (x.t === "s" ? x.v : "")) : [];
};

function rolesOf(db: WpDbRecords, id: number): string[] {
  const m = db.usermeta.find(x => x.user_id === id && x.meta_key === `${db.prefix}capabilities`);
  const p = m ? phpUnserialize(m.meta_value) : null;
  return p && p.t === "a" ? p.v.filter(([, x]) => x.t === "b" && x.v).map(([k]) => String(k)) : [];
}

// ─── Plugin and theme headers from the files ──────────────────────────────────

function header(text: string, name: string): string {
  const m = new RegExp(`^[ \\t\\/*#@]*${name}:(.*)$`, "mi").exec(text.slice(0, 8192));
  return m ? m[1].replace(/\s*(?:\*\/|\?>).*$/, "").trim() : "";
}

interface Item { name: string; file: string; title: string; version: string }

function pluginsIn(ctx: Ctx, dir: string): Item[] {
  if (!ctx.vfs.isDir(dir)) return [];
  const out: Item[] = [];
  for (const n of ctx.vfs.list(dir)) {
    const abs = `${dir}/${n}`;
    const candidates = ctx.vfs.isDir(abs) ? ctx.vfs.list(abs).filter(x => x.endsWith(".php")).map(x => ({ abs: `${abs}/${x}`, file: `${n}/${x}` })) : n.endsWith(".php") ? [{ abs, file: n }] : [];
    for (const c of candidates) {
      const f = ctx.vfs.file(c.abs);
      if (!f) continue;
      const text = contentOf(f);
      const title = header(text, "Plugin Name");
      if (!title) continue;
      out.push({ name: c.file.includes("/") ? c.file.split("/")[0] : c.file.replace(/\.php$/, ""), file: c.file, title, version: header(text, "Version") });
      break;
    }
  }
  return out;
}

function updates(db: WpDbRecords, transient: string): Map<string, string> {
  const o = option(db, transient);
  const p = o ? phpUnserialize(o.option_value) : null;
  const res = new Map<string, string>();
  if (!p || p.t !== "O") return res;
  const response = p.v.find(([k]) => k === "response")?.[1];
  if (!response || response.t !== "a") return res;
  for (const [file, info] of response.v) {
    const nv = info.t === "O" ? info.v.find(([k]) => k === "new_version")?.[1] : info.t === "a" ? info.v.find(([k]) => k === "new_version")?.[1] : undefined;
    if (nv && nv.t === "s") res.set(String(file), nv.v);
  }
  return res;
}

function pickFields(a: Args, all: string[], defaults: string[]): { fields: string[]; field?: string } | CmdResult {
  if (a.assoc.field !== undefined) {
    if (!all.includes(a.assoc.field)) return err(`Invalid field: ${a.assoc.field}.`);
    return { fields: [a.assoc.field], field: a.assoc.field };
  }
  if (a.assoc.fields !== undefined) {
    const fs = a.assoc.fields.split(",").map(s => s.trim()).filter(Boolean);
    const bad = fs.find(f => !all.includes(f));
    if (bad) return err(`Invalid field: ${bad}.`);
    return { fields: fs };
  }
  return { fields: defaults };
}

function emit(rows: Row[], pf: { fields: string[]; field?: string }, a: Args, ctx: Ctx, idField?: string): CmdResult {
  if (pf.field) return { out: rows.map(r => cell(r[pf.field!]) + "\n").join("") };
  const fmt = a.assoc.format ?? "table";
  if (!["table", "csv", "json", "count", "ids", "yaml"].includes(fmt)) return err(`Invalid format: ${fmt}`);
  return format(rows, pf.fields, fmt, ctx.tty, idField);
}

// ─── Commands ─────────────────────────────────────────────────────────────────

const USER_ALL = ["ID", "user_login", "display_name", "user_email", "user_registered", "roles", "user_pass", "user_nicename", "user_url", "user_activation_key", "user_status", "spam", "deleted", "caps", "cap_key", "allcaps", "filter", "url"];
const USER_DEFAULT = ["ID", "user_login", "display_name", "user_email", "user_registered", "roles"];

function userRow(db: WpDbRecords, u: WpUserRow, joiner = ","): Row {
  return { ...u, roles: rolesOf(db, u.ID).join(joiner), url: "" };
}

function findUser(db: WpDbRecords, key: string): WpUserRow | undefined {
  return /^\d+$/.test(key) ? db.users.find(u => u.ID === Number(key)) : db.users.find(u => u.user_login === key) ?? db.users.find(u => u.user_email.toLowerCase() === key.toLowerCase());
}

function userCmd(a: Args, db: WpDbRecords, ctx: Ctx): CmdResult {
  const sub = a.pos[1];
  if (sub === "list") {
    let users = [...db.users];
    if (a.assoc.role) users = users.filter(u => rolesOf(db, u.ID).includes(a.assoc.role));
    const orderby = (a.assoc.orderby ?? "login").toLowerCase();
    const key = (u: WpUserRow): string | number => (orderby === "id" ? u.ID : orderby === "registered" || orderby === "user_registered" ? u.user_registered : orderby === "email" || orderby === "user_email" ? u.user_email : orderby === "display_name" ? u.display_name : u.user_login);
    users.sort((x, y) => { const p = key(x), q = key(y); return typeof p === "number" && typeof q === "number" ? p - q : String(p).localeCompare(String(q)); });
    if ((a.assoc.order ?? "asc").toLowerCase() === "desc") users.reverse();
    const pf = pickFields(a, USER_ALL, USER_DEFAULT);
    if ("out" in pf) return pf;
    return emit(users.map(u => userRow(db, u)), pf, a, ctx);
  }
  if (sub === "get") {
    const key = a.pos[2];
    if (!key) return err("Too few positional arguments.");
    const u = findUser(db, key);
    if (!u) return err(`Invalid user ID, email or login: '${key}'`);
    const row = userRow(db, u, ", ");
    const order = ["ID", "user_login", "user_pass", "user_nicename", "user_email", "user_url", "user_registered", "user_activation_key", "user_status", "display_name", "roles"];
    if (a.assoc.field) return row[a.assoc.field] !== undefined ? { out: cell(row[a.assoc.field]) + "\n" } : err(`Invalid field: ${a.assoc.field}.`);
    if (a.assoc.format === "json") return { out: JSON.stringify(Object.fromEntries(order.map(k => [k, row[k]]))).replace(/\//g, "\\/") + "\n" };
    return format(order.map(k => ({ Field: k, Value: cell(row[k]) })), ["Field", "Value"], a.assoc.format ?? "table", ctx.tty);
  }
  if (sub === "meta" && a.pos[2] === "list") {
    const key = a.pos[3];
    if (!key) return err("Too few positional arguments.");
    const u = findUser(db, key);
    if (!u) return err(`Invalid user ID, email or login: '${key}'`);
    let metas = db.usermeta.filter(m => m.user_id === u.ID);
    if (a.assoc.keys) { const ks = a.assoc.keys.split(","); metas = metas.filter(m => ks.includes(m.meta_key)); }
    // CommandWithMeta::list_() prints meta_value as stored (the serialized string) unless
    // --unserialize is given; then the Formatter json_encode()s arrays for table and csv,
    // and json output nests them. Its formats: table, csv, json, yaml, count.
    const unser = a.flags.has("unserialize");
    const fmt = a.assoc.format ?? "table";
    if (!["table", "csv", "json", "yaml", "count"].includes(fmt)) return err(`Invalid format: ${fmt}`);
    const parsed = metas.map(m => { const p = unser ? phpUnserialize(m.meta_value) : null; return { m, p: p && (p.t === "a" || p.t === "O") ? p : null }; });
    if (fmt === "json") return { out: JSON.stringify(parsed.map(({ m, p }) => ({ user_id: u.ID, meta_key: m.meta_key, meta_value: p ? toJsonValue(p) : m.meta_value }))).replace(/\//g, "\\/") + "\n" };
    const rows = parsed.map(({ m, p }) => ({ user_id: u.ID, meta_key: m.meta_key, meta_value: p ? JSON.stringify(toJsonValue(p)).replace(/\//g, "\\/") : m.meta_value }));
    return emit(rows, { fields: ["user_id", "meta_key", "meta_value"] }, a, ctx);
  }
  if (sub === "application-password" && a.pos[2] === "list") return appPasswordList(a, db, ctx);
  if (sub === "application-password") return err(`'${a.pos[2] ?? ""}' is not a registered subcommand of 'user application-password'. See 'wp help user application-password' for available subcommands.`);
  return err(`'${sub ?? ""}' is not a registered subcommand of 'user'. See 'wp help user' for available subcommands.`);
}

// User_Application_Password_Command::list_() (wp-cli/entity-command): the items exactly as
// WP_Application_Passwords::get_user_application_passwords() returns them from the
// _application_passwords user meta, so created and last_used stay Unix timestamps and a key
// never used has an empty last_used and last_ip. Any field works as a filter (--name=...),
// with --app-id, --last-used and --last-ip as aliases; default order: created, descending.
const APP_PW_FIELDS = ["uuid", "app_id", "name", "password", "created", "last_used", "last_ip"];

function appPasswordList(a: Args, db: WpDbRecords, ctx: Ctx): CmdResult {
  const key = a.pos[3];
  if (!key) return err("Too few positional arguments.");
  const u = findUser(db, key);
  if (!u) return err(`Invalid user ID, email or login: '${key}'`);
  const meta = db.usermeta.find(m => m.user_id === u.ID && m.meta_key === "_application_passwords");
  const parsed = meta ? phpUnserialize(meta.meta_value) : null;
  let rows: Row[] = parsed && parsed.t === "a"
    ? parsed.v.map(([, item]) => {
      const pairs = item.t === "a" ? item.v : [];
      const get = (f: string) => { const v = pairs.find(([k]) => k === f)?.[1]; return !v || v.t === "N" ? null : v.t === "b" ? v.v : (v.v as string | number); };
      return Object.fromEntries(APP_PW_FIELDS.map(f => [f, get(f)]));
    })
    : [];
  const alias: Record<string, string> = { "app-id": "app_id", "last-used": "last_used", "last-ip": "last_ip" };
  for (const [k, v] of Object.entries(a.assoc)) {
    const f = alias[k] ?? k;
    if (APP_PW_FIELDS.includes(f)) rows = rows.filter(r => cell(r[f]) === v);
  }
  const orderby = a.assoc.orderby ?? "created";
  if (!APP_PW_FIELDS.includes(orderby)) return err(`Invalid field: ${orderby}.`);
  rows.sort((x, y) => { const p = x[orderby], q = y[orderby]; return typeof p === "number" && typeof q === "number" ? p - q : cell(p).localeCompare(cell(q)); });
  if ((a.assoc.order ?? "desc").toLowerCase() === "desc") rows.reverse();
  const pf = pickFields(a, APP_PW_FIELDS, APP_PW_FIELDS);
  if ("out" in pf) return pf;
  return emit(rows, pf, a, ctx, "uuid");
}

// Widget_Command::list_() (wp-cli/widget-command): one row per widget in the sidebar, from the
// sidebars_widgets option; position counts from 1; options is that widget's own instance from
// the widget_<id_base> option (the Formatter json_encode()s it for table and csv). A sidebar the
// theme does not register is refused ("Invalid sidebar."): here, one sidebars_widgets does not hold.
function widgetCmd(a: Args, db: WpDbRecords, ctx: Ctx): CmdResult {
  if (a.pos[1] !== "list") return err(`'${a.pos[1] ?? ""}' is not a registered subcommand of 'widget'. See 'wp help widget' for available subcommands.`);
  const sidebar = a.pos[2];
  if (!sidebar) return err("Too few positional arguments.");
  const sw = option(db, "sidebars_widgets");
  const p = sw ? phpUnserialize(sw.option_value) : null;
  const entry = p && p.t === "a" ? p.v.find(([k]) => k === sidebar && k !== "array_version") : undefined;
  if (!entry) return err("Invalid sidebar.");
  const ids = entry[1].t === "a" ? entry[1].v.map(([, x]) => (x.t === "s" ? x.v : "")) : [];
  const items = ids.map((id, i) => {
    const m = /^(.+)-(\d+)$/.exec(id);
    const name = m ? m[1] : id;
    const all = m ? option(db, `widget_${name}`) : undefined;
    const parsedAll = all ? phpUnserialize(all.option_value) : null;
    const inst = parsedAll && parsedAll.t === "a" ? parsedAll.v.find(([k]) => String(k) === m![2])?.[1] : undefined;
    return { name, id, position: i + 1, options: inst ? toJsonValue(inst) : null };
  });
  const pf = pickFields(a, ["name", "id", "position", "options"], ["name", "id", "position", "options"]);
  if ("out" in pf) return pf;
  // json_encode() escapes every "/" as "\/", in the nested options as everywhere else.
  if (a.assoc.format === "json") return { out: JSON.stringify(items.map(r => Object.fromEntries(pf.fields.map(f => [f, r[f as keyof typeof r]])))).replace(/\//g, "\\/") + "\n" };
  const rows: Row[] = items.map(r => ({ ...r, options: JSON.stringify(r.options).replace(/\//g, "\\/") }));
  return emit(rows, pf, a, ctx, "id");
}

function pluginCmd(a: Args, db: WpDbRecords, ctx: Ctx, path: string): CmdResult {
  if (a.pos[1] !== "list") return err(`'${a.pos[1] ?? ""}' is not a registered subcommand of 'plugin'. See 'wp help plugin' for available subcommands.`);
  const active = new Set(optArray(db, "active_plugins"));
  const auto = new Set(optArray(db, "auto_update_plugins"));
  const ups = updates(db, "_site_transient_update_plugins");
  const items = pluginsIn(ctx, `${path}/wp-content/plugins`).sort((x, y) => x.title.toLowerCase().localeCompare(y.title.toLowerCase()));
  const rows: Row[] = items.map(it => ({
    name: it.name, status: active.has(it.file) ? "active" : "inactive", update: ups.has(it.file) ? "available" : "none", version: it.version,
    update_version: ups.get(it.file) ?? "", auto_update: auto.has(it.file) ? "on" : "off", file: it.file, title: it.title,
  }));
  for (const mu of pluginsIn(ctx, `${path}/wp-content/mu-plugins`)) rows.push({ name: mu.name, status: "must-use", update: "", version: mu.version, update_version: "", auto_update: "off", file: mu.file, title: mu.title });
  const filtered = a.assoc.status ? rows.filter(r => r.status === a.assoc.status) : rows;
  const pf = pickFields(a, ["name", "status", "update", "version", "update_version", "auto_update", "file", "title"], ["name", "status", "update", "version", "update_version", "auto_update"]);
  if ("out" in pf) return pf;
  return emit(filtered, pf, a, ctx, "name");
}

function themeCmd(a: Args, db: WpDbRecords, ctx: Ctx, path: string): CmdResult {
  if (a.pos[1] !== "list") return err(`'${a.pos[1] ?? ""}' is not a registered subcommand of 'theme'. See 'wp help theme' for available subcommands.`);
  const dir = `${path}/wp-content/themes`;
  const stylesheet = option(db, "stylesheet")?.option_value, template = option(db, "template")?.option_value;
  const ups = updates(db, "_site_transient_update_themes");
  const rows: Row[] = [];
  for (const n of ctx.vfs.isDir(dir) ? ctx.vfs.list(dir) : []) {
    const f = ctx.vfs.file(`${dir}/${n}/style.css`);
    if (!f) continue;
    const text = contentOf(f);
    if (!header(text, "Theme Name")) continue;
    rows.push({ name: n, status: n === stylesheet ? "active" : n === template ? "parent" : "inactive", update: ups.has(n) ? "available" : "none", version: header(text, "Version"), update_version: ups.get(n) ?? "", auto_update: "off", title: header(text, "Theme Name") });
  }
  const filtered = a.assoc.status ? rows.filter(r => r.status === a.assoc.status) : rows;
  const pf = pickFields(a, ["name", "status", "update", "version", "update_version", "auto_update", "title"], ["name", "status", "update", "version", "update_version", "auto_update"]);
  if ("out" in pf) return pf;
  return emit(filtered, pf, a, ctx, "name");
}

function optionCmd(a: Args, db: WpDbRecords, ctx: Ctx): CmdResult {
  const sub = a.pos[1];
  if (sub === "get") {
    const name = a.pos[2];
    if (!name) return err("Too few positional arguments.");
    const o = option(db, name);
    if (!o) return err(`Could not get '${name}' option. Does it exist?`);
    const p = phpUnserialize(o.option_value);
    if (a.assoc.format === "json") return { out: JSON.stringify(p ? toJsonValue(p) : o.option_value).replace(/\//g, "\\/") + "\n" };
    if (p && (p.t === "a" || p.t === "O")) return { out: varExport(p) + "\n" };
    return { out: o.option_value + "\n" };
  }
  if (sub === "list") {
    let opts = [...db.options];
    if (a.assoc.search) { const re = new RegExp("^" + a.assoc.search.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$"); opts = opts.filter(o => re.test(o.option_name)); }
    const pf = pickFields(a, ["option_id", "option_name", "option_value", "autoload", "size_bytes"], ["option_name", "option_value"]);
    if ("out" in pf) return pf;
    return emit(opts.map(o => ({ ...o, size_bytes: new TextEncoder().encode(o.option_value).length })), pf, a, ctx);
  }
  return err(`'${sub ?? ""}' is not a registered subcommand of 'option'. See 'wp help option' for available subcommands.`);
}

const HELP = `NAME

  wp

DESCRIPTION

  Manage WordPress through the command-line.

SYNOPSIS

  wp <command>

SUBCOMMANDS (on this workstation, over the collected copy)

  core version          Displays the WordPress version.
  option get|list       Retrieves an option value, or lists options.
  plugin list           Gets a list of plugins.
  theme list            Gets a list of themes.
  user list|get         Lists users, or gets details about one.
  user meta list        Lists all metadata for a user.
  user application-password list
                        Lists all application passwords associated with a user.
  widget list           Lists widgets associated with a sidebar.

GLOBAL PARAMETERS

  --path=<path>         Path to the WordPress files.
`;

export const wp: Tool = (args, _stdin, ctx) => {
  const a = parse(args);
  if (!a.pos.length || a.pos[0] === "help" || a.flags.has("help")) return { out: HELP };
  const cmd = a.pos[0];
  if (!["core", "option", "plugin", "theme", "user", "widget"].includes(cmd)) return err(`'${cmd}' is not a registered wp command. See 'wp help' for available commands.`);
  const inst = findInstall(ctx, a);
  if ("out" in inst) return inst;
  if (cmd === "core") {
    if (a.pos[1] !== "version") return err(`'${a.pos[1] ?? ""}' is not a registered subcommand of 'core'. See 'wp help core' for available subcommands.`);
    const f = ctx.vfs.file(`${inst.path}/wp-includes/version.php`);
    const m = f ? /\$wp_version\s*=\s*'([^']+)'/.exec(contentOf(f)) : null;
    return m ? { out: m[1] + "\n" } : err("Can't find WordPress version.");
  }
  const db = dbFor(ctx, inst.path);
  if (!db) return err("Error establishing a database connection.");
  if (cmd === "user") return userCmd(a, db, ctx);
  if (cmd === "plugin") return pluginCmd(a, db, ctx, inst.path);
  if (cmd === "theme") return themeCmd(a, db, ctx, inst.path);
  if (cmd === "widget") return widgetCmd(a, db, ctx);
  return optionCmd(a, db, ctx);
};

/**
 * Coaching for the code a learner writes in a mission (KQL, Sigma, YARA). The engines keep
 * their real wording (it is what the learner will meet in the product); this layer adds one
 * line that says what to DO about it, and warns about code that runs but does not do what
 * it looks like (a backslash eaten by an escape, a curly quote from a copied document, a
 * Sigma field that no event has). Shared by the browser benches and the server grader.
 */
import { didYouMean } from "@/lib/kql/errors";
import { lex } from "@/lib/kql/lexer";

// ─── Pasted typography ───────────────────────────────────────────────────────

const SINGLE = /[\u2018\u2019\u201A\u201B\u2032]/g;
const DOUBLE = /[\u201C\u201D\u201E\u201F\u2033]/g;
const SPACES = /[\u00A0\u2007\u202F\u2002\u2003\u2009]/g;
const INVISIBLE = /[\u200B\u200C\u200D\u2060\uFEFF]/g;

export interface TypographyFix { text: string; quotes: number; spaces: number; invisible: number }

/** Straight quotes, plain spaces and no zero-width characters: what a code box needs from a paste. */
export function normalizeTypography(text: string): TypographyFix {
  let quotes = 0, spaces = 0, invisible = 0;
  const out = text
    .replace(SINGLE, () => { quotes++; return "'"; })
    .replace(DOUBLE, () => { quotes++; return "\""; })
    .replace(SPACES, () => { spaces++; return " "; })
    .replace(INVISIBLE, () => { invisible++; return ""; });
  return { text: out, quotes, spaces, invisible };
}

/** One line for the note under the editor after a paste was cleaned, or null when nothing changed. */
export function describeTypographyFix(f: TypographyFix): string | null {
  const parts: string[] = [];
  if (f.quotes) parts.push(`${f.quotes} curly quote${f.quotes === 1 ? "" : "s"} with straight quotes`);
  if (f.spaces) parts.push(`${f.spaces} non-breaking space${f.spaces === 1 ? "" : "s"} with plain spaces`);
  if (f.invisible) parts.push(`removed ${f.invisible} invisible character${f.invisible === 1 ? "" : "s"}`);
  if (!parts.length) return null;
  const first = parts[0].startsWith("removed") ? parts.join(", ") : `Replaced ${parts.join(", ")}`;
  return `${first.charAt(0).toUpperCase()}${first.slice(1)} from the pasted text.`;
}

function typographyTip(code: string): string | null {
  const f = normalizeTypography(code);
  if (f.quotes) return "Your code has a curly quote (‘ ’ “ ”), the kind a document or chat app puts in. Code needs straight quotes: \" or '.";
  if (f.spaces) return "Your code has a non-breaking space, usually from text copied out of a web page. It looks like a space but is not one: delete the spaces around the error and type them again.";
  if (f.invisible) return "Your code has an invisible zero-width character, usually from copied text. Delete the characters around the error and type them again.";
  return null;
}

// ─── KQL ─────────────────────────────────────────────────────────────────────

/** The part of a dataset the tips read: table names, columns and their types. */
export type SchemaTables = { name: string; columns: { name: string; type: string }[] }[];

const KUSTO_ESCAPES = new Set(["\\", "\"", "'", "n", "t", "r", "u", "x"]);
const PATHLIKE = /:\\|\\.*\\|\.(exe|dll|ps1|bat|cmd|sys|vbs|js)\b/i;

/** Strings whose backslashes the lexer reads as escapes, when the learner most likely meant a path. */
function backslashStrings(query: string): string[] {
  let toks;
  try { toks = lex(query, true).toks; } catch { return []; }
  const out: string[] = [];
  for (const t of toks) {
    if (t.kind !== "string" || !(t.text.startsWith("\"") || t.text.startsWith("'"))) continue;
    const body = t.text.slice(1, t.open ? undefined : -1);
    if (!body.includes("\\")) continue;
    let odd = false;
    for (let i = 0; i < body.length; i++) {
      if (body[i] !== "\\") continue;
      const e = body[i + 1];
      if (e === "\\" || e === "\"" || e === "'") { i++; continue; }
      if (e === undefined || !KUSTO_ESCAPES.has(e) || PATHLIKE.test(body)) { odd = true; break; }
      i++;
    }
    if (odd) out.push(t.text);
  }
  return out;
}

/**
 * Warnings for a query that runs: what it does is not what it looks like. Shown next to the
 * result on Run and added to the feedback of a wrong Check.
 */
export function kqlQueryWarnings(query: string): string[] {
  const out: string[] = [];
  const bs = backslashStrings(query);
  if (bs.length) {
    out.push(`In ${bs[0]} the backslash starts an escape (\\b, \\W ...), so the string is not what you typed and matches nothing. For a Windows path write a verbatim string, @"C:\\Windows\\System32\\bitsadmin.exe", or double every backslash.`);
  }
  const typo = typographyTip(query);
  if (typo) out.push(typo);
  return out;
}

const NUMERIC = new Set(["long", "int", "real", "decimal"]);
const FINISH_WORDS = new Set([
  "where", "filter", "project", "extend", "summarize", "by", "and", "or", "not", "sort", "order", "top", "take", "limit",
  "join", "on", "distinct", "count", "has", "contains", "startswith", "endswith", "in", "between", "project-away", "mv-expand",
]);

function offsetOf(query: string, line: number, column: number): number {
  let at = 0;
  for (let l = 1; l < line; l++) {
    const nl = query.indexOf("\n", at);
    if (nl < 0) return query.length;
    at = nl + 1;
  }
  return Math.min(query.length, at + column - 1);
}

function tablesInQuery(query: string, tables: SchemaTables): SchemaTables {
  const words = new Set(query.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? []);
  return tables.filter(t => words.has(t.name));
}

/** A string column compared with a bare number in the query, as the learner should write it. */
function quotedExample(query: string, tables: SchemaTables): string | null {
  const stringCols = new Set(tablesInQuery(query, tables).flatMap(t => t.columns.filter(c => c.type === "string").map(c => c.name)));
  const re = /\b([A-Za-z_][A-Za-z0-9_]*)\s*(==|!=|<>|in\s*\(|!in\s*\()\s*(-?\d+(?:\.\d+)?)/g;
  for (let m = re.exec(query); m; m = re.exec(query)) {
    if (stringCols.has(m[1])) return `${m[1]} ${m[2].replace(/\s+/g, "")}${m[2].includes("(") ? "" : " "}"${m[3]}"`;
  }
  return null;
}

/**
 * One line that says what to do about a query error, or null when the engine's own message is
 * already enough (a "Did you mean" is there).
 */
export function kqlErrorTip(query: string, error: { message: string; line: number; column: number }, tables: SchemaTables = []): string | null {
  const msg = error.message;
  const typo = typographyTip(query);

  const cmp = /Cannot compare values of types (\w+) and (\w+)/.exec(msg);
  if (cmp) {
    const [, a, b] = cmp;
    if (a === "string" && NUMERIC.has(b)) {
      const ex = quotedExample(query, tables);
      return `That column holds text, so the value needs quotes${ex ? `: ${ex}` : ", for example ResultType == \"0\""}. Check a column's type in the table list above the editor.`;
    }
    if (NUMERIC.has(a) && b === "string") return "That column holds numbers, so write the value without quotes, for example DurationMs > 5000.";
    if (a === "datetime" && b === "string") return "Write a time as datetime(2026-04-14 08:52), not as a quoted string. ago(1h) and between (datetime(...) .. datetime(...)) also work.";
    if (a === "string" && b === "string") return "Text cannot be compared with < or >. Use == or a text operator (has, contains, startswith), or convert first with toint() or todatetime().";
    return null;
  }

  const unresolved = /Failed to resolve (?:column or scalar|table or column) expression named '([^']+)'/.exec(msg);
  if (unresolved) {
    if (/Did you mean/.test(msg)) return typo;
    const name = unresolved[1];
    if (typo) return typo;
    if (name === "count") return "count is a function here: write count() with brackets, for example summarize count() by IPAddress.";
    const inQuery = tablesInQuery(query, tables);
    const swap: Record<string, string> = { Timestamp: "TimeGenerated", TimeGenerated: "Timestamp" };
    const other = swap[name];
    if (other) {
      const t = inQuery.find(x => x.columns.some(c => c.name === other) && !x.columns.some(c => c.name === name));
      if (t) return `${t.name} has no ${name} column; its time column is ${other}. Sentinel tables (SigninLogs, AuditLogs, OfficeActivity, custom _CL tables) use TimeGenerated; Defender tables (Device..., Email...) use Timestamp.`;
    }
    const custom = tables.find(t => t.name.toLowerCase() === `${name.toLowerCase()}_cl`);
    if (custom) return `Did you mean ${custom.name}? Custom log tables end in _CL.`;
    if (inQuery.length === 1 && /column/.test(msg)) {
      const cols = inQuery[0].columns.map(c => c.name);
      const hint = didYouMean(name, cols);
      return `${hint ? `${hint.trim()} ` : ""}${inQuery[0].name} has these columns: ${cols.slice(0, 24).join(", ")}${cols.length > 24 ? " ..." : ""}. A column made by summarize or extend has the name you gave it (or count_, dcount_X ...).`;
    }
    return null;
  }

  const parse = /could not be parsed at '([^']*)'/.exec(msg);
  if (parse) {
    if (typo) return typo;
    const at = parse[1];
    const pos = offsetOf(query, error.line, error.column);
    if (/^\s*select\b/i.test(query)) return "KQL is not SQL: start from the table and pipe it through operators, for example SigninLogs | where ResultType != \"0\" | project UserPrincipalName, IPAddress.";
    if (/\bcount\s*\(\s*distinct\b/i.test(query)) return "For the number of distinct values use dcount(Column), for example summarize dcount(Location) by UserPrincipalName.";
    if (at === "<EOF>") {
      const before = query.replace(/\/\/[^\n]*$/gm, "").trimEnd();
      if (before.endsWith("|")) return "The query ends with a pipe |. Write the next operator after it (where, summarize, project ...) or delete the pipe.";
      if (before.endsWith(",")) return "The query ends with a comma. Delete it or add the next column.";
      if (before.endsWith("(")) return "A bracket is open at the end of the query. Close it with ).";
      const last = /([A-Za-z_][A-Za-z0-9_-]*|==|!=|=~|>=|<=|>|<)$/.exec(before)?.[1];
      if (last && FINISH_WORDS.has(last.toLowerCase())) return `The query stops right after '${last}'. Finish it (for example where ResultType == "0") or delete it.`;
      if (last && /^(==|!=|=~|>=|<=|>|<)$/.test(last)) return `The query stops right after '${last}'. Write the value to compare with.`;
      const opens = (before.match(/\(/g) ?? []).length - (before.match(/\)/g) ?? []).length;
      if (opens > 0) return "A bracket is still open. Every ( needs its ).";
      return "The query stops in the middle of something. Read the last line: an operator, a comparison or a bracket is not finished.";
    }
    if (at === "=") return "Use == to compare (or =~ to ignore upper and lower case). A single = only names a new column, as in extend Hour = hourofday(TimeGenerated).";
    if (at === "&") return "KQL writes and, not &&.";
    if (at === "|" && query.slice(Math.max(0, pos - 1), pos + 2).includes("||")) return "KQL writes or, not ||.";
    if (/^(and|or|not)$/i.test(at) && at !== at.toLowerCase()) return `KQL operators are lower case: write ${at.toLowerCase()}.`;
    if (/^having$/i.test(at)) return "KQL has no HAVING: filter the result of the summarize with another | where, for example | summarize n = count() by IPAddress | where n > 10.";
    if (/^group$/i.test(at)) return "KQL groups with summarize ... by: summarize count() by IPAddress.";
    if (/^from$/i.test(at)) return "KQL starts from the table name, not from FROM: SigninLogs | where ...";
    return null;
  }
  return typo;
}

// ─── Sigma ───────────────────────────────────────────────────────────────────

/**
 * Warnings for fields the rule tests that no event in the test set has (the rule then silently
 * never matches), and for curly quotes in the rule text.
 */
export function sigmaFieldWarnings(fields: { field: string; line: number }[], events: { fields: Record<string, unknown> }[], source = ""): string[] {
  const out: string[] = [];
  if (events.length) {
    const keys = [...new Set(events.flatMap(e => Object.keys(e.fields)))];
    const lower = new Set(keys.map(k => k.toLowerCase()));
    const seen = new Set<string>();
    for (const { field, line } of fields) {
      if (!field || seen.has(field)) continue;
      seen.add(field);
      const top = field.split(".")[0];
      if (lower.has(field.toLowerCase()) || lower.has(top.toLowerCase())) continue;
      const hint = didYouMean(field, keys).trim();
      out.push(`line ${line}: no event in the test set has a field named '${field}', so this part never matches.${hint ? ` ${hint}` : ""} The events use: ${keys.slice(0, 14).join(", ")}${keys.length > 14 ? " ..." : ""}.`);
    }
  }
  const f = normalizeTypography(source);
  if (f.quotes) out.push("The rule has a curly quote (‘ ’ “ ”), so the value includes the quote mark and matches nothing. Use straight quotes ' or \".");
  if (f.spaces || f.invisible) out.push("The rule has a non-breaking space or an invisible character from copied text. Retype the indentation and spaces with the space bar.");
  return out;
}

/** What to do about a Sigma parse error, or null. */
export function sigmaErrorTip(source: string, error: { message: string; line: number }): string | null {
  const typo = typographyTip(source);
  if (typo) return typo;
  if (/must be a value or a list of values, not a map/.test(error.message)) return "Modifiers go on the key, after a |: Image|endswith: '\\bitsadmin.exe', not a map under Image.";
  if (/\btab\b/i.test(error.message) || source.includes("\t")) return "YAML indents with spaces only. Replace the tab characters with spaces.";
  return null;
}

// ─── YARA ────────────────────────────────────────────────────────────────────

/** What to do about a YARA compile error, or null. */
export function yaraErrorTip(source: string, error: { message: string; line: number }): string | null {
  if (/illegal escape sequence/.test(error.message)) {
    return "In a YARA text string every backslash is written twice: the pipe \\\\.\\pipe\\name is written \"\\\\\\\\.\\\\pipe\\\\name\". Only \\\\, \\\", \\n, \\t, \\r and \\xNN are escapes.";
  }
  return typographyTip(source);
}

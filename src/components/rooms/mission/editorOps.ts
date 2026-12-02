/**
 * Pure text operations for the mission code editor, kept apart from the component so they can
 * be tested without a browser: block indent and outdent, and the completion list for Sigma and
 * YARA (KQL completions come from the engine).
 */
import type { KqlCompletion } from "@/lib/kql/types";

export const INDENT = "  ";

/** One replacement: put `text` over value[start, end) and select [selStart, selEnd) after it. */
export interface TextEdit { start: number; end: number; text: string; selStart: number; selEnd: number }

/**
 * Tab and Shift+Tab over a selection. Without a line break in the selection, Tab inserts the
 * indent at the caret (over the selection); with one, or with Shift, every touched line is
 * indented or outdented and stays selected. Returns null when nothing changes.
 */
export function indentEdit(value: string, selStart: number, selEnd: number, outdent: boolean): TextEdit | null {
  const multi = value.slice(selStart, selEnd).includes("\n");
  if (!outdent && !multi) {
    return { start: selStart, end: selEnd, text: INDENT, selStart: selStart + INDENT.length, selEnd: selStart + INDENT.length };
  }
  const lineStart = value.lastIndexOf("\n", selStart - 1) + 1;
  // A selection that ends right after a line break does not touch the next line.
  const lastChar = selEnd > selStart && value[selEnd - 1] === "\n" ? selEnd - 1 : selEnd;
  const nl = value.indexOf("\n", lastChar);
  const lineEnd = nl < 0 ? value.length : nl;
  const block = value.slice(lineStart, lineEnd);
  const lines = block.split("\n");
  let firstDelta = 0;
  let total = 0;
  const out = lines.map((l, i) => {
    if (!outdent) {
      if (i === 0) firstDelta = INDENT.length;
      total += INDENT.length;
      return INDENT + l;
    }
    const cut = /^( {1,2}|\t)/.exec(l)?.[0].length ?? 0;
    if (i === 0) firstDelta = -Math.min(cut, selStart - lineStart);
    total -= cut;
    return l.slice(cut);
  });
  if (total === 0) return null;
  const text = out.join("\n");
  const newStart = Math.max(lineStart, selStart + firstDelta);
  const newEnd = selStart === selEnd ? newStart : Math.max(newStart, selEnd + total);
  return { start: lineStart, end: lineEnd, text, selStart: newStart, selEnd: newEnd };
}

/** The word being typed just before the caret (letters, digits, _ and a leading $ for YARA ids). */
export function wordBefore(text: string, at: number): string {
  return /\$?[A-Za-z_][A-Za-z0-9_]*$|\$$/.exec(text.slice(0, at))?.[0] ?? "";
}

const YARA_WORDS = [
  "rule", "meta", "strings", "condition", "ascii", "wide", "nocase", "fullword", "private", "global", "xor", "base64",
  "and", "or", "not", "any", "all", "of", "them", "at", "in", "filesize", "entrypoint", "uint8", "uint16", "uint32", "int32", "true", "false",
];
const SIGMA_WORDS = [
  "title", "id", "status", "description", "author", "date", "tags", "level", "logsource", "product", "category", "service",
  "detection", "selection", "filter", "condition", "falsepositives", "and", "or", "not", "1 of", "all of", "them",
];

function items(words: string[], kind: KqlCompletion["kind"], detail?: string): KqlCompletion[] {
  return words.map(w => ({ label: w, kind, insert: w, detail }));
}

/**
 * Completions for a Sigma or YARA rule at the caret. Sigma: modifiers right after a `|`, else
 * the test set's field names and the rule keys. YARA: the string ids declared in the rule, the
 * keywords. Only words that start with what is typed, the exact word itself left out.
 */
export function ruleCompletions(language: "sigma" | "yara", text: string, at: number, fields: string[], modifiers: string[]): KqlCompletion[] {
  const word = wordBefore(text, at);
  const before = text.slice(0, at - word.length);
  let pool: KqlCompletion[];
  if (language === "sigma") {
    pool = /\|$/.test(before)
      ? items(modifiers, "operator", "modifier")
      : [...items(fields, "column", "field"), ...items(SIGMA_WORDS, "keyword")];
  } else {
    const ids = [...new Set(text.match(/\$[A-Za-z0-9_]+/g) ?? [])];
    pool = word.startsWith("$") ? items(ids, "column", "string") : items(YARA_WORDS, "keyword");
  }
  if (!word && !(language === "sigma" && /\|$/.test(before))) return [];
  const low = word.toLowerCase();
  return pool.filter(c => c.label.toLowerCase().startsWith(low) && c.label !== word).slice(0, 40);
}

/**
 * POSIX regular expressions (GNU flavour) translated to JavaScript RegExp source.
 *  - BRE (grep, sed): ( ) { } | + ? are literal; \( \) \{ \} \| \+ \? are special.
 *  - ERE (grep -E, awk, sed -E): the other way round.
 * Both: [[:class:]] brackets, \< \> word edges, \w \s \b. Inside a bracket a
 * backslash is a literal character, as POSIX says.
 */

const CLASSES: Record<string, string> = {
  alpha: "A-Za-z", digit: "0-9", alnum: "A-Za-z0-9", upper: "A-Z", lower: "a-z",
  space: " \\t\\n\\r\\f\\v", blank: " \\t", punct: "!-\\/:-@\\[-`{-~", xdigit: "0-9A-Fa-f",
  print: " -~", graph: "!-~", cntrl: "\\x00-\\x1f\\x7f", word: "A-Za-z0-9_",
};

/** Reads a bracket expression starting at `i` (the "["); returns [jsSource, nextIndex]. */
function bracket(p: string, i: number): [string, number] {
  let j = i + 1;
  let out = "[";
  if (p[j] === "^") { out += "^"; j++; }
  if (p[j] === "]") { out += "\\]"; j++; }
  while (j < p.length && p[j] !== "]") {
    if (p[j] === "[" && p[j + 1] === ":") {
      const end = p.indexOf(":]", j + 2);
      if (end !== -1) {
        const name = p.slice(j + 2, end);
        out += CLASSES[name] ?? "";
        j = end + 2;
        continue;
      }
    }
    const c = p[j];
    if (c === "\\" || c === "[" || (c === "^" && out.length > 1)) out += "\\" + c;
    else out += c;
    j++;
  }
  if (j >= p.length) return ["\\[", i + 1]; // unterminated: a literal [
  return [out + "]", j + 1];
}

export function posixToJs(p: string, extended: boolean): string {
  let out = "";
  let atStart = true;
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "[") { const [s, n] = bracket(p, i); out += s; i = n - 1; atStart = false; continue; }
    if (c === "\\" && i + 1 < p.length) {
      const d = p[++i];
      if (d === "<" || d === ">") { out += "\\b"; continue; }
      if ("wWsSbB".includes(d)) { out += "\\" + d; atStart = false; continue; }
      if (/[1-9]/.test(d)) { out += "\\" + d; continue; }
      if (d === "n") { out += "\\n"; continue; }
      if (d === "t") { out += "\\t"; continue; }
      if (!extended && "(){}|+?".includes(d)) { out += d; atStart = d === "(" || d === "|"; continue; }
      // Any other escaped character is that character (\d is a plain "d" in POSIX, as in GNU grep).
      out += /[A-Za-z0-9]/.test(d) ? d : "\\" + d;
      atStart = false;
      continue;
    }
    if (extended) {
      if (c === "{") {
        const m = /^\{(\d+)(,(\d*))?\}/.exec(p.slice(i));
        if (m && !atStart) { out += m[0]; i += m[0].length - 1; continue; }
        out += "\\{"; continue;
      }
      if (c === "}") { out += "\\}"; continue; }
      if ((c === "*" || c === "+" || c === "?") && atStart) { out += "\\" + c; continue; }
      out += c === "/" ? "\\/" : c;
      atStart = c === "(" || c === "|" || (c === "^" && atStart);
      continue;
    }
    // BRE
    if ("(){}|+?".includes(c)) { out += "\\" + c; atStart = false; continue; }
    if (c === "*" && atStart) { out += "\\*"; atStart = false; continue; }
    if (c === "^" && !atStart) { out += "\\^"; continue; }
    if (c === "$" && i !== p.length - 1 && !(p[i + 1] === "\\" && p[i + 2] === ")")) { out += "\\$"; atStart = false; continue; }
    out += c === "/" ? "\\/" : c;
    atStart = c === "^" && atStart;
  }
  return out;
}

export function escapeLiteral(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
}

/** Compiles a POSIX pattern; returns an Error with a grep-style message on bad syntax. */
export function compilePosix(p: string, opts: { extended?: boolean; fixed?: boolean; perl?: boolean; icase?: boolean; word?: boolean; line?: boolean; global?: boolean }): RegExp | Error {
  let src = opts.fixed ? escapeLiteral(p) : opts.perl ? p : posixToJs(p, !!opts.extended);
  if (opts.word) src = `(?<![A-Za-z0-9_])(?:${src})(?![A-Za-z0-9_])`;
  if (opts.line) src = `^(?:${src})$`;
  try {
    return new RegExp(src, (opts.icase ? "i" : "") + (opts.global ? "g" : ""));
  } catch {
    if (/\[[^\]]*$/.test(p)) return new Error("Unmatched [, [^, [:, [., or [=");
    if (/\\?\([^)]*$/.test(p)) return new Error("Unmatched ( or \\(");
    return new Error("Invalid regular expression");
  }
}

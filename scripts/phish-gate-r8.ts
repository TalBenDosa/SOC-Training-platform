/**
 * Gate checks from round 8 (2026-12-13). Called by validate-phishing.ts.
 *
 *  G55  the source of a visible case file (src/lib/phishing/cases/*.ts, shipped to the browser) names no
 *       verdict in a comment or an identifier: no "genuine", "fake", "phish", "malicious", "legit", "scam",
 *       "lure", "decoy", "attacker" or "spoof" in // or block comments, and none in a const name. String
 *       values are checked by the other gates (titles, briefs, sandbox notes, spot ids).
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

type Report = (code: string, id: string, msg: string) => void;
const WORDS = /\b(genuine|fake|phish\w*|malicious|legit\w*|scam\w*|lures?|decoys?|attackers?|spoof\w*)\b/i;
const IDENT_WORDS = /(GENUINE|FAKE|PHISH|MALICIOUS|LEGIT|SCAM|LURE|DECOY|ATTACKER|SPOOF)/i;

/** Comments only: line comments outside strings and block comments. Good enough for our data files. */
function comments(src: string): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  const lines = src.split(/\r?\n/);
  let inBlock = false;
  lines.forEach((l, i) => {
    let s = l;
    if (inBlock) {
      const end = s.indexOf("*/");
      out.push({ line: i + 1, text: end < 0 ? s : s.slice(0, end) });
      if (end < 0) return;
      inBlock = false;
      s = s.slice(end + 2);
    }
    const t = s.trimStart();
    if (t.startsWith("//")) { out.push({ line: i + 1, text: t }); return; }
    const start = t.startsWith("/*") ? 0 : -1;
    if (start === 0) {
      const end = t.indexOf("*/", 2);
      out.push({ line: i + 1, text: end < 0 ? t : t.slice(0, end) });
      if (end < 0) inBlock = true;
      return;
    }
    // A trailing comment after code: only when no quote follows the //, so URLs inside strings do not count.
    const m = /\s\/\/\s(.*)$/.exec(s);
    if (m && !/["'`]/.test(m[1])) out.push({ line: i + 1, text: m[1] });
  });
  return out;
}

export function checkR8Sources(dir: string, report: Report): void {
  for (const f of readdirSync(dir).filter(n => n.endsWith(".ts") && n !== "index.ts")) {
    const id = f.replace(/\.ts$/, "");
    const src = readFileSync(join(dir, f), "utf8");
    for (const c of comments(src)) {
      const m = WORDS.exec(c.text);
      if (m) report("G55", id, `line ${c.line}: a comment in the shipped case file says "${m[0]}"`);
    }
    for (const m of src.matchAll(/\b(?:const|let|function)\s+([A-Za-z_$][\w$]*)/g)) {
      if (IDENT_WORDS.test(m[1])) report("G55", id, `identifier ${m[1]} in the shipped case file names a verdict`);
    }
  }
}

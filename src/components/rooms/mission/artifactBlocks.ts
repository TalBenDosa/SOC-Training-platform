/**
 * Splits a mission artifact's text into blocks that read well on screen:
 *  - table: consecutive pipe-delimited lines (an export, a register, a calendar) become real rows and columns;
 *  - record: a log line made of key=value pairs (FortiGate, CEF-like, auditd) becomes labelled fields;
 *  - text: everything else, kept as written.
 * Only the layout changes: every value is shown exactly as it is in the artifact.
 */
export type ArtifactBlock =
  | { kind: "table"; head: string[]; rows: string[][] }
  | { kind: "record"; prefix: string; pairs: { key: string; value: string }[] }
  | { kind: "text"; text: string };

const SEPARATOR = /^[\s|:+\-=]+$/;
const PAIR = /([A-Za-z_][\w.\-]*)=("[^"]*"|'[^']*'|\S+)/g;

function cells(line: string): string[] | null {
  if (!line.includes("|") || SEPARATOR.test(line)) return null;
  let parts = line.split("|").map(s => s.trim());
  if (parts[0] === "") parts = parts.slice(1);
  if (parts.length && parts[parts.length - 1] === "") parts = parts.slice(0, -1);
  return parts.length >= 3 ? parts : null;
}

function record(line: string): { prefix: string; pairs: { key: string; value: string }[] } | null {
  const matches = [...line.matchAll(PAIR)];
  if (matches.length < 3) return null;
  const covered = matches.reduce((n, m) => n + m[0].length, 0);
  const first = matches[0].index ?? 0;
  // The pairs must make up most of what follows the first one, or it is prose with a few "=" in it.
  if (covered < (line.length - first) * 0.7) return null;
  return {
    prefix: line.slice(0, first).trim(),
    pairs: matches.map(m => ({ key: m[1], value: m[2].replace(/^(["'])(.*)\1$/, "$2") })),
  };
}

export function artifactBlocks(body: string): ArtifactBlock[] {
  const lines = body.replace(/\r\n/g, "\n").split("\n");
  const out: ArtifactBlock[] = [];
  let text: string[] = [];
  const flush = () => { if (text.length) { out.push({ kind: "text", text: text.join("\n") }); text = []; } };
  for (let i = 0; i < lines.length; ) {
    const c = cells(lines[i]);
    if (c) {
      // Gather the run of rows with the same column count (separator lines inside the run are skipped).
      const rows: string[][] = [c];
      let j = i + 1;
      while (j < lines.length) {
        if (SEPARATOR.test(lines[j]) && lines[j].trim() !== "") { j++; continue; }
        const n = cells(lines[j]);
        if (!n || n.length !== c.length) break;
        rows.push(n); j++;
      }
      if (rows.length >= 2) {
        flush();
        out.push({ kind: "table", head: rows[0], rows: rows.slice(1) });
        i = j; continue;
      }
    }
    const r = record(lines[i]);
    if (r) {
      // A long record wrapped over several lines continues the one above it (no prefix, no repeated key).
      const prev = text.length === 0 ? out[out.length - 1] : undefined;
      if (prev?.kind === "record" && !r.prefix && !r.pairs.some(p => prev.pairs.some(q => q.key === p.key))) {
        prev.pairs.push(...r.pairs);
      } else { flush(); out.push({ kind: "record", ...r }); }
      i++; continue;
    }
    text.push(lines[i]); i++;
  }
  flush();
  // Drop blank-only text blocks between structured blocks.
  return out.filter(b => b.kind !== "text" || b.text.trim() !== "");
}

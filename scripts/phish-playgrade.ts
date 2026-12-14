/**
 * Grades playtest submissions with the real grader. Reads every <tester>/*.json under a dir
 * (one submission per file, PhishSubmission + case id) and prints a per-tester table.
 * Usage: npx tsx scripts/phish-playgrade.ts <submissionsDir> [out.json]
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { gradePhish, type AuthAnswer, type ScopeAnswer } from "../src/lib/phishing/grade";
import type { PhishKey } from "../src/lib/phishing/types";
import { getPhishCase } from "../src/lib/phishing/cases";

// keys/index.ts imports "server-only"; load the key files directly, as the gate does.
async function loadKeys(): Promise<Map<string, PhishKey>> {
  const keyDir = join(__dirname, "../src/lib/phishing/keys");
  const out = new Map<string, PhishKey>();
  for (const f of readdirSync(keyDir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(keyDir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) out.set((v as PhishKey).id, v as PhishKey);
  }
  return out;
}

/**
 * Submissions written before W1-4 (2026-12-11) answer dmarcPass (boolean) and, from a kit bug,
 * dmarcPolicy "absent". Translate them to the current fields with the tester's own intent:
 * pass -> "pass"; not pass with no record -> "none"; otherwise "fail".
 */
type OldAuth = Record<string, unknown> & { dmarcPass?: boolean; dmarcPolicy?: string; dmarcResult?: string };
function upgradeAuth(a?: OldAuth): AuthAnswer | undefined {
  if (!a) return a;
  const { dmarcPass, ...rest } = a;
  const out: OldAuth = { ...rest };
  if (out.dmarcPolicy === "absent") out.dmarcPolicy = "no record";
  if (out.dmarcResult === undefined && typeof dmarcPass === "boolean") out.dmarcResult = dmarcPass ? "pass" : out.dmarcPolicy === "no record" ? "none" : "fail";
  return out as AuthAnswer;
}

async function main() {
const keys = await loadKeys();
const dir = process.argv[2];
const rows: Record<string, unknown>[] = [];
for (const tester of readdirSync(dir)) {
  const td = join(dir, tester);
  if (!statSync(td).isDirectory()) continue;
  for (const f of readdirSync(td).filter(f => f.endsWith(".json"))) {
    // Current form (W1-10): flags with up to three labels per spot, clears with reasons, actions as
    // ids or { action, targets }, scope, auth with dmarcResult. Older packs (dmarcPass) are upgraded.
    let sub: { case: string; verdict: never; flags?: { spot: string; type: never }[]; clears?: { spot: string; reason: never }[]; actions?: (never | { action: never; targets?: string[] })[]; scope?: ScopeAnswer; auth?: OldAuth; first?: never };
    try { sub = JSON.parse(readFileSync(join(td, f), "utf8")); } catch { console.log(`BAD JSON ${tester}/${f}`); continue; }
    const key = keys.get(sub.case);
    if (!key) { console.log(`NO KEY ${tester}/${f} (${sub.case})`); continue; }
    const r = gradePhish(key, { verdict: sub.verdict, flags: (sub.flags ?? []).map(x => ({ spot: x.spot, type: x.type })), clears: (sub.clears ?? []).map(x => ({ spot: x.spot, reason: x.reason })),
      actions: sub.actions ?? [], scope: sub.scope, first: sub.first, auth: upgradeAuth(sub.auth) }, getPhishCase(sub.case)!.level);
    rows.push({ tester, case: sub.case, score: r.score, verdictOk: r.verdictCorrect, guessed: r.guessed, truth: r.truth, given: sub.verdict,
      found: r.indicators.filter(i => i.weight === "required" && i.found).length, required: r.indicators.filter(i => i.weight === "required").length,
      decoys: r.flags.filter(x => x.outcome === "decoy").length, benign: r.flags.filter(x => x.outcome === "benign").length,
      ind: `${r.parts.indicators}/${r.max.indicators}`, verdictPts: `${r.parts.verdict}/${r.max.verdict}`,
      auth: r.parts.auth !== undefined ? `${r.parts.auth}/${r.max.auth}` : "", scope: r.parts.scope !== undefined ? `${r.parts.scope}/${r.max.scope}` : "",
      clears: r.clearMarks.filter(m => m.outcome === "right").length, actions: `${r.parts.actions}/${r.max.actions}`,
      missed: r.indicators.filter(i => i.weight === "required" && !i.found).map(i => i.type).join(",") });
  }
}
rows.sort((a, b) => String(a.tester).localeCompare(String(b.tester)) || String(a.case).localeCompare(String(b.case)));
console.table(rows.map(({ missed: _missed, ...r }) => r));
if (process.argv[3]) writeFileSync(process.argv[3], JSON.stringify(rows, null, 2));
}
main();

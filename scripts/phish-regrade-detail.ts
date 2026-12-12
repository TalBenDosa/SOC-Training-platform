/**
 * Playtest helper: per submission, every point lost and why (flags graded benign or decoy, missed
 * required indicators, scope misses and wrong picks, missed actions and targets).
 * Usage: npx tsx scripts/phish-regrade-detail.ts <submissionsDir> [out.json]
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { gradePhish } from "../src/lib/phishing/grade";
import type { PhishKey } from "../src/lib/phishing/types";
import { getPhishCase } from "../src/lib/phishing/cases";

async function main() {
  const keyDir = join(__dirname, "../src/lib/phishing/keys");
  const keys = new Map<string, PhishKey>();
  for (const f of readdirSync(keyDir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(keyDir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
  const dir = process.argv[2];
  const out: Record<string, unknown>[] = [];
  for (const tester of readdirSync(dir)) {
    const td = join(dir, tester);
    if (!statSync(td).isDirectory()) continue;
    for (const f of readdirSync(td).filter(f => f.endsWith(".json"))) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const sub: any = JSON.parse(readFileSync(join(td, f), "utf8"));
      const key = keys.get(sub.case);
      if (!key) continue;
      const r = gradePhish(key, { verdict: sub.verdict, flags: sub.flags ?? [], clears: sub.clears ?? [], actions: sub.actions ?? [], scope: sub.scope, auth: sub.auth }, getPhishCase(sub.case)!.level);
      const lost: string[] = [];
      for (const k of ["verdict", "indicators", "auth", "scope", "actions"] as const) {
        const got = r.parts[k], max = r.max[k];
        if (max !== undefined && got !== undefined && got < max) lost.push(`${k} ${got}/${max}`);
      }
      out.push({
        tester, case: sub.case, score: r.score, lost,
        badFlags: r.flags.filter(x => x.outcome === "benign" || x.outcome === "decoy" || x.outcome === "hit_wrong_type").map(x => `${x.spot}:${x.type}:${x.outcome}`),
        missed: r.indicators.filter(i => i.weight === "required" && !i.found).map(i => `${i.type}@${i.spots.join("|")}`),
        scope: (r.scope ?? []).filter(s => s.expected !== s.chosen).map(s => `${s.kind}:${s.value}:${s.expected ? "missed" : "wrong"}`),
        actions: r.actions.filter(a => (a.expected === "required" && !a.chosen) || (a.expected === "wrong" && a.chosen) || a.targets?.some(t => (t.expected === "required") !== t.chosen && t.expected !== "neutral")).map(a => `${a.action}:${a.expected}${a.chosen ? "" : ":missed"}${a.targets ? " [" + a.targets.filter(t => t.expected !== "neutral" || t.chosen).map(t => `${t.value}=${t.expected}/${t.chosen ? "on" : "off"}`).join(", ") + "]" : ""}`),
        clears: r.clearMarks.map(c => `${c.spot}:${c.reason}:${c.outcome}`),
      });
    }
  }
  out.sort((a, b) => String(a.tester).localeCompare(String(b.tester)) || String(a.case).localeCompare(String(b.case)));
  for (const o of out) console.log(JSON.stringify(o));
  const total = out.reduce((s, o) => s + (100 - (o.score as number)), 0);
  console.log(`\n${out.length} submissions, mean ${(out.reduce((s, o) => s + (o.score as number), 0) / out.length).toFixed(1)}, points lost ${total}`);
  if (process.argv[3]) writeFileSync(process.argv[3], JSON.stringify(out, null, 2));
}
main();

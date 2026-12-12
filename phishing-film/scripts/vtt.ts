/** Writes out/how-it-works.vtt from the same caption timeline the film burns in. Run: npx tsx scripts/vtt.ts */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CAPTIONS, FPS } from "../src/timeline";

const ts = (frame: number) => {
  const ms = Math.round((frame / FPS) * 1000);
  const h = Math.floor(ms / 3600000), m = Math.floor(ms / 60000) % 60, s = Math.floor(ms / 1000) % 60, r = ms % 1000;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(r).padStart(3, "0")}`;
};
const body = CAPTIONS.map((c, i) => `${i + 1}\n${ts(c.from)} --> ${ts(c.to)}\n${c.lines.filter(Boolean).join("\n")}`).join("\n\n");
mkdirSync(join(__dirname, "../out"), { recursive: true });
writeFileSync(join(__dirname, "../out/how-it-works.vtt"), `WEBVTT\n\n${body}\n`);
console.log("wrote out/how-it-works.vtt");

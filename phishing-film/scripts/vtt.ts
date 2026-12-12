/**
 * Writes the captions tracks from the spoken lines, at the times they are spoken:
 * out/welcome.vtt (welcomeTimeline.ts) and out/how-it-works.vtt (timeline.ts VOICE).
 * Run: npx tsx scripts/vtt.ts
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FPS, VOICE } from "../src/timeline";
import { WELCOME } from "../src/welcomeTimeline";

const ts = (frame: number) => {
  const ms = Math.round((frame / FPS) * 1000);
  const h = Math.floor(ms / 3600000), m = Math.floor(ms / 60000) % 60, s = Math.floor(ms / 1000) % 60, r = ms % 1000;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(r).padStart(3, "0")}`;
};
/** A spoken line, split into cues of at most two sentences, timed by length. */
function cues(at: number, dur: number, text: string): [number, number, string][] {
  const parts = text.match(/[^.!?]+[.!?]+/g)?.map(p => p.trim()) ?? [text];
  const groups: string[] = [];
  for (const p of parts) { const last = groups[groups.length - 1]; if (last && last.length + p.length < 90) groups[groups.length - 1] = `${last} ${p}`; else groups.push(p); }
  const total = groups.reduce((a, g) => a + g.length, 0);
  let t = at;
  return groups.map(g => { const d = Math.round((dur * g.length) / total); const c: [number, number, string] = [t, t + d, g]; t += d; return c; });
}
const write = (name: string, list: [number, number, string][]) => {
  const body = list.map(([a, b, x], i) => `${i + 1}\n${ts(a)} --> ${ts(b)}\n${x}`).join("\n\n");
  writeFileSync(join(__dirname, "../out", name), `WEBVTT\n\n${body}\n`);
  console.log("wrote out/" + name, list.length, "cues");
};
mkdirSync(join(__dirname, "../out"), { recursive: true });
write("welcome.vtt", WELCOME.flatMap(s => cues(s.from + s.voiceAt, s.voiceDur, s.text)));
write("how-it-works.vtt", VOICE.flatMap(v => cues(v.at, v.dur, v.text)));

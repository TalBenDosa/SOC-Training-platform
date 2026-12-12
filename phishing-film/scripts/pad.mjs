/**
 * A quiet ambient pad for the narrated films (procedural, no licensed music). Writes
 * public/music/pad.wav: 22.05 kHz mono, slow chord changes, soft attack and release.
 *   node scripts/pad.mjs [seconds]
 */
import { writeFileSync } from "node:fs";
const secs = Number(process.argv[2] ?? 120), sr = 22050, n = Math.round(secs * sr);
const chords = [[110, 164.81, 220, 277.18, 329.63], [98, 146.83, 196, 246.94, 293.66], [87.31, 130.81, 174.61, 220, 261.63], [103.83, 155.56, 207.65, 261.63, 311.13]];
const bar = 8; // seconds per chord
const buf = new Float32Array(n);
for (let i = 0; i < n; i++) {
  const t = i / sr, k = Math.floor(t / bar), ph = (t % bar) / bar;
  const cur = chords[k % chords.length], nxt = chords[(k + 1) % chords.length];
  const x = Math.max(0, (ph - 0.8) / 0.2); // crossfade into the next chord over the last 20 %
  let v = 0;
  for (let j = 0; j < cur.length; j++) {
    const trem = 0.75 + 0.25 * Math.sin(2 * Math.PI * (0.07 + j * 0.013) * t + j);
    const a = Math.sin(2 * Math.PI * cur[j] * t) + 0.35 * Math.sin(2 * Math.PI * cur[j] * 1.003 * t);
    const b = Math.sin(2 * Math.PI * nxt[j] * t) + 0.35 * Math.sin(2 * Math.PI * nxt[j] * 1.003 * t);
    v += trem * ((1 - x) * a + x * b) / (j + 1.4);
  }
  const env = Math.min(1, t / 3) * Math.min(1, (secs - t) / 4);
  buf[i] = v * 0.16 * env;
}
const out = Buffer.alloc(44 + n * 2);
out.write("RIFF", 0); out.writeUInt32LE(36 + n * 2, 4); out.write("WAVEfmt ", 8); out.writeUInt32LE(16, 16);
out.writeUInt16LE(1, 20); out.writeUInt16LE(1, 22); out.writeUInt32LE(sr, 24); out.writeUInt32LE(sr * 2, 28); out.writeUInt16LE(2, 32); out.writeUInt16LE(16, 34);
out.write("data", 36); out.writeUInt32LE(n * 2, 40);
for (let i = 0; i < n; i++) out.writeInt16LE(Math.max(-32767, Math.min(32767, Math.round(buf[i] * 32767))), 44 + i * 2);
writeFileSync(new URL("../public/music/pad.wav", import.meta.url), out);
console.log("pad.wav", secs, "s");

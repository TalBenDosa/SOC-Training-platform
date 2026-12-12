/**
 * Records the narration with edge-tts (free neural voice, no API key) and measures each clip.
 * Writes public/voice/<film>-<id>.mp3 and src/durations.json ({ "<film>-<id>": seconds }).
 *   node scripts/voice.mjs            (needs: pip install -U edge-tts)
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const n = JSON.parse(readFileSync(join(root, "src/narration.json"), "utf8"));
const out = {};
for (const film of ["welcome", "demo"]) {
  for (const { id, text } of n[film]) {
    const f = join(root, "public/voice", `${film}-${id}.mp3`);
    for (let tries = 0; (!existsSync(f) || statSync(f).size === 0 || process.env.FORCE) && tries < 8; tries++) {
      try {
        execFileSync("python", ["-m", "edge_tts", "--voice", n.voice, "--rate=-4%", "--text", text, "--write-media", f], { stdio: "inherit" });
        if (statSync(f).size > 0) break;
      } catch { /* the free endpoint drops calls now and then: wait and retry */ }
      execFileSync("node", ["-e", "setTimeout(()=>{}, 8000)"]);
    }
    if (!existsSync(f) || statSync(f).size === 0) throw new Error(`no audio for ${film}-${id}`);
    const probe = execFileSync("npx", ["remotion", "ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f], { cwd: root, shell: true }).toString().trim();
    out[`${film}-${id}`] = Number(probe);
    console.log(film, id, probe, (statSync(f).size / 1024).toFixed(0) + "KB");
  }
}
writeFileSync(join(root, "src/durations.json"), JSON.stringify(out, null, 2));

/**
 * Copies the films into the app's public/phishing/ (served at /phishing/...): the web encodes (each under
 * 8 MB, see package.json "web"), the captions and the poster.
 */
const { copyFileSync, mkdirSync, statSync } = require("node:fs");
const { join } = require("node:path");
const out = join(__dirname, "../out"), dest = join(__dirname, "../../public/phishing");
mkdirSync(dest, { recursive: true });
for (const [from, to] of [
  ["how-it-works-web.mp4", "how-it-works.mp4"], ["how-it-works.vtt", "how-it-works.vtt"], ["how-it-works-poster.jpg", "how-it-works-poster.jpg"],
  ["welcome-web.mp4", "welcome.mp4"], ["welcome.vtt", "welcome.vtt"], ["welcome-poster.jpg", "welcome-poster.jpg"],
]) {
  copyFileSync(join(out, from), join(dest, to));
  console.log(to, (statSync(join(dest, to)).size / 1024 / 1024).toFixed(2), "MB");
}

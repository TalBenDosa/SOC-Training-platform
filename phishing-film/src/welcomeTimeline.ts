/**
 * The welcome film's timeline, built from the MEASURED narration clips (scripts/voice.mjs writes
 * durations.json), so every scene lasts as long as its line plus a breath. Shared by the
 * composition and scripts/vtt.ts (the captions track is the spoken text).
 */
import durations from "./durations.json";
import narration from "./narration.json";

export const FPS = 30;
/** Silence before the first line and the breath after each line. */
const LEAD = 0.6, GAP = 0.6, TAIL = 2.2;

export type WelcomeId = "hook" | "title" | "channels" | "steps" | "tools" | "verdicts" | "levels" | "debrief" | "next";
export interface WelcomeScene { id: WelcomeId; text: string; from: number; dur: number; voiceAt: number; voiceDur: number }

const d = durations as Record<string, number>;
let t = 0;
export const WELCOME: WelcomeScene[] = (narration.welcome as { id: WelcomeId; text: string }[]).map((l, i, all) => {
  const voice = d[`welcome-${l.id}`];
  if (!voice) throw new Error(`no measured clip for welcome-${l.id}: run scripts/voice.mjs`);
  const lead = i === 0 ? LEAD : 0.25;
  const secs = lead + voice + (i === all.length - 1 ? TAIL : GAP);
  const s: WelcomeScene = { id: l.id, text: l.text, from: Math.round(t * FPS), dur: Math.round(secs * FPS), voiceAt: Math.round(lead * FPS), voiceDur: Math.round(voice * FPS) };
  t += secs;
  return s;
});
export const WELCOME_TOTAL = WELCOME.reduce((a, s) => a + s.dur, 0);

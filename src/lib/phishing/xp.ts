/**
 * XP for a phishing case (W2-6, Tal 2026-12-11): credited once, from the FIRST graded attempt,
 * computed on the server by the grade route. The scale follows the level; the score is the
 * first attempt's score out of 100.
 */
import type { Level } from "./types";

export const PHISH_XP_MAX: Record<Level, number> = { beginner: 30, intermediate: 50, advanced: 75, expert: 100 };

export function phishXp(level: Level, score: number): number {
  const s = Math.min(100, Math.max(0, Math.round(score)));
  return Math.round((PHISH_XP_MAX[level] * s) / 100);
}

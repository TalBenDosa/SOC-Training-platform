import type { Level, PhishCase } from "./types";
export const LEVELS: Level[] = ["beginner", "intermediate", "advanced", "expert"];
/** Level order, then the order the cases were registered in. */
export function orderedPhishCases(cases: PhishCase[]): PhishCase[] {
  return LEVELS.flatMap(l => cases.filter(c => c.level === l));
}

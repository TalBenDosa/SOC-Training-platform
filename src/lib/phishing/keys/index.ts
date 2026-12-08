import "server-only";
/** Answer keys (verdict, indicators, explanations). Server only: the grade API reads them. */
import type { PhishKey } from "../types";

export const PHISH_KEYS: PhishKey[] = [
  // Register each key here: import { key } from "./<id>";
];

export function getPhishKey(id: string): PhishKey | undefined {
  return PHISH_KEYS.find(k => k.id === id);
}

/** Every visible phishing case (client-safe: NO verdicts, indicators or explanations). */
import type { PhishCase } from "../types";

export const PHISH_CASES: PhishCase[] = [
  // Register each case here: import { case_ } from "./<id>";
];

export function getPhishCase(id: string): PhishCase | undefined {
  return PHISH_CASES.find(c => c.id === id);
}

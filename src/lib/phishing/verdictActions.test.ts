import { describe, expect, it } from "vitest";
import { PHISH_CASES, PHISH_TUTORIAL } from "./cases";
import { PHISH_KEYS, PHISH_TUTORIAL_KEY } from "./keys";
import { actionFitsVerdict, BENIGN_ONLY_ACTIONS, NOT_ATTACK_ACTIONS } from "./guidance";
import { RESPONSE_ACTIONS, specAction, type ResponseAction } from "./types";

/** The Decide panel lists only the actions that fit the chosen verdict (learner report, 2026-12-15). */
describe("actions follow the verdict", () => {
  const keys = [...PHISH_KEYS, PHISH_TUTORIAL_KEY];

  it("every action a key requires is listed after that key's verdict", () => {
    const missing: string[] = [];
    for (const k of keys) for (const s of k.actions.required) {
      const a = specAction(s);
      if (!actionFitsVerdict(a, k.verdict)) missing.push(`${k.id}: ${a} (${k.verdict})`);
    }
    expect(missing).toEqual([]);
  });

  it("every case has its key", () => {
    for (const c of [...PHISH_CASES, PHISH_TUTORIAL]) expect(keys.some(k => k.id === c.id)).toBe(true);
  });

  it("the lists name real actions, and every verdict still leaves a choice", () => {
    for (const a of NOT_ATTACK_ACTIONS) expect(RESPONSE_ACTIONS).toHaveProperty(a);
    const all = Object.keys(RESPONSE_ACTIONS) as ResponseAction[];
    expect(all.filter(a => actionFitsVerdict(a, "malicious")).length).toBeGreaterThan(20);
    for (const v of ["spam", "legitimate"] as const) expect(all.filter(a => actionFitsVerdict(a, v)).length).toBe(NOT_ATTACK_ACTIONS.length);
    for (const a of BENIGN_ONLY_ACTIONS) expect(actionFitsVerdict(a, "malicious")).toBe(false);
  });
});

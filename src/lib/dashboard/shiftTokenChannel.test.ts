// CODE-013: a guest training's token is never stored for the EDR tab: the EDR case carries none, and the EDR
// tab asks the dashboard tab for it over a BroadcastChannel (same browser, memory only).
// CODE-107: the ask names its training; only the dashboard tab running that training answers.
import { describe, it, expect, afterEach } from "vitest";
import { answerShiftTokenRequests, EDR_CASE_KEY, requestShiftToken } from "./shiftTokenChannel";

afterEach(() => { localStorage.removeItem(EDR_CASE_KEY); });

describe("CODE-013: the guest token travels tab to tab in memory", () => {
  it("the dashboard tab answers with the running training's token", async () => {
    let token: string | null = "tok-1";
    const stop = answerShiftTokenRequests(() => (token ? { token, training: "fp-a" } : null));
    try {
      expect(await requestShiftToken({ timeoutMs: 1_000, training: "fp-a" })).toBe("tok-1");
      token = "tok-2";                                // a new token after a deal or a report
      expect(await requestShiftToken({ timeoutMs: 1_000, training: "fp-a" })).toBe("tok-2");
      token = null;                                   // no training running: no answer
      expect(await requestShiftToken({ timeoutMs: 200, training: "fp-a" })).toBeNull();
    } finally { stop(); }
  });
  it("with no dashboard tab the EDR tab gets null (and says so) instead of a stored token", async () => {
    expect(await requestShiftToken({ timeoutMs: 150, training: "fp-a" })).toBeNull();
  });
});

describe("CODE-107: two guest trainings in two tabs", () => {
  it("each ask is answered only by the tab running its training", async () => {
    const stopA = answerShiftTokenRequests(() => ({ token: "tok-A", training: "fp-a" }));
    const stopB = answerShiftTokenRequests(() => ({ token: "tok-B", training: "fp-b" }));
    try {
      for (let i = 0; i < 5; i++) {
        expect(await requestShiftToken({ timeoutMs: 1_000, training: "fp-b" })).toBe("tok-B");
        expect(await requestShiftToken({ timeoutMs: 1_000, training: "fp-a" })).toBe("tok-A");
      }
      expect(await requestShiftToken({ timeoutMs: 200, training: "fp-c" })).toBeNull();
    } finally { stopA(); stopB(); }
  });
  it("an ask without a training (none passed, none in the stored case) gets no token", async () => {
    const stop = answerShiftTokenRequests(() => ({ token: "tok-A", training: "fp-a" }));
    try {
      expect(await requestShiftToken(200)).toBeNull();
      // The EDR tab that passes nothing reads the training of the case the dashboard stored for it.
      localStorage.setItem(EDR_CASE_KEY, JSON.stringify({ decide: { shift: "guest", elapsed: 1, training: "fp-a" } }));
      expect(await requestShiftToken(1_000)).toBe("tok-A");
    } finally { stop(); }
  });
});

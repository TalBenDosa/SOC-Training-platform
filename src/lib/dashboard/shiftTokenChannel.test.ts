// CODE-013: a guest training's token is never stored for the EDR tab: the EDR case carries none, and the EDR
// tab asks the dashboard tab for it over a BroadcastChannel (same browser, memory only).
import { describe, it, expect } from "vitest";
import { answerShiftTokenRequests, requestShiftToken } from "./shiftTokenChannel";

describe("CODE-013: the guest token travels tab to tab in memory", () => {
  it("the dashboard tab answers with the running training's token", async () => {
    let token: string | null = "tok-1";
    const stop = answerShiftTokenRequests(() => token);
    try {
      expect(await requestShiftToken(1_000)).toBe("tok-1");
      token = "tok-2";                                // a new token after a deal or a report
      expect(await requestShiftToken(1_000)).toBe("tok-2");
      token = null;                                   // no training running: no answer
      expect(await requestShiftToken(200)).toBeNull();
    } finally { stop(); }
  });
  it("with no dashboard tab the EDR tab gets null (and says so) instead of a stored token", async () => {
    expect(await requestShiftToken(150)).toBeNull();
  });
});

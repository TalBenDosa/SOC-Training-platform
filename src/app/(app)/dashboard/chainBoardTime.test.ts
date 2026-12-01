// PRO-111: the attack-chain board names each row by the same local clock the feed row shows (EventFeed uses
// toLocaleTimeString), never by UTC beside a local-time feed.
import { describe, it, expect, afterAll } from "vitest";
import { chipText } from "./AttackChainBoard";

const tz = process.env.TZ;
afterAll(() => { process.env.TZ = tz; });

describe("chain board time (PRO-111)", () => {
  it("shows the feed's local time", () => {
    process.env.TZ = "Asia/Jerusalem";
    const ts = "2026-12-01T09:54:49.000Z";
    const feed = new Date(ts).toLocaleTimeString("en-GB", { hour12: false });
    expect(feed).toBe("11:54:49");
    expect(chipText({ ts, displayDescription: "PR merged" })).toBe(`${feed} PR merged`);
  });
});

import { describe, it, expect } from "vitest";
import { sanitizeOwnerPlays, ownerPlaysOf, playsBlind } from "./ownerPlays";

describe("Run and play (Tal 2026-12-06)", () => {
  it("accepts only playing seats; anything else runs only", () => {
    expect(sanitizeOwnerPlays({ owner_seat: "t3", hide_attacks: true })).toEqual({ role: "t3", hide_attacks: true });
    expect(sanitizeOwnerPlays({ owner_seat: "mgr" })).toEqual({ role: "mgr", hide_attacks: false });
    expect(sanitizeOwnerPlays({ owner_seat: "run" })).toBeNull();
    expect(sanitizeOwnerPlays({ owner_seat: "instructor" })).toBeNull();
    expect(sanitizeOwnerPlays({ owner_seat: "observer" })).toBeNull();
    expect(ownerPlaysOf({ owner_plays: { role: "t1", hide_attacks: "yes" } })).toEqual({ role: "t1", hide_attacks: false });
    expect(ownerPlaysOf({})).toBeNull();
  });

  it("a staff member in a playing seat is blind only while the shift is open", () => {
    for (const st of ["lobby", "running", "paused"]) expect(playsBlind(true, "t1", "active", st)).toBe(true);
    expect(playsBlind(true, "t1", "active", "ended")).toBe(false);
    expect(playsBlind(true, "instructor", "active", "running")).toBe(false);
    expect(playsBlind(true, "observer", "active", "running")).toBe(false);
    expect(playsBlind(true, null, null, "running")).toBe(false);
    expect(playsBlind(true, "t1", "left", "running")).toBe(false);
    expect(playsBlind(false, "t1", "active", "running")).toBe(false);
  });
});

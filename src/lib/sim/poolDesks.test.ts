import { describe, expect, it } from "vitest";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { COMPANY_ASSETS } from "./companyProfilesMeta";
import { poolDesks } from "./poolDesksOf";
import { POOL_DESKS } from "./poolDesks";

describe("each roster person's desk as the company's own rows give it", () => {
  it("is the current map (regenerate: npx tsx scripts/generate-pool-desks.mjs)", () => {
    const now: Record<string, Record<string, string>> = {};
    for (const id of Object.keys(COMPANY_ASSETS).sort()) {
      const rows = id === "nexacorp" ? BENIGN_EVENTS : COMPANY_EVENTS[id];
      if (!rows) continue;
      const d = poolDesks(rows, COMPANY_ASSETS[id]);
      if (Object.keys(d).length) now[id] = d;
    }
    expect(POOL_DESKS).toEqual(now);
  });
});

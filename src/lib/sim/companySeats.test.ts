import { describe, expect, it } from "vitest";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "./companyProfiles";
import { COMPANY_ASSETS, type Seat } from "./companyProfilesMeta";
import { isNonHumanAccount } from "./nonHuman";

/**
 * A seat is a person and the machine they work on. A story drawn at a seat puts that person on that machine, in the
 * same shift as the company's own rows: when those rows give the machine to somebody else, the feed shows two owners
 * of one laptop (QA 2026-11-30, RocketStack: the IT seat sat j.lee at LAP-003, s.amir's MacBook in the EDR rows).
 * Every row counts, the company's attack rows too: the team feed shows them next to the story.
 */
describe("company seats agree with the company's own rows", () => {
  for (const [companyId, assets] of Object.entries(COMPANY_ASSETS)) {
    const seats: Seat[] = [...Object.values(assets.seats ?? {}).flat(), ...Object.values(assets.osSeats ?? {}).flat()];
    if (!seats.length) continue;
    it(`${companyId}: nobody else is the main user of a seat's machine`, () => {
      const rows = companyId === "nexacorp" ? BENIGN_EVENTS : (COMPANY_EVENTS[companyId] ?? []);
      const users = new Map<string, Map<string, number>>();
      for (const e of rows) {
        if (!e.hostname || !e.user_email || isNonHumanAccount(e.user_email)) continue;
        const m = users.get(e.hostname) ?? users.set(e.hostname, new Map()).get(e.hostname)!;
        m.set(e.user_email, (m.get(e.user_email) ?? 0) + 1);
      }
      const wrong = seats.flatMap(s => {
        const main = [...(users.get(s.host) ?? [])].sort((a, b) => b[1] - a[1])[0]?.[0];
        return main && main !== `${s.user}@${assets.domain}` ? [`${s.user} is seated at ${s.host}, which the company's rows give to ${main}`] : [];
      });
      expect(wrong).toEqual([]);
    });
  }
});

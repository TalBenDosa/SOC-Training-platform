import { describe, expect, it } from "vitest";
import { caseZone, headerTimes, showTime, zoneLabel } from "./timezone";
import { PHISH_CASES } from "./cases";

describe("one clock per case (R4 playtest)", () => {
  it("names the organisation's zone with its offset", () => {
    expect(zoneLabel(caseZone({ country: "Germany" }))).toBe("CET (UTC+1)");
    expect(zoneLabel(caseZone({ country: "Finland" }))).toBe("EET (UTC+2)");
    expect(zoneLabel(caseZone({ country: "New Zealand" }))).toBe("NZDT (UTC+13)");
    expect(zoneLabel(caseZone({ country: "Ireland" }))).toBe("GMT (UTC+0)");
  });

  it("converts a UTC log row to local time and keeps the logged value", () => {
    const s = showTime("2026-12-08 08:14:22", "UTC", caseZone({ country: "Germany" }));
    expect(s.shown).toBe("2026-12-08 09:14:22");
    expect(s.logged).toBe("2026-12-08 08:14:22 UTC");
  });

  it("leaves a row already in local time alone", () => {
    const s = showTime("2026-12-08 09:14:22", "CET (UTC+1)", caseZone({ country: "Germany" }));
    expect(s).toEqual({ shown: "2026-12-08 09:14:22" });
  });

  it("names summer time on an October row", () => {
    const s = showTime("2026-10-13 14:05:58", "CET/CEST (Europe/Brussels)", caseZone({ country: "Belgium" }));
    expect(s.shown).toBe("2026-10-13 14:05:58");
    expect(s.summer).toBe("CEST");
  });

  it("reads every Received hop and the Date header", () => {
    const raw = "Received: from a by mx.example.net with ESMTPS id 1;\n Tue, 8 Dec 2026 13:06:15 +0000\nDate: Tue, 8 Dec 2026 05:06:10 -0800\nSubject: x\n";
    const t = headerTimes(raw);
    expect(t.map(x => x.header)).toEqual(["Received", "Date"]);
    expect(t[0].host).toBe("mx.example.net");
    expect(t[1].utc - t[0].utc).toBe(-5000);
  });

  it("every case's mail headers carry readable dates for the hop list", () => {
    for (const c of PHISH_CASES) {
      if (c.artifact.kind !== "email") continue;
      expect(headerTimes(c.artifact.rawHeaders).length, c.id).toBeGreaterThan(0);
    }
  });
});

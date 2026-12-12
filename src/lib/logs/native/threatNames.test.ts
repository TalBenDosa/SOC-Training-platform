import { describe, it, expect } from "vitest";
import { buildBuiltInStory } from "@/lib/dashboard/soloShift";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { describeEventForRow } from "@/lib/sim/describeEvent";
import { MS_THREAT_NAME, threatNsOfVendor, withVendorThreatName } from "./threatNames";
import type { TelemetryEvent } from "@/lib/sim/types";

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const msName = (s: string) => { MS_THREAT_NAME.lastIndex = 0; return MS_THREAT_NAME.test(s); };

describe("detection names follow the product that shows the row", { timeout: 90_000 }, () => {
  it("no Falcon, SentinelOne or Sophos row of any solo story carries a Microsoft-format malware name", () => {
    const bad: string[] = [];
    for (const co of COMPANIES) for (const st of ATTACK_STORIES) {
      let events: TelemetryEvent[];
      try { events = buildBuiltInStory(co, st.id, "names").events; } catch { continue; }
      for (const ev of events) {
        const ns = threatNsOfVendor(ev.vendor);
        if (!ns || ns === "mde") continue;
        const row = describeEventForRow(ev);
        const blob = `${ev.description ?? ""} ${JSON.stringify(ev.raw ?? {})} ${row.action ?? ""} ${row.title ?? ""}`;
        if (msName(blob)) bad.push(`${co} ${st.id} ${ev.id} ${ev.vendor}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it("maps a Defender name to the shown product's own label", () => {
    const ev = {
      id: "t", ts: 0, source: "edr", vendor: "Sophos Intercept X", event_type: "av_detection",
      file: { path: "C:\\Users\\a\\AppData\\Local\\Temp\\inv.exe" },
      description: "Microsoft Defender Antivirus detected Trojan:Win32/Wacatac.B!ml in inv.exe.",
      raw: { "threat.name": "Trojan:Win32/Wacatac.B!ml" },
    } as unknown as TelemetryEvent;
    const sophos = withVendorThreatName(ev);
    expect(sophos.raw?.["threat.name"]).toBe("ML/PE-A");
    expect(sophos.description).not.toMatch(/Win32\//);
    const s1 = withVendorThreatName({ ...ev, vendor: "SentinelOne" });
    expect(s1.raw?.["threat.name"]).toBe("inv.exe");
    expect(withVendorThreatName({ ...ev, vendor: "Microsoft Defender for Endpoint" })).toEqual({ ...ev, vendor: "Microsoft Defender for Endpoint" });
  });
});

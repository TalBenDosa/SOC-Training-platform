/**
 * TSA-057: a benign-positive EDR alert is written as Defender for Endpoint and relabelled to the session's EDR.
 * Its raw block carries the session product's own keys (edrAlertKeys.ts), the same set an engine-added alert on an
 * attack step carries, so the key names never tell a decoy from an attack and never name Defender on another EDR.
 */
import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { fpAlerts } from "./fpAlerts";
import { mulberry32 } from "./variety";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { MDE_ALERT_KEYS } from "@/lib/edr/edrAlertKeys";

const EDR_MAKERS = ["remote_admin", "mgmt_script", "redteam_tool", "pua_admin_tool", "pcap_dev", "lolbin_download", "remote_support", "dev_build"];
const OWN: Record<string, RegExp> = { mde: /^mde\./, crowdstrike: /^crowdstrike\./, sentinelone: /^s1\./, sophos: /^sophos\./ };

describe("fpAlerts: TSA-057 EDR alert keys follow the session's product", () => {
  for (const [edr, re] of Object.entries(OWN)) {
    it(`${edr}: only ${edr} keys on every EDR alert`, () => {
      const out = fpAlerts(COMPANY_ASSETS.nexacorp, "nexacorp", EDR_MAKERS.length, mulberry32(57), "2026-10-12T10:00:00.000Z",
        { stack: { edr } as never, force: EDR_MAKERS, siem: false });
      const alerts = out.flatMap(f => f.rows).filter(e => e.event_type === "edr_alert");
      expect(alerts.length).toBeGreaterThan(3);
      for (const a of alerts) {
        const keys = Object.keys(a.raw ?? {});
        expect(keys.some(k => re.test(k)), `${edr} ${a.id}`).toBe(true);
        // The six alert keys TSA-057 names. mde.AlertTitle stays: it is the authored title every native renderer turns
        // into its own product's alert name (edr-normalize detection name), never printed as a Defender field.
        if (edr !== "mde") expect(keys.filter(k => (MDE_ALERT_KEYS as readonly string[]).includes(k)), `${edr} ${a.id}`).toEqual([]);
        expect(keys.filter(k => /^(crowdstrike|s1|sophos)\./.test(k) && !re.test(k)), `${edr} ${a.id}`).toEqual([]);
      }
    });
  }
});

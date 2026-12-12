/*
 * The modules added for Team Training native coverage (2026-12-12): Azure Front Door / API Management / App Service
 * resource logs, Bedrock model invocation logs, the Windows DHCP audit log, the pino-http request log, and the
 * ServiceNow transaction log. Card samples validate; every corpus row of each product converts with zero violations,
 * keeps its evidence and is deterministic; the rows that used to render nothing (team sweep) now render here.
 * Documented nulls: cross-vendor conversion is 0 by design (each record belongs to its own product).
 */
import { describe, it, expect } from "vitest";
import { frontDoorSource, apimSource, appServiceSource, frontDoorKindOf, apimKindOf, appServiceKindOf } from "./azure_web";
import { source as bedrock, kindOf as bedrockKind } from "./aws_bedrock";
import { source as dhcp, kindOf as dhcpKind } from "./windows_dhcp";
import { source as pino, kindOf as pinoKind } from "./pino_http";
import { source as servicenow } from "./servicenow";
import { cardSamples, corpus } from "../testing/corpus";
import { standardChecks } from "../testing/standardChecks";
import { validateNative } from "../validate";
import { makeCtx } from "../ctx";
import { nativize } from "../index";
import type { NativeSource } from "../types";

type Rec = Record<string, unknown>;
const MODULES: [NativeSource, (r: Rec) => string | null, number][] = [
  [frontDoorSource, frontDoorKindOf, 1], [apimSource, apimKindOf, 1], [appServiceSource, appServiceKindOf, 1],
  [bedrock, bedrockKind, 1], [dhcp, dhcpKind, 1], [pino, pinoKind, 1],
];

for (const [source, kindOf, samples] of MODULES) {
  const id = source.schema.sourceId;
  describe(`${id}: card and corpus`, () => {
    it("card samples validate with zero violations", () => {
      const rs = (cardSamples(source.schema.card) as Rec[]).filter(r => r && typeof r === "object" && kindOf(r));
      expect(rs.length).toBe(samples);
      for (const r of rs) expect(validateNative({ sourceId: id, kind: kindOf(r)!, format: source.schema.format, record: r, timeMs: 0 }, source.schema)).toEqual([]);
    });
    // pino-http logs the client (x-forwarded-for) and the host name, never the server's own address.
    const evidence = id === "pino_http" ? (c: { ev: { src_ip?: string } }) => [c.ev.src_ip].filter((x): x is string => !!x) : undefined;
    const rep = standardChecks(source, kindOf, { cards: [source.schema.card], ...(evidence ? { evidence } : {}) });
    it("corpus rows of the product convert cleanly, keep their evidence and are deterministic", () => {
      expect(rep.nativeTotal).toBeGreaterThan(0);
      expect(rep.nativeConverted).toBe(rep.nativeTotal);
      expect(rep.cardViolations).toEqual([]);
      expect(rep.violations.slice(0, 10)).toEqual([]);
      expect(rep.evidenceMissing.slice(0, 10)).toEqual([]);
      expect(rep.nondeterministic).toEqual([]);
      for (const [uc, h] of Object.entries(rep.useCaseHits)) if (h.severity === "high" || h.severity === "critical") expect(h.noise, uc).toBeLessThanOrEqual(Math.max(1, rep.noiseCount * 0.02));
    });
  });
}

describe("rows that rendered nothing in Team Training now render natively", () => {
  const rows = corpus();
  const byId = (id: string) => rows.find(c => c.ev.id === id);
  const cases: [string, string, string][] = [
    ["ai4pa01", "nexacorp", "azure_frontdoor"], ["airag5", "nexacorp", "azure_apim"], ["ai4pa08", "nexacorp", "azure_appservice"],
    ["ai4my01c", "rocketstack", "aws_bedrock"], ["b_dhcp_01", "nexacorp", "windows_dhcp"], ["web_gq_002a", "medcore", "pino_http"],
    ["ai4tk05", "globallogis", "servicenow"], ["crm02", "quantumbank", "proofpoint"], ["cth02", "quantumbank", "proofpoint"],
  ];
  for (const [id, co, sid] of cases) it(`${id} on ${co} renders as ${sid}`, () => {
    const c = byId(id);
    expect(c, id).toBeTruthy();
    const log = nativize(c!.ev, co);
    expect(log?.sourceId).toBe(sid);
  });

  it("a Front Door row carries the client address, the URI and the status the story authored", () => {
    const c = byId("ai4mx04")!;
    const log = frontDoorSource.fromTelemetry(c.ev, makeCtx("medcore"))!;
    const p = log.record.properties as Rec;
    expect(p.clientIp).toBe(c.ev.src_ip);
    expect(p.requestUri).toContain("/v1/risk-score/explain");
    expect(p.httpStatusCode).toBe("200");
    expect(String(log.record.resourceId)).toContain(makeCtx("medcore").tenant.azureSubscriptionId.toUpperCase());
  });

  it("the transaction log row names the URL, the caller and the response time", () => {
    const c = byId("ai4tk05")!;
    const log = servicenow.fromTelemetry(c.ev, makeCtx("nexacorp"))!;
    expect(log.kind).toBe("syslog_transaction");
    expect(validateNative(log, servicenow.schema)).toEqual([]);
    const r = log.record.result as Rec;
    expect(r.url).toBe("/api/now/table/customer_account?sysparm_limit=500");
    expect(r.response_time).toBe("1840");
    expect(r.type).toBe("REST");
  });

  it("the DHCP line is the documented CSV order, with a 12-digit MAC and the renewal id", () => {
    const log = dhcp.fromTelemetry(byId("b_dhcp_01")!.ev, makeCtx("nexacorp"))!;
    expect(log.rawLine!.split(",").length).toBe(19);
    expect(log.record.ID).toBe("11");
    expect(log.record.Description).toBe("Renew");
    expect(log.record["MAC Address"]).toMatch(/^[0-9A-F]{12}$/);
  });
});

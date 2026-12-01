// The drawer's panel as the analyst sees it (2026-12-01): a vendor score, the abuse record, network / WHOIS /
// certificate facts and relations, from a report that carries no verdict. Rendered to markup (no browser).
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { IntelPanel } from "./ThreatIntelDrawer";
import { buildIocTruth } from "@/lib/edr/iocIntel";
import { intelReport } from "@/lib/edr/intelReport";
import type { TelemetryEvent } from "@/lib/sim/types";

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
const render = (r: ReturnType<typeof intelReport>) => text(renderToStaticMarkup(createElement(IntelPanel, { r, onClose: () => {} })));

const c2: TelemetryEvent = {
  id: "e1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", severity: "high", expected_verdict: "tp",
  incident_id: "inc:x:1", src_ip: "10.1.2.3", dst_ip: "203.0.113.190", network: { domain: "cdn-sync-eu.net" },
  process: { pid: 4120, name: "updater.exe", hash: { sha256: "b".repeat(64) } }, raw: { "threat.category": "c2" },
} as unknown as TelemetryEvent;
const truth = buildIocTruth({ events: [c2] });

describe("threat-intel panel", () => {
  it("an attacker address: vendor score, abuse record, network, passive DNS and the file that talked to it", () => {
    const t = render(intelReport("ip", "203.0.113.190", { event: c2, truth }));
    expect(t).toMatch(/\d+ \/ 94/);
    expect(t).toMatch(/security vendors? flagged this IP address as malicious/);
    expect(t).toMatch(/\d+% abuse confidence/);
    expect(t).toMatch(/Community score/);
    expect(t).toMatch(/AS\d+/);
    expect(t).toContain("cdn-sync-eu.net");
    expect(t).toContain("updater.exe");
    expect(t).toContain("Simulated threat intelligence");
    expect(t).not.toMatch(/MALICIOUS|ABUSIVE|CLEAN/);   // no verdict word, only counts and labels
  });

  it("an attacker domain: WHOIS, certificate and the address it resolved to", () => {
    const t = render(intelReport("domain", "cdn-sync-eu.net", { event: c2, truth }));
    expect(t).toMatch(/\/ 94/);
    expect(t).toMatch(/Registrar/);
    expect(t).toMatch(/days? old/);
    expect(t).toMatch(/TLS certificate/);
    expect(t).toContain("203.0.113.190");
  });

  it("a benign SaaS domain: no vendor flags and a positive community score", () => {
    const t = render(intelReport("domain", "login.microsoftonline.com"));
    expect(t).toContain("No security vendor flagged this domain as malicious");
    expect(t).toMatch(/Community score \+\d+/);
  });

  it("an internal address and the company's egress say so, with no scan", () => {
    expect(render(intelReport("ip", "10.1.2.3"))).toContain("INTERNAL");
    expect(render(intelReport("hash", "c".repeat(64)))).toMatch(/0 \/ 72/);
  });
});

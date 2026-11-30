import { describe, it, expect } from "vitest";
import { source, kindOf, isAzureKeyVault } from "./azure_keyvault";
import { corpus, cardSamples } from "../testing/corpus";
import { standardChecks } from "../testing/standardChecks";
import { validateNative } from "../validate";
import { runUseCase } from "../engine";
import { makeCtx } from "../ctx";
import { nativeView } from "../index";
import { keyVaultAudit, KV_OID_CLAIM, KV_UPN_CLAIM } from "@/lib/sim/emitters/azureKeyVault";
import type { NativeLog } from "../types";

/*
 * Card samples: the three AuditEvent blocks of cloud-azure-keyvault.md (SecretList, SecretGet, VaultGet), none
 * skipped. Documented nulls: every cloud_azure row whose vendor is not Azure Key Vault (the Activity Log, Azure
 * OpenAI, storage): those belong to their own modules, so cross-vendor conversion is 0 by design.
 */
type Rec = Record<string, unknown>;
const SUB = makeCtx("nexacorp").tenant.azureSubscriptionId;
const sp = { objectId: "7d0c1e52-9a34-4b6f-8e21-5c40d3a9f718", appId: "2b8e6f04-51c7-4d9a-b3e0-9f61a7c4d825" };
const row = (id: string, sec: number, operation: "SecretList" | "SecretGet", object?: string, ip = "203.0.113.77") => keyVaultAudit({
  id, ts: new Date(Date.parse("2026-11-20T02:14:00Z") + sec * 1000).toISOString(), subscriptionId: SUB, group: "rg-payments-prod", vault: "kv-payments-prod",
  operation, object, objectVersion: object ? "4387e9f3d6e14c459867679a90fd0f79" : undefined, callerIp: ip, ...sp, clientInfo: "python-requests/2.32.3", description: `${operation} on kv-payments-prod`,
});
const sweep = [row("kvt1", 0, "SecretList"), ...["a", "b", "c", "d", "e", "f"].map((n, i) => row(`kvt${i + 2}`, 2 + i, "SecretGet", `secret-${n}`))];
const rows = corpus().filter(c => isAzureKeyVault(c.ev));

describe("azure_keyvault: card samples", () => {
  it("validate with zero violations", () => {
    const samples = (cardSamples(source.schema.card) as Rec[]).filter(r => kindOf(r));
    expect(samples.length).toBe(3);
    for (const r of samples) expect(validateNative({ sourceId: "azure_keyvault", kind: "AuditEvent", format: "json", record: r, timeMs: 0 }, source.schema)).toEqual([]);
  });
});

describe("azure_keyvault: standard checks", () => {
  const rep = standardChecks(source, kindOf, { cards: [source.schema.card] });
  it("records validate, evidence survives, output is deterministic", () => {
    expect(rep.cardViolations).toEqual([]);
    expect(rep.violations.slice(0, 10)).toEqual([]);
    expect(rep.evidenceMissing.slice(0, 10)).toEqual([]);
    expect(rep.nondeterministic).toEqual([]);
    expect(rep.nativeConverted).toBe(rep.nativeTotal);
    expect(rep.crossConverted).toBe(0);
    console.log(`[azure_keyvault] corpus rows ${rep.nativeTotal}, use cases ${JSON.stringify(rep.useCaseHits)}`);
  });
});

describe("azure_keyvault: what it renders", () => {
  const ctx = makeCtx("medcore");
  const logs = sweep.map(e => source.fromTelemetry(e, ctx)!) as NativeLog[];
  it("an emitted row is the documented AuditEvent record on the rendering company's subscription", () => {
    for (const l of logs) {
      expect(validateNative(l, source.schema)).toEqual([]);
      const r = l.record as Rec & { identity: { claim: Rec }; properties: Rec };
      expect(String(r.time)).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$/);
      expect(String(r.resourceId)).toBe(`/SUBSCRIPTIONS/${ctx.tenant.azureSubscriptionId}/RESOURCEGROUPS/RG-PAYMENTS-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PAYMENTS-PROD`.toUpperCase());
      expect(r.category).toBe("AuditEvent");
      expect(typeof r.durationMs).toBe("string");
      expect(r.identity.claim[KV_OID_CLAIM]).toBe(sp.objectId);
      expect(r.identity.claim.appid).toBe(sp.appId);
      expect(r.identity.claim[KV_UPN_CLAIM]).toBeUndefined();
      expect(r.properties.httpStatusCode).toBe(200);
    }
    expect((logs[1].record.properties as Rec).id).toBe("https://kv-payments-prod.vault.azure.net/secrets/secret-a/4387e9f3d6e14c459867679a90fd0f79");
    expect((logs[0].record.properties as Rec).requestUri).toBe("https://kv-payments-prod.vault.azure.net/secrets?api-version=2025-07-01");
  });
  it("a user token carries the UPN claim, and the secret's value is nowhere", () => {
    const e = keyVaultAudit({ id: "kvu1", ts: "2026-11-20T09:00:00Z", subscriptionId: SUB, group: "rg-a", vault: "kv-a", operation: "SecretGet", object: "s1", callerIp: "192.0.2.150",
      objectId: "d9da5048-2737-4770-bd64-0f3c1a2b4e55", appId: "04b07795-8ddb-461a-bbee-02f9e1bf7b46", upn: "j.chen@nexacorp.com", clientInfo: "azsdk-python-keyvault-secrets/4.8.0", description: "SecretGet by a user" });
    const r = source.fromTelemetry(e, makeCtx("nexacorp"))!.record as { identity: { claim: Rec } };
    expect(r.identity.claim[KV_UPN_CLAIM]).toBe("j.chen@nexacorp.com");
    expect(JSON.stringify(r)).not.toMatch(/"value"/);
  });
  it("the feed shows it as Azure Key Vault, never as an Activity Log record", () => {
    expect(nativeView(sweep[0], "nexacorp")?.log.sourceId).toBe("azure_keyvault");
    expect(nativeView(sweep[0], "nexacorp")?.product).toBe("Azure Key Vault");
    for (const c of rows) expect(nativeView(c.ev, c.companyId)?.log.sourceId).toBe("azure_keyvault");
  });
  it("use cases fire on a list-then-get sweep and stay quiet on one application reading its secret", () => {
    expect(source.useCases.length).toBeGreaterThanOrEqual(4);
    const hit = (id: string, ls: NativeLog[]) => runUseCase(source.useCases.find(u => u.id === id)!, ls).length;
    expect(hit("azure_keyvault.secret-listing", logs)).toBe(1);
    expect(hit("azure_keyvault.mass-secret-retrieval", logs)).toBe(1);
    expect(hit("azure_keyvault.secret-read-public-address", logs)).toBe(6);
    const app = [0, 60, 120, 180, 240, 300].map((s, i) => source.fromTelemetry(row(`kva${i}`, s, "SecretGet", "db-connection", "10.10.30.14"), ctx)!);
    expect(hit("azure_keyvault.mass-secret-retrieval", app)).toBe(0);
    expect(hit("azure_keyvault.secret-read-public-address", app)).toBe(0);
    expect(hit("azure_keyvault.secret-listing", app)).toBe(0);
    const denied: NativeLog = { ...logs[1], record: { ...logs[1].record, resultSignature: "Forbidden", properties: { ...(logs[1].record.properties as Rec), httpStatusCode: 403 } } };
    expect(hit("azure_keyvault.denied-request", [denied])).toBe(1);
    expect(hit("azure_keyvault.denied-request", logs)).toBe(0);
  });
});

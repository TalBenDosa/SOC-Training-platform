import { describe, it, expect } from "vitest";
import { source, kindOf, isAzureStorageBlob } from "./azure_storage";
import { corpus, cardSamples } from "../testing/corpus";
import { standardChecks } from "../testing/standardChecks";
import { validateNative } from "../validate";
import { runUseCase } from "../engine";
import { makeCtx } from "../ctx";
import { nativeView } from "../index";
import { entraObjectId } from "./_identity-common";
import { storageBlobLog, type StorageBlobLogOpts } from "@/lib/sim/emitters/azureStorage";
import type { NativeLog } from "../types";

/*
 * Card samples: the four StorageBlobLogs rows of cloud-azure-storage.md (anonymous GetBlob, SetContainerACL with
 * the account key, OAuth GetBlob, SAS GetBlob), none skipped. Documented nulls: every cloud_azure row that is not
 * a blob service record (Activity Log, Azure OpenAI, Key Vault, API Management): those belong to their own
 * modules, so cross-vendor conversion is 0 by design.
 */
type Rec = Record<string, unknown>;
const SUB = makeCtx("nexacorp").tenant.azureSubscriptionId;
const base = { subscriptionId: SUB, group: "rg-webshop-data", account: "stwebshopmedia", userAgent: "python-requests/2.32.3" };
const at = (sec: number) => new Date(Date.parse("2026-11-21T02:20:00Z") + sec * 1000).toISOString();
const mk = (o: Partial<StorageBlobLogOpts> & Pick<StorageBlobLogOpts, "id" | "operation" | "auth" | "callerIp">, sec: number) =>
  storageBlobLog({ ...base, ts: at(sec), description: `${o.operation} on stwebshopmedia`, ...o });
const rows = corpus().filter(c => isAzureStorageBlob(c.ev));

describe("azure_storage: card samples", () => {
  it("validate with zero violations", () => {
    const samples = (cardSamples(source.schema.card) as Rec[]).filter(r => kindOf(r));
    expect(samples.length).toBe(4);
    for (const r of samples) expect(validateNative({ sourceId: "azure_storage", kind: kindOf(r)!, format: "json", record: r, timeMs: 0 }, source.schema)).toEqual([]);
  });
});

describe("azure_storage: standard checks", () => {
  const evidence = (c: (typeof rows)[number]) => [c.ev.src_ip, c.ev.cloud?.api_call ?? String((c.ev.raw ?? {})["OperationName"] ?? "")].filter((x): x is string => typeof x === "string" && x.length > 2);
  const rep = standardChecks(source, kindOf, { cards: [source.schema.card], evidence });
  it("records validate, evidence survives, output is deterministic", () => {
    expect(rep.cardViolations).toEqual([]);
    expect(rep.violations.slice(0, 10)).toEqual([]);
    expect(rep.evidenceMissing.slice(0, 10)).toEqual([]);
    expect(rep.nondeterministic).toEqual([]);
    expect(rep.nativeConverted).toBe(rep.nativeTotal);
    expect(rep.crossConverted).toBe(0);
    console.log(`[azure_storage] corpus rows ${rep.nativeTotal}, use cases ${JSON.stringify(rep.useCaseHits)}`);
  });
  it("the blob rows that existed before this module (the RAG upload story) now render natively", () => {
    const old = rows.filter(c => c.storyId === "ai-rag-chatbot-document-injection");
    expect(old.length).toBeGreaterThanOrEqual(3);
    for (const c of old) {
      const v = nativeView(c.ev, c.companyId);
      expect(v?.log.sourceId).toBe("azure_storage");
      expect(validateNative(v!.log, source.schema)).toEqual([]);
    }
  });
});

describe("azure_storage: what it renders", () => {
  const ctx = makeCtx("medcore");
  const render = (e: ReturnType<typeof mk>) => source.fromTelemetry(e, ctx)!;
  it("an anonymous read names nobody: the address with its port, no hash, no requester", () => {
    const l = render(mk({ id: "st1", operation: "GetBlob", auth: "Anonymous", callerIp: "198.51.100.61", container: "order-exports", blob: "2026-10-orders.csv", responseBytes: 8_421_776 }, 600));
    expect(validateNative(l, source.schema)).toEqual([]);
    const r = l.record;
    expect(l.kind).toBe("StorageRead");
    expect(r.StatusText).toBe("AnonymousSuccess");
    expect(r.StatusCode).toBe("200");
    expect(String(r.CallerIpAddress)).toMatch(/^198\.51\.100\.61:\d{4,5}$/);
    expect(r.ObjectKey).toBe("\"/stwebshopmedia/order-exports/2026-10-orders.csv\"");
    expect(r.ResponseBodySize).toBe(8_421_776);
    for (const k of ["AuthenticationHash", "RequesterObjectId", "RequesterUpn", "AuthorizationDetails"]) expect(r[k], k).toBeUndefined();
    expect(r._ResourceId).toBe(`/subscriptions/${ctx.tenant.azureSubscriptionId}/resourcegroups/rg-webshop-data/providers/microsoft.storage/storageaccounts/stwebshopmedia/blobservices/default`);
  });
  it("an account key request carries the key's hash, the same for every request with that key; a SAS adds its own signature hash", () => {
    const a = render(mk({ id: "st2", operation: "ListContainers", auth: "AccountKey", callerIp: "203.0.113.47" }, 0)).record;
    const b = render(mk({ id: "st3", operation: "SetContainerACL", auth: "AccountKey", callerIp: "192.0.2.150", container: "order-exports" }, 60)).record;
    expect(String(a.AuthenticationHash)).toMatch(/^key1\([0-9A-F]{64}\)$/);
    expect(b.AuthenticationHash).toBe(a.AuthenticationHash);
    expect(b.Category).toBe("StorageWrite");
    expect(b.Uri).toBe("https://stwebshopmedia.blob.core.windows.net/order-exports?restype=container&comp=acl");
    const s1 = render(mk({ id: "st4", operation: "GetBlob", auth: "SAS", sasId: "t1", callerIp: "203.0.113.47", container: "c", blob: "a" }, 70)).record;
    const s2 = render(mk({ id: "st5", operation: "GetBlob", auth: "SAS", sasId: "t1", callerIp: "203.0.113.47", container: "c", blob: "b" }, 80)).record;
    const s3 = render(mk({ id: "st6", operation: "GetBlob", auth: "SAS", sasId: "t2", callerIp: "203.0.113.47", container: "c", blob: "b" }, 90)).record;
    expect(String(s1.AuthenticationHash)).toMatch(/^key1\([0-9A-F]{64}\),SasSignature\([0-9A-F]{64}\)$/);
    expect(String(s1.AuthenticationHash).startsWith(String(a.AuthenticationHash))).toBe(true);
    expect(s2.AuthenticationHash).toBe(s1.AuthenticationHash);
    expect(s3.AuthenticationHash).not.toBe(s1.AuthenticationHash);
    expect(s1.StatusText).toBe("SASSuccess");
  });
  it("an OAuth request of a person carries that person's one object id and the rendering company's tenant", () => {
    const upn = "j.chen@medcore-health.example";
    const l = render(mk({ id: "st7", operation: "GetBlob", auth: "OAuth", callerIp: "192.0.2.150", container: "month-end", blob: "ledger.xlsx",
      requester: { objectId: "d9da5048-2737-4770-bd64-0f3c1a2b4e55", appId: "04b07795-8ddb-461a-bbee-02f9e1bf7b46", tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee", upn },
      grant: { action: "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", roleDefinitionId: "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1", roleAssignmentId: "00aa00aa-bb11-cc22-dd33-44ee44ee44ee" } }, 100));
    expect(validateNative(l, source.schema)).toEqual([]);
    const r = l.record as Rec & { AuthorizationDetails: { principals: { id: string; type: string }[] }[] };
    expect(r.RequesterObjectId).toBe(entraObjectId(ctx, upn));
    expect(r.AuthorizationDetails[0].principals[0]).toEqual({ id: entraObjectId(ctx, upn), type: "User" });
    expect(r.RequesterTenantId).toBe(ctx.tenant.azureTenantId);
    expect(r.RequesterTokenIssuer).toBe(`https://sts.windows.net/${ctx.tenant.azureTenantId}/`);
    expect(r.RequesterUpn).toBe(upn);
  });
  it("the feed shows it as Azure Blob Storage, never as an Activity Log record", () => {
    const e = mk({ id: "st8", operation: "ListBlobs", auth: "Anonymous", callerIp: "198.51.100.61", container: "order-exports" }, 500);
    expect(nativeView(e, "nexacorp")?.log.sourceId).toBe("azure_storage");
    expect(nativeView(e, "nexacorp")?.product).toBe("Azure Blob Storage");
  });
  it("use cases fire on an opened container and a SAS pull, and stay quiet on a private application's reads", () => {
    expect(source.useCases.length).toBeGreaterThanOrEqual(4);
    const hit = (id: string, ls: NativeLog[]) => runUseCase(source.useCases.find(u => u.id === id)!, ls).length;
    const opened = [
      mk({ id: "u1", operation: "ListContainers", auth: "AccountKey", callerIp: "203.0.113.47" }, 0),
      mk({ id: "u2", operation: "SetContainerACL", auth: "AccountKey", callerIp: "203.0.113.47", container: "order-exports" }, 30),
      mk({ id: "u3", operation: "ListBlobs", auth: "Anonymous", callerIp: "198.51.100.61", container: "order-exports" }, 300),
      mk({ id: "u4", operation: "GetBlob", auth: "Anonymous", callerIp: "198.51.100.61", container: "order-exports", blob: "a.csv" }, 320),
    ].map(render);
    expect(hit("azure_storage.anonymous-read", opened)).toBe(2);
    expect(hit("azure_storage.anonymous-listing", opened)).toBe(1);
    expect(hit("azure_storage.container-acl-change", opened)).toBe(1);
    expect(hit("azure_storage.account-key-public-address", opened)).toBe(2);
    const sas = ["a", "b", "c", "d", "e"].map((b, i) => render(mk({ id: `s${i}`, operation: "GetBlob", auth: "SAS", sasId: "t9", callerIp: "203.0.113.47", container: "c", blob: b }, i * 20)));
    expect(hit("azure_storage.sas-download-burst", sas)).toBe(1);
    const app = [0, 1, 2, 3, 4, 5].map(i => render(mk({ id: `a${i}`, operation: "GetBlob", auth: "AccountKey", callerIp: "10.10.30.14", container: "media", blob: `img-${i}.png` }, i * 30)));
    for (const uc of source.useCases) expect(hit(uc.id, app), uc.id).toBe(0);
  });
});

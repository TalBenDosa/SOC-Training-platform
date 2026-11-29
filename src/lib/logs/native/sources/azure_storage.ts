/**
 * Azure Blob Storage resource logs (card: docs/log-schemas/cloud-azure-storage.md).
 *
 * One record is one request to the Blob service as the StorageBlobLogs table of a Log Analytics workspace holds
 * it (categories StorageRead, StorageWrite, StorageDelete), with the table's own column names: `TimeGenerated`,
 * `AccountName`, `Category`, `OperationName` (GetBlob, ListBlobs, SetContainerACL ...), `StatusCode` (a string),
 * `StatusText` (Success, AnonymousSuccess, SASSuccess ...), `CallerIpAddress` (with the client port),
 * `AuthenticationType` (Anonymous, AccountKey, SAS, DelegationSas, OAuth), `AuthenticationHash`, the Requester*
 * columns and `AuthorizationDetails` of an OAuth request, `Uri`, `ObjectKey` and `UserAgentHeader` (both quoted),
 * the sizes, and `_ResourceId`.
 *
 * Not in the record: blob content, the key or SAS token itself, a container's access level, and for an
 * anonymous or key-authenticated request any person or application. The Activity Log has none of this: it
 * records the storage account's control plane only.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";
import { entraObjectId } from "./_identity-common";

type Rec = Record<string, unknown>;

/** Columns of the StorageBlobLogs table (learn.microsoft.com azure-monitor/reference/tables/storagebloblogs). */
const REQUIRED = ["TimeGenerated", "AccountName", "Category", "OperationName", "StatusCode", "StatusText", "CallerIpAddress", "AuthenticationType", "Uri", "Type"];
const OPTIONAL = [
  "AccessTier", "AuthenticationHash", "ClientRequestId", "ConditionsUsed", "ContentLengthHeader", "CopyDestinationArmId", "CorrelationId", "DestinationUri", "DurationMs",
  "EncryptionKeyTypeOfBlob", "Etag", "LastModifiedTime", "Location", "MetricResponseType", "ObjectKey", "OperationCount", "OperationVersion", "Protocol", "ReferrerHeader",
  "RehydratePriority", "RequestBodySize", "RequesterAppId", "RequesterAudience", "RequesterObjectId", "RequesterTenantId", "RequesterTokenIssuer", "RequesterUpn",
  "RequestHeaderSize", "RequestMd5", "RequestRegion", "ResponseBodySize", "ResponseHeaderSize", "ResponseMd5", "SasExpiryStatus", "SchemaVersion", "ServerLatencyMs",
  "ServiceType", "SourceAccessTier", "SourceSystem", "SourceUri", "TlsVersion", "TrafficClassification", "UserAgentHeader", "_ResourceId",
];
const KIND: KindSchema = { required: REQUIRED, optional: OPTIONAL, openPrefixes: ["AuthorizationDetails"] };
const NUMERIC = new Set(["ContentLengthHeader", "DurationMs", "OperationCount", "RequestBodySize", "RequestHeaderSize", "ResponseBodySize", "ResponseHeaderSize", "ServerLatencyMs"]);
const CATEGORIES = new Set(["StorageRead", "StorageWrite", "StorageDelete"]);

export function kindOf(r: Rec): string | null {
  return r.Type === "StorageBlobLogs" && CATEGORIES.has(String(r.Category)) ? String(r.Category) : null;
}

export function isAzureStorageBlob(ev: TelemetryEvent): boolean {
  if ((ev.source as string) !== "cloud_azure" || /defender/i.test(ev.vendor ?? "")) return false;
  return /azure (blob storage|storage)/i.test(ev.vendor ?? "") || (ev.raw ?? {})["Type"] === "StorageBlobLogs";
}

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);
const WRITE_OPS = /^(Put|Set|Append|Copy|Create|Snapshot|Undelete|Renew|Acquire|Release|Break|Change|Incremental|Flush|Rename|Lease)/;

function fromTelemetry(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (!isAzureStorageBlob(ev)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const timeMs = Date.parse(ev.ts);
  const op = str(r.OperationName) ?? ev.cloud?.api_call;
  if (!Number.isFinite(timeMs) || !op) return null;
  const authored = str(r._ResourceId) ?? "";
  const m = /resourcegroups\/([^/]+)\/providers\/microsoft\.storage\/storageaccounts\/([^/]+)/i.exec(authored);
  const account = (str(r.AccountName) ?? m?.[2] ?? ev.cloud?.resource ?? `${ctx.org}storage`).toLowerCase();
  const group = (m?.[1] ?? "rg-storage").toLowerCase();
  const category = CATEGORIES.has(String(r.Category)) ? String(r.Category) : /^Delete/.test(op) ? "StorageDelete" : WRITE_OPS.test(op) ? "StorageWrite" : "StorageRead";
  const auth = str(r.AuthenticationType) ?? "Anonymous";
  // The row's own address first (the engine re-homes it into the rendering company's networks), with the port the row states.
  const port = /:(d{2,5})$/.exec(str(r.CallerIpAddress) ?? "")?.[1] ?? String(ctx.int(`${ev.id}:blobport`, 49152, 65000));
  const ip = ev.src_ip ? `${ev.src_ip}:${port}` : str(r.CallerIpAddress) ?? "";
  const record: Rec = {
    TimeGenerated: new Date(timeMs).toISOString(),
    AccountName: account,
    Category: category,
    OperationName: op,
    StatusCode: String(r.StatusCode ?? "200"),
    StatusText: str(r.StatusText) ?? (auth === "Anonymous" ? "AnonymousSuccess" : /sas/i.test(auth) ? "SASSuccess" : "Success"),
    CallerIpAddress: ip,
    AuthenticationType: auth,
    Uri: str(r.Uri) ?? `https://${account}.blob.core.windows.net/`,
    Type: "StorageBlobLogs",
  };
  for (const k of OPTIONAL) {
    const v = r[k];
    if (v === undefined || v === null || v === "") continue;
    if (NUMERIC.has(k)) { const n = Number(v); if (Number.isFinite(n)) record[k] = n; continue; }
    record[k] = typeof v === "object" ? JSON.stringify(v) : String(v);
  }
  if (Array.isArray(r.AuthorizationDetails)) record.AuthorizationDetails = r.AuthorizationDetails;
  // An OAuth request: the tenant is the rendering company's, and a person has one object id in every Microsoft record (R3).
  if (record.RequesterTenantId) {
    record.RequesterTenantId = ctx.tenant.azureTenantId;
    if (record.RequesterTokenIssuer) record.RequesterTokenIssuer = `https://sts.windows.net/${ctx.tenant.azureTenantId}/`;
  }
  const upn = str(record.RequesterUpn);
  if (upn && upn.includes("@")) {
    const authoredOid = str(record.RequesterObjectId);
    const oid = entraObjectId(ctx, upn);
    record.RequesterObjectId = oid;
    if (authoredOid && Array.isArray(record.AuthorizationDetails)) {
      record.AuthorizationDetails = (record.AuthorizationDetails as Rec[]).map(d => ({ ...d, ...(Array.isArray(d.principals) ? { principals: (d.principals as Rec[]).map(p => (p.id === authoredOid ? { ...p, id: oid } : p)) } : {}) }));
    }
  }
  record.SourceSystem = "Azure";
  record._ResourceId = `/subscriptions/${ctx.tenant.azureSubscriptionId}/resourcegroups/${group}/providers/microsoft.storage/storageaccounts/${account}/blobservices/default`;
  return { sourceId: "azure_storage", kind: category, format: "json", record, timeMs };
}

const READ = ["StorageRead"];
const useCases: UseCase[] = [
  {
    id: "azure_storage.anonymous-read", title: "Blob or container read with no authentication",
    sourceId: "azure_storage", kinds: READ, severity: "medium", mitre: ["T1530"],
    description: "A request that carried no credential and succeeded (AuthenticationType Anonymous, StatusText AnonymousSuccess). That is only possible on a container whose access level is public. Expected on a container published on purpose; on any other it means the data is open to anyone who has the address. Check which container the ObjectKey names.",
    logic: "// KQL (StorageBlobLogs)\nStorageBlobLogs\n| where AuthenticationType == \"Anonymous\" and StatusText == \"AnonymousSuccess\"\n| extend Container = tostring(split(trim('\"', ObjectKey), \"/\")[2])\n| summarize requests = count(), bytes = sum(ResponseBodySize) by AccountName, Container, ClientIp = tostring(split(CallerIpAddress, \":\")[0])",
    match: { all: [{ field: "AuthenticationType", op: "eq", value: "Anonymous" }, { field: "StatusText", op: "eq", value: "AnonymousSuccess" }] },
    falsePositives: ["A container that holds public website assets, read by every visitor", "The $web container of a static website"],
  },
  {
    id: "azure_storage.anonymous-listing", title: "Container listed with no authentication",
    sourceId: "azure_storage", kinds: READ, severity: "high", mitre: ["T1619", "T1530"],
    description: "An anonymous ListBlobs that succeeded: the container's access level is Container, so anyone can enumerate every blob in it, not only fetch a blob whose name they already know. Public assets are normally published at Blob level, which does not allow listing.",
    logic: "// KQL (StorageBlobLogs)\nStorageBlobLogs\n| where OperationName == \"ListBlobs\" and AuthenticationType == \"Anonymous\" and StatusText == \"AnonymousSuccess\"\n| project TimeGenerated, AccountName, ObjectKey, CallerIpAddress, UserAgentHeader",
    match: { all: [{ field: "OperationName", op: "eq", value: "ListBlobs" }, { field: "AuthenticationType", op: "eq", value: "Anonymous" }, { field: "StatusText", op: "eq", value: "AnonymousSuccess" }] },
    falsePositives: ["A download index that is meant to be listed by the public (rare; confirm with the owner)"],
  },
  {
    id: "azure_storage.container-acl-change", title: "Container access level or stored access policy set",
    sourceId: "azure_storage", severity: "medium", mitre: ["T1530", "T1098"],
    description: "SetContainerACL writes a container's public access level and its stored access policies. The record does not say which level was set: look at what follows. Anonymous successes on that container afterwards mean it was opened.",
    logic: "// KQL (StorageBlobLogs)\nStorageBlobLogs\n| where OperationName == \"SetContainerACL\"\n| project TimeGenerated, AccountName, ObjectKey, AuthenticationType, AuthenticationHash, RequesterUpn, CallerIpAddress, UserAgentHeader",
    match: { field: "OperationName", op: "eq", value: "SetContainerACL" },
    falsePositives: ["An administrator publishing or unpublishing a container under an approved change", "A deployment that sets a stored access policy for its SAS tokens"],
  },
  {
    id: "azure_storage.account-key-public-address", title: "Account key used from a public address",
    sourceId: "azure_storage", severity: "low", mitre: ["T1078.004", "T1552.001"],
    description: "A request signed with the storage account key from a public address. The key grants everything on the account and names nobody, so the address and the user agent are all there is. Applications inside the virtual network show private addresses.",
    logic: "// KQL (StorageBlobLogs)\nStorageBlobLogs\n| where AuthenticationType == \"AccountKey\"\n| extend ClientIp = tostring(split(CallerIpAddress, \":\")[0])\n| where not(ipv4_is_private(ClientIp))\n| summarize requests = count(), operations = make_set(OperationName) by AccountName, ClientIp, AuthenticationHash, UserAgentHeader",
    match: { all: [{ field: "AuthenticationType", op: "eq", value: "AccountKey" }, { field: "CallerIpAddress", op: "regex", value: "^(?!10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)" }] },
    falsePositives: ["An administrator using the portal's access-key mode or Storage Explorer from the office", "A partner or on-premises job that was given the key"],
  },
  {
    id: "azure_storage.sas-download-burst", title: "Many blobs read with one SAS token in minutes",
    sourceId: "azure_storage", kinds: READ, severity: "high", mitre: ["T1530"],
    description: "Several GetBlob calls authenticated by a shared access signature from one address inside ten minutes. A SAS names nobody; every request made with one token carries the same SasSignature hash in AuthenticationHash, which ties the downloads together and to nothing else.",
    logic: "// KQL (StorageBlobLogs)\nStorageBlobLogs\n| where OperationName == \"GetBlob\" and AuthenticationType in (\"SAS\", \"DelegationSas\") and StatusText == \"SASSuccess\"\n| summarize blobs = dcount(ObjectKey), bytes = sum(ResponseBodySize) by AccountName, AuthenticationHash, ClientIp = tostring(split(CallerIpAddress, \":\")[0]), bin(TimeGenerated, 10m)\n| where blobs >= 5",
    match: { all: [{ field: "OperationName", op: "eq", value: "GetBlob" }, { field: "AuthenticationType", op: "in", value: ["SAS", "DelegationSas"] }] },
    threshold: { groupBy: ["AuthenticationHash||AccountName"], count: 5, windowSec: 600, distinct: "ObjectKey" },
    falsePositives: ["A partner's scheduled pull of an export folder with the SAS it was issued (the same address every time)"],
  },
];

export const source: NativeSource = {
  schema: {
    sourceId: "azure_storage",
    category: "cloud",
    card: "cloud-azure-storage.md",
    product: "Azure Blob Storage",
    format: "json",
    vendorMatch: ["azure blob storage", "azure storage"],
    telemetrySources: ["cloud_azure"],
    kinds: { StorageRead: KIND, StorageWrite: KIND, StorageDelete: KIND },
  },
  fromTelemetry,
  useCases,
};

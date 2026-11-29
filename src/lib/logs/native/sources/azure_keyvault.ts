/**
 * Azure Key Vault resource logs, category AuditEvent (card: docs/log-schemas/cloud-azure-keyvault.md).
 *
 * One record is one data-plane or vault operation as a diagnostic setting delivers it to an Event Hub or a
 * storage account, the shape Microsoft documents under "Interpret your Key Vault logs": `time`, `resourceId`
 * (upper case), `operationName` (ObjectVerb: SecretGet, SecretList, VaultGet ...), `operationVersion`,
 * `category` AuditEvent, `resultType`, `resultSignature` (the HTTP status text), `resultDescription`,
 * `durationMs` (a string in Microsoft's sample), `callerIpAddress`, `correlationId`, `identity.claim` (the
 * claims of the caller's token: object id, appid, and the UPN for a user) and `properties` (clientInfo,
 * requestUri, id, httpStatusCode).
 *
 * Not in the record: the secret's value, the caller's display name, any verdict. Reading a secret never
 * reaches the Activity Log, which holds the vault's control plane only.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";
import { iso7 } from "./cloud-shared";
import { entraObjectId } from "./_identity-common";

type Rec = Record<string, unknown>;

const AUDIT_EVENT: KindSchema = {
  required: ["time", "resourceId", "operationName", "operationVersion", "category", "resultType", "resultSignature", "durationMs", "callerIpAddress", "identity", "properties"],
  optional: ["resultDescription", "correlationId", "properties.clientInfo", "properties.requestUri", "properties.id", "properties.httpStatusCode"],
  // The token's claims: a JWT's claim names, several of them URLs.
  openPrefixes: ["identity"],
};

export function kindOf(r: Rec): string | null {
  return r.category === "AuditEvent" && typeof r.operationName === "string" && /MICROSOFT\.KEYVAULT\/VAULTS\//i.test(String(r.resourceId ?? "")) ? "AuditEvent" : null;
}

export function isAzureKeyVault(ev: TelemetryEvent): boolean {
  // Exactly the emitter's vendor, or a row that already is an AuditEvent record: an older lesson row whose vendor only
  // mentions Key Vault keeps its own view.
  if ((ev.source as string) !== "cloud_azure") return false;
  const r = (ev.raw ?? {}) as Rec;
  return /^azure key vault logs$/i.test((ev.vendor ?? "").trim()) || (r.category === "AuditEvent" && /MICROSOFT\.KEYVAULT\/VAULTS\//i.test(String(r.resourceId ?? "")));
}

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : undefined);
const CLAIM = "identity.claim.";
const OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier";
const UPN_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn";

function fromTelemetry(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (!isAzureKeyVault(ev)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const timeMs = Date.parse(ev.ts);
  const op = str(r.operationName) ?? ev.cloud?.api_call;
  if (!Number.isFinite(timeMs) || !op) return null;
  // The vault is the company's own: its subscription is the rendering tenant's, whatever the row was authored on.
  const authored = str(r.resourceId) ?? "";
  const m = /RESOURCEGROUPS\/([^/]+)\/PROVIDERS\/MICROSOFT\.KEYVAULT\/VAULTS\/([^/]+)/i.exec(authored);
  const group = m?.[1] ?? "RG-PROD";
  const vault = m?.[2] ?? (ev.cloud?.resource ?? `${ctx.org}-kv`);
  const resourceId = `/SUBSCRIPTIONS/${ctx.tenant.azureSubscriptionId}/RESOURCEGROUPS/${group}/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/${vault}`.toUpperCase();
  const claim: Rec = {};
  for (const [k, v] of Object.entries(r)) if (k.startsWith(CLAIM) && v !== undefined && v !== null && v !== "") claim[k.slice(CLAIM.length)] = v;
  // One person, one object id (R3): a user token's object id is the id Entra prints for that UPN on the
  // rendering company, whoever the story was authored on.
  const upn = claim[UPN_CLAIM];
  if (typeof upn === "string" && upn.includes("@")) claim[OID_CLAIM] = entraObjectId(ctx, upn);
  const status = typeof r["properties.httpStatusCode"] === "number" ? r["properties.httpStatusCode"] as number : Number(r["properties.httpStatusCode"] ?? 200) || 200;
  const record: Rec = {
    // 7 fractional digits, as Azure stamps resource logs.
    time: iso7(ev.ts, ctx, `${ev.id}:kvtime`),
    resourceId,
    operationName: op,
    operationVersion: str(r.operationVersion) ?? "2025-07-01",
    category: "AuditEvent",
    resultType: str(r.resultType) ?? "Success",
    resultSignature: str(r.resultSignature) ?? "OK",
    resultDescription: typeof r.resultDescription === "string" ? r.resultDescription : "",
    durationMs: String(r.durationMs ?? ctx.int(`${ev.id}:kvdur`, 12, 90)),
    // The row's own address first: the engine re-homes it into the rendering company's networks.
    callerIpAddress: ev.src_ip ?? str(r.callerIpAddress) ?? "",
    correlationId: str(r.correlationId) ?? "",
    identity: { claim },
    properties: {
      clientInfo: str(r["properties.clientInfo"]) ?? "",
      requestUri: str(r["properties.requestUri"]) ?? `https://${vault.toLowerCase()}.vault.azure.net/`,
      id: str(r["properties.id"]) ?? `https://${vault.toLowerCase()}.vault.azure.net/`,
      httpStatusCode: status,
    },
  };
  return { sourceId: "azure_keyvault", kind: "AuditEvent", format: "json", record, timeMs };
}

const K = ["AuditEvent"];
const useCases: UseCase[] = [
  {
    id: "azure_keyvault.secret-listing", title: "Secrets of a vault listed",
    sourceId: "azure_keyvault", kinds: K, severity: "medium", mitre: ["T1555.006"],
    description: "An application reads the one secret it was built for by name; it has no reason to ask the vault what else it holds. A SecretList followed by SecretGet calls on each name is the pattern of someone taking the whole vault. Read identity.claim to see whose token it was and callerIpAddress to see where it was used.",
    logic: "// KQL (AzureDiagnostics)\nAzureDiagnostics\n| where ResourceProvider == \"MICROSOFT.KEYVAULT\" and OperationName == \"SecretList\"\n| project TimeGenerated, Resource, CallerIPAddress, identity_claim_appid_g, clientInfo_s",
    match: { field: "operationName", op: "eq", value: "SecretList" },
    falsePositives: ["An administrator opening the vault's secrets page in the portal", "A backup or inventory job that enumerates the vault on a schedule"],
  },
  {
    id: "azure_keyvault.mass-secret-retrieval", title: "Many secrets read by one caller in minutes",
    sourceId: "azure_keyvault", kinds: K, severity: "high", mitre: ["T1555.006"],
    description: "Several SecretGet calls from one address inside ten minutes. One application reads the same one or two secrets again and again; many different secrets in a row is a sweep. Every properties.id in the burst is a secret to rotate.",
    logic: "// KQL (AzureDiagnostics), after Microsoft Sentinel's \"Mass secret retrieval from Azure Key Vault\"\nAzureDiagnostics\n| where ResourceProvider == \"MICROSOFT.KEYVAULT\" and OperationName == \"SecretGet\" and ResultType == \"Success\"\n| summarize secrets = dcount(id_s), calls = count() by CallerIPAddress, identity_claim_appid_g, bin(TimeGenerated, 10m)\n| where secrets >= 5",
    match: { all: [{ field: "operationName", op: "eq", value: "SecretGet" }, { field: "resultType", op: "eq", value: "Success" }] },
    threshold: { groupBy: ["callerIpAddress"], count: 5, windowSec: 600, distinct: "properties.id" },
    falsePositives: ["An application that loads its whole configuration from the vault when it starts (the same set every time, from its own address)"],
  },
  {
    id: "azure_keyvault.secret-read-public-address", title: "Secret value read from a public address",
    sourceId: "azure_keyvault", kinds: K, severity: "low", mitre: ["T1555.006", "T1078.004"],
    description: "A vault that its applications reach over a private endpoint sees private caller addresses. A SecretGet from a public address is a person at a console, a pipeline outside the network, or a token used from somewhere it was not issued for. Compare callerIpAddress with the addresses the same identity used before.",
    logic: "// KQL (AzureDiagnostics)\nAzureDiagnostics\n| where ResourceProvider == \"MICROSOFT.KEYVAULT\" and OperationName == \"SecretGet\"\n| where not(ipv4_is_private(CallerIPAddress))\n| project TimeGenerated, Resource, id_s, CallerIPAddress, identity_claim_appid_g, clientInfo_s",
    match: { all: [{ field: "operationName", op: "eq", value: "SecretGet" }, { field: "callerIpAddress", op: "notCidr", value: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] }] },
    falsePositives: ["A vault with no private endpoint, where every caller is a public address", "An administrator reading a secret from the office during an approved change"],
  },
  {
    id: "azure_keyvault.denied-request", title: "Vault request denied",
    sourceId: "azure_keyvault", kinds: K, severity: "low", mitre: ["T1555.006"],
    description: "A caller asked the vault for something it is not allowed to have (HTTP 403). One is a misconfigured application; a run of them across secrets or vaults is someone testing what a stolen identity can reach.",
    logic: "// KQL (AzureDiagnostics), after Microsoft's \"Are there any failures?\" sample\nAzureDiagnostics\n| where ResourceProvider == \"MICROSOFT.KEYVAULT\"\n| where httpStatusCode_d >= 300 and not(OperationName == \"Authentication\" and httpStatusCode_d == 401)\n| summarize count() by requestUri_s, ResultSignature, CallerIPAddress",
    match: { all: [{ field: "properties.httpStatusCode", op: "gte", value: 300 }, { not: { all: [{ field: "operationName", op: "eq", value: "Authentication" }, { field: "properties.httpStatusCode", op: "eq", value: 401 }] } }] },
    falsePositives: ["An application deployed before its access was granted", "The unauthenticated first leg of every client's sign-in (operation Authentication, 401), which the rule leaves out"],
  },
];

export const source: NativeSource = {
  schema: {
    sourceId: "azure_keyvault",
    category: "cloud",
    card: "cloud-azure-keyvault.md",
    product: "Azure Key Vault",
    format: "json",
    vendorMatch: ["azure key vault logs"],
    telemetrySources: ["cloud_azure"],
    kinds: { AuditEvent: AUDIT_EVENT },
  },
  fromTelemetry,
  useCases,
};

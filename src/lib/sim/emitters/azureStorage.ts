/**
 * Azure Blob Storage resource log EMITTER (StorageBlobLogs: categories StorageRead, StorageWrite, StorageDelete),
 * the data plane of a storage account: who listed, read or changed which container or blob, how the request was
 * authenticated, and from which address. Card: docs/log-schemas/cloud-azure-storage.md.
 *
 * The raw block is the StorageBlobLogs row itself, with the table's own column names. What identifies a caller
 * depends on how the request was authenticated:
 *  - Anonymous: nothing but the address. No hash, no requester.
 *  - AccountKey: AuthenticationHash `key1(<SHA-256 of the key>)`. No person, no application.
 *  - SAS: AuthenticationHash `key1(<hash of the key>),SasSignature(<hash of the token>)`: every request made
 *    with one SAS token carries the same SasSignature hash.
 *  - OAuth: the Requester* columns and AuthorizationDetails (the role assignment that allowed it).
 *
 * Never in the record: blob content, the key or the SAS token itself, a container's access level.
 * The Activity Log does not carry these operations: it records the storage account's control plane only.
 */
import type { TelemetryEvent, Severity } from "../types";
import { makeSha256 } from "@/lib/sim/iocs";

export type BlobOperation = "ListContainers" | "ListBlobs" | "GetBlob" | "GetBlobProperties" | "GetContainerACL" | "SetContainerACL" | "GetContainerProperties" | "PutBlob" | "DeleteBlob" | "GetUserDelegationKey";
export type BlobAuth = "Anonymous" | "AccountKey" | "SAS" | "DelegationSas" | "OAuth";

export interface StorageBlobLogOpts {
  id: string;
  ts: string;
  subscriptionId: string;
  group: string;
  account: string;               // storage account name, e.g. "stwebshopmedia"
  operation: BlobOperation;
  container?: string;
  blob?: string;                 // blob path inside the container
  callerIp: string;
  callerPort?: number;
  auth: BlobAuth;
  /** Which account key authenticated or signed the request (AccountKey, SAS). The hash is derived from the account and the key name. */
  key?: "key1" | "key2";
  /** Names the SAS token: requests made with one token share one SasSignature hash. */
  sasId?: string;
  /** OAuth caller. `upn` only for a person. */
  requester?: { objectId: string; appId: string; tenantId: string; upn?: string; principalType?: "User" | "ServicePrincipal" };
  /** The RBAC grant that allowed an OAuth request. */
  grant?: { action: string; roleDefinitionId: string; roleAssignmentId: string };
  status?: 200 | 201 | 202 | 206;
  userAgent: string;
  responseBytes?: number;
  requestBytes?: number;
  durationMs?: number;
  serverLatencyMs?: number;
  region?: string;
  tls?: string;
  severity?: Severity;
  mitre?: string;
  tactic?: string;
  description: string;
}

const upperHash = (seed: string) => makeSha256(`blob:${seed}`).toUpperCase();
const guid = (seed: string) => {
  const h = makeSha256(`blob:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) % 4)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const WRITES = new Set<BlobOperation>(["SetContainerACL", "PutBlob"]);

export function storageBlobLog(o: StorageBlobLogOpts): TelemetryEvent {
  const host = `https://${o.account}.blob.core.windows.net`;
  const uri = o.operation === "ListContainers" ? `${host}/?comp=list`
    : o.operation === "GetUserDelegationKey" ? `${host}/?restype=service&comp=userdelegationkey`
    : o.operation === "ListBlobs" ? `${host}/${o.container}?restype=container&comp=list`
    : o.operation === "SetContainerACL" || o.operation === "GetContainerACL" ? `${host}/${o.container}?restype=container&comp=acl`
    : o.operation === "GetContainerProperties" ? `${host}/${o.container}?restype=container`
    : `${host}/${o.container}/${o.blob}`;
  const objectKey = `/${o.account}${o.container ? `/${o.container}` : ""}${o.blob ? `/${o.blob}` : ""}`;
  const status = o.status ?? (o.operation === "PutBlob" ? 201 : 200);
  const statusText = o.auth === "Anonymous" ? "AnonymousSuccess" : o.auth === "SAS" || o.auth === "DelegationSas" ? "SASSuccess" : "Success";
  const keyHash = `${o.key ?? "key1"}(${upperHash(`key:${o.account}:${o.key ?? "key1"}`)})`;
  const hash = o.auth === "AccountKey" ? keyHash
    : o.auth === "SAS" ? `${keyHash},SasSignature(${upperHash(`sas:${o.account}:${o.sasId ?? o.id}`)})`
    : undefined;
  const category = o.operation === "DeleteBlob" ? "StorageDelete" : WRITES.has(o.operation) ? "StorageWrite" : "StorageRead";
  const port = o.callerPort ?? 49152 + (parseInt(makeSha256(`blob:port:${o.id}`).slice(0, 4), 16) % 16000);
  const name = o.blob?.split("/").pop();
  const req = o.requester;
  return {
    id: o.id, ts: o.ts, source: "cloud_azure", vendor: "Azure Blob Storage", event_type: "cloud_storage_access",
    severity: o.severity ?? "informational",
    ...(req?.upn ? { user_email: req.upn } : {}),
    src_ip: o.callerIp,
    cloud: { provider: "azure", service: "Blob Storage", api_call: o.operation, resource: o.account },
    ...(name ? { file: { name, path: `${o.container}/${o.blob}`, ...(o.responseBytes !== undefined ? { size: o.responseBytes } : {}) } } : {}),
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    description: o.description,
    raw: {
      TimeGenerated: o.ts,
      AccountName: o.account,
      Category: category,
      OperationName: o.operation,
      OperationVersion: "2022-11-02",
      StatusCode: String(status),
      StatusText: statusText,
      DurationMs: o.durationMs ?? 8 + (parseInt(makeSha256(`blob:dur:${o.id}`).slice(0, 2), 16) % 90),
      ServerLatencyMs: o.serverLatencyMs ?? 4 + (parseInt(makeSha256(`blob:lat:${o.id}`).slice(0, 2), 16) % 30),
      CallerIpAddress: `${o.callerIp}:${port}`,
      AuthenticationType: o.auth,
      ...(hash ? { AuthenticationHash: hash } : {}),
      ...(req ? {
        RequesterObjectId: req.objectId, RequesterTenantId: req.tenantId, RequesterAppId: req.appId, RequesterAudience: "https://storage.azure.com/",
        RequesterTokenIssuer: `https://sts.windows.net/${req.tenantId}/`,
        ...(req.upn ? { RequesterUpn: req.upn } : {}),
        ...(o.grant ? { AuthorizationDetails: [{
          action: o.grant.action, roleAssignmentId: o.grant.roleAssignmentId, roleDefinitionId: o.grant.roleDefinitionId,
          principals: [{ id: req.objectId, type: req.principalType ?? (req.upn ? "User" : "ServicePrincipal") }], type: "RBAC", result: "Granted", reason: "Policy",
        }] } : {}),
      } : {}),
      Uri: uri,
      ObjectKey: `"${objectKey}"`,
      UserAgentHeader: `"${o.userAgent}"`,
      RequestBodySize: o.requestBytes ?? 0,
      ResponseBodySize: o.responseBytes ?? 0,
      ServiceType: "blob",
      Protocol: "HTTPS",
      TlsVersion: o.tls ?? "TLS 1.3",
      CorrelationId: guid(`corr:${o.id}`),
      Location: o.region ?? "westeurope",
      SchemaVersion: "1.0",
      Type: "StorageBlobLogs",
      _ResourceId: `/subscriptions/${o.subscriptionId}/resourceGroups/${o.group}/providers/Microsoft.Storage/storageAccounts/${o.account}/blobServices/default`,
      "cloud.provider": "azure",
      "cloud.region": o.region ?? "westeurope",
      "source.ip": o.callerIp,
    },
  };
}

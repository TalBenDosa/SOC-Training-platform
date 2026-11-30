/**
 * Azure Key Vault resource log EMITTER (category AuditEvent), the data plane of a vault: who read, listed or
 * wrote which secret, from which address. Card: docs/log-schemas/cloud-azure-keyvault.md.
 *
 * The raw block is the resource log record as a diagnostic setting delivers it, flattened: `time`, `resourceId`,
 * `operationName`, `operationVersion`, `category`, `resultType`, `resultSignature`, `resultDescription`,
 * `durationMs`, `callerIpAddress`, `correlationId`, `identity.claim.*` (the claims of the caller's token) and
 * `properties.*` (clientInfo, requestUri, id, httpStatusCode).
 *
 * Never in the record: the secret's value. The record names the secret (properties.id) and nothing more.
 * The Activity Log does not carry these operations at all: it records the vault's control plane only.
 */
import type { TelemetryEvent, Severity } from "../types";
import { makeSha256 } from "@/lib/sim/iocs";

export const KV_OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier";
export const KV_UPN_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn";

/** Operations the platform's stories use, with the object each one names. Names are Microsoft's (ObjectVerb). */
export type KeyVaultOperation = "VaultGet" | "SecretList" | "SecretGet" | "SecretListVersions" | "SecretSet" | "KeyGet" | "KeyList" | "CertificateList";

export interface KeyVaultAuditOpts {
  id: string;
  ts: string;
  subscriptionId: string;
  group: string;
  vault: string;                 // vault name, lower case, e.g. "kv-payments-prod"
  operation: KeyVaultOperation;
  /** Secret or key name for the single-object operations. */
  object?: string;
  /** Version of the object the service returned (32 hex), part of properties.id on a get. */
  objectVersion?: string;
  callerIp: string;
  /** Entra object id of the caller (user, service principal or managed identity). */
  objectId: string;
  /** Client application id of the token. */
  appId: string;
  /** Present for a user token only. */
  upn?: string;
  clientInfo: string;            // the client's user agent string
  durationMs?: number;
  apiVersion?: string;           // default 2025-07-01
  region?: string;
  severity?: Severity;
  mitre?: string;
  tactic?: string;
  description: string;
}

const guid = (seed: string) => {
  const h = makeSha256(`kv:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) % 4)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

export function keyVaultAudit(o: KeyVaultAuditOpts): TelemetryEvent {
  const api = o.apiVersion ?? "2025-07-01";
  const base = `https://${o.vault}.vault.azure.net`;
  const kind = o.operation.startsWith("Secret") ? "secrets" : o.operation.startsWith("Key") ? "keys" : o.operation.startsWith("Certificate") ? "certificates" : "";
  const single = !!o.object && !/List$/.test(o.operation);
  const requestUri = o.operation === "VaultGet" ? `${base}/?api-version=${api}`
    : o.operation === "SecretListVersions" ? `${base}/${kind}/${o.object}/versions?api-version=${api}`
    : single ? `${base}/${kind}/${o.object}/?api-version=${api}`
    : `${base}/${kind}?api-version=${api}`;
  const objectId = single ? `${base}/${kind}/${o.object}${o.objectVersion ? `/${o.objectVersion}` : ""}` : `${base}/`;
  return {
    id: o.id, ts: o.ts, source: "cloud_azure", vendor: "Azure Key Vault logs", event_type: "cloud_api_call",
    severity: o.severity ?? "informational",
    ...(o.upn ? { user_email: o.upn } : {}),
    src_ip: o.callerIp,
    cloud: { provider: "azure", service: "Key Vault", api_call: o.operation, resource: o.vault },
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    description: o.description,
    raw: {
      time: o.ts,
      resourceId: `/SUBSCRIPTIONS/${o.subscriptionId.toUpperCase()}/RESOURCEGROUPS/${o.group.toUpperCase()}/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/${o.vault.toUpperCase()}`,
      operationName: o.operation,
      operationVersion: api,
      category: "AuditEvent",
      resultType: "Success",
      resultSignature: "OK",
      resultDescription: "",
      durationMs: String(o.durationMs ?? 20 + (parseInt(makeSha256(`kv:dur:${o.id}`).slice(0, 2), 16) % 60)),
      callerIpAddress: o.callerIp,
      correlationId: guid(`corr:${o.id}`),
      [`identity.claim.${KV_OID_CLAIM}`]: o.objectId,
      ...(o.upn ? { [`identity.claim.${KV_UPN_CLAIM}`]: o.upn } : {}),
      "identity.claim.appid": o.appId,
      "properties.clientInfo": o.clientInfo,
      "properties.requestUri": requestUri,
      "properties.id": objectId,
      "properties.httpStatusCode": 200,
      "cloud.provider": "azure",
      "cloud.region": o.region ?? "westeurope",
      "source.ip": o.callerIp,
    },
  };
}

/**
 * Cloud round 7, Azure: four attack families on Azure resources, each a Team Training variant (mode "team") and a
 * single-player twin (mode "solo") that share the technique and nothing else: no person, no outside address, no
 * resource. Research, kill chains, pivots and the evidence ledger: docs/team-stories/round7-azure/<family>/.
 *
 *  family cloud-azure-keyvault-secrets (Key Vault secret theft, T1555.006)
 *   - cloud-az-keyvault-policy-sweep     team, core   A deployment principal's secret is used from outside: it writes
 *                                                     itself an access policy, lists the vault and reads every secret.
 *   - cloud-az-keyvault-user-backup      solo, core   A finance analyst's session from outside reads four secrets of a
 *                                                     vault she has a role on, by name, with no list call.
 *
 * Data plane and control plane are separate logs. A secret read is a Key Vault resource log record (AuditEvent); the
 * Activity Log holds only what changed the vault itself.
 *
 * Effects only: operation names, callers, addresses and object names, never a secret's value, a token or a script.
 */
import type { TelemetryEvent, Severity } from "@/lib/sim/types";
import { entraSignIn } from "@/lib/sim/emitters/entra";
import { keyVaultAudit, type KeyVaultOperation } from "@/lib/sim/emitters/azureKeyVault";
import type { GeoLite } from "@/lib/sim/emitters/azureAi";
import { makeSha256 } from "@/lib/sim/iocs";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, SUB, azureOp, benign, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";
import { changeFields, clock } from "../web-stories/entry";

const UA_PY = "python-requests/2.32.3";
const UA_AZCLI = "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)";
const UA_AZCLI_WIN = "python/3.12.7 (Windows-10-10.0.22631-SP0) AZURECLI/2.67.0 (MSI)";
const AZ_CLI_APP = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
const AMS: GeoLite = { country: "Netherlands", iso: "NL", city: "Amsterdam", lat: 52.3676, lon: 4.9041 };
const FRA: GeoLite = { country: "Germany", iso: "DE", city: "Frankfurt", lat: 50.1109, lon: 8.6821 };
const TENANT_APP = "797f4846-ba00-4fd7-ba43-dac1f8f63013"; // Windows Azure Service Management API

const guid = (seed: string) => {
  const h = makeSha256(`r7az:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) % 4)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

/** An application identity: its service principal's object id, its application (client) id and its name. */
interface App { name: string; objectId: string; appId: string }
const app = (name: string): App => ({ name, objectId: guid(`sp:${name}`), appId: guid(`app:${name}`) });

type AzOpts = {
  id: string; ts: string; op: string; ip: string; provider: string; type: string; name: string; group: string; role: string;
  severity: Severity; description: string; mitre?: string; tactic?: string; geo?: GeoLite; asOrg?: string; subResource?: string; body?: unknown;
};
const withBody = (e: TelemetryEvent, body: unknown): TelemetryEvent => (body === undefined ? e : { ...e, raw: { ...e.raw, "azure.activitylogs.properties.requestbody": JSON.stringify(body) } });

/** An Azure Activity Log record of a person's call. */
function az(o: AzOpts & { caller: string }): TelemetryEvent {
  return withBody(azureOp({
    id: o.id, ts: o.ts, operation: o.op, caller: o.caller, callerIp: o.ip, provider: o.provider, type: o.type, name: o.name, group: o.group, role: o.role,
    severity: o.severity, description: o.description, mitre: o.mitre, tactic: o.tactic, geo: o.geo, asOrg: o.asOrg, subResource: o.subResource,
  }), o.body);
}

/**
 * An Azure Activity Log record of an application's call. A service principal's token has no UPN: the record names
 * it by the appid and object id claims, and the authorization evidence says principalType ServicePrincipal.
 */
function azApp(o: AzOpts & { by: App }): TelemetryEvent {
  const e = azureOp({
    id: o.id, ts: o.ts, operation: o.op, caller: o.by.name, callerIp: o.ip, provider: o.provider, type: o.type, name: o.name, group: o.group, role: o.role,
    severity: o.severity, description: o.description, mitre: o.mitre, tactic: o.tactic, geo: o.geo, asOrg: o.asOrg, subResource: o.subResource,
  });
  const { user_email: _person, ...row } = e;
  const { "azure.activitylogs.identity.claims_initiated_by_user.name": _upn, "user.name": _name, ...raw } = e.raw ?? {};
  return withBody({
    ...row,
    raw: {
      ...raw,
      "azure.activitylogs.identity.claims.appid": o.by.appId,
      "azure.activitylogs.identity.claims.objectidentifier": o.by.objectId,
      "azure.activitylogs.identity.authorization.evidence.principalType": "ServicePrincipal",
    },
  }, o.body);
}

/** A service principal sign-in (Entra ServicePrincipalSignInLogs): an application proving itself with its own credential. */
function spSignIn(o: {
  id: string; ts: string; by: App; ip: string; resource: string; resourceId?: string; keyId: string; severity: Severity; description: string; mitre?: string; tactic?: string;
}): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: "Microsoft Entra ID", event_type: "auth_success", src_ip: o.ip, severity: o.severity,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    authentication: { method: "clientSecret", result: "success" },
    description: o.description,
    raw: {
      "azure.signinlogs.category": "ServicePrincipalSignInLogs",
      "azure.signinlogs.operationName": "Sign-in activity",
      "azure.signinlogs.resultType": "0",
      "azure.signinlogs.correlation_id": guid(`spsignin:${o.id}`),
      "azure.signinlogs.service_principal_id": o.by.objectId,
      "azure.signinlogs.service_principal_name": o.by.name,
      "azure.signinlogs.app_id": o.by.appId,
      "azure.signinlogs.resource_display_name": o.resource,
      ...(o.resourceId ? { "azure.signinlogs.resource_identity": o.resourceId } : {}),
      "azure.signinlogs.token_issuer_type": "AzureAD",
      "azure.signinlogs.credential_type": "ClientSecret",
      "azure.signinlogs.service_principal_credential_key_id": o.keyId,
      "azure.signinlogs.is_interactive": "false",
      "azure.signinlogs.conditional_access_status": "notApplied",
      "azure.signinlogs.ip_address": o.ip,
      "source.ip": o.ip,
    },
  };
}

/** A Microsoft Defender for Cloud alert on one resource. Name, type, severity and intent are Microsoft's own. */
function dfc(o: {
  id: string; ts: string; name: string; type: string; sev: "Informational" | "Low" | "Medium" | "High"; intent: string; text: string;
  entity: string; resourceId: string; group: string; ip: string; geo?: GeoLite; extended?: Record<string, string>; severity: Severity; mitre: string; tactic: string; description: string;
}): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "cloud_azure", vendor: "Microsoft Defender for Cloud", event_type: "cloud_api_call", severity: o.severity, src_ip: o.ip, is_detection: true,
    mitre_technique: o.mitre, mitre_tactic: o.tactic, description: o.description,
    ...(o.geo ? { geo: { country: o.geo.country, city: o.geo.city, latitude: o.geo.lat, longitude: o.geo.lon } } : {}),
    raw: {
      "azure.alert.displayName": o.name, "azure.alert.alertType": o.type, "azure.alert.severity": o.sev, "azure.alert.status": "Active", "azure.alert.intent": o.intent,
      "azure.alert.description": o.text, "azure.alert.compromisedEntity": o.entity, "azure.alert.productName": "Microsoft Defender for Cloud", "azure.alert.vendorName": "Microsoft",
      "azure.alert.systemAlertId": guid(`dfc:${o.id}`),
      "azure.alert.extendedProperties.Client IP address": o.ip,
      ...Object.fromEntries(Object.entries(o.extended ?? {}).map(([k, v]) => [`azure.alert.extendedProperties.${k}`, v])),
      "azure.subscription_id": SUB, "azure.resource.id": o.resourceId, "azure.resource.group": o.group, "azure.resource.name": o.entity,
      "cloud.provider": "azure", "cloud.region": "westeurope", "event.kind": "alert", "source.ip": o.ip,
    },
  };
}

/** A Key Vault resource log record (AuditEvent) of one vault. */
function vaultLog(vault: { name: string; group: string }) {
  return (o: {
    id: string; ts: string; op: KeyVaultOperation; object?: string; ip: string; by: App; upn?: string; clientInfo: string;
    severity?: Severity; description: string; mitre?: string; tactic?: string;
  }): TelemetryEvent => keyVaultAudit({
    id: o.id, ts: o.ts, subscriptionId: SUB, group: vault.group, vault: vault.name, operation: o.op, object: o.object,
    objectVersion: o.object && o.op === "SecretGet" ? makeSha256(`r7az:kvver:${vault.name}:${o.object}`).slice(0, 32) : undefined,
    callerIp: o.ip, objectId: o.by.objectId, appId: o.by.appId, upn: o.upn, clientInfo: o.clientInfo,
    severity: o.severity, mitre: o.mitre, tactic: o.tactic, description: o.description,
  });
}
const vaultId = (v: { name: string; group: string }) => `/subscriptions/${SUB}/resourceGroups/${v.group}/providers/Microsoft.KeyVault/vaults/${v.name}`;
const CRED = "Credential Access";

// ══════════════════════════════════════════════════════════════════════════════
// 1a. Key Vault, team: a deployment principal gives itself an access policy and takes the vault
// ══════════════════════════════════════════════════════════════════════════════
function keyVaultPolicySweep(): TelemetryEvent[] {
  const T = clock("2026-11-19T01:30:00Z");
  const it = "l.ferreira@nexacorp.com";
  const atk = "203.0.113.122";
  const deploy = app("sp-webshop-deploy");
  const orders = app("svc-orders-api");
  const deployKey = guid("key:sp-webshop-deploy");
  const ordersKey = guid("key:svc-orders-api");
  const vault = { name: "kv-webshop-prod", group: "rg-webshop-prod" };
  const kv = vaultLog(vault);
  const res = { provider: "Microsoft.KeyVault", type: "vaults", name: vault.name, group: vault.group };
  const secrets = ["webshop-db-connection", "payment-gateway-api-key", "orders-api-client-secret", "storage-webshop-connection", "smtp-relay-password"];
  const read = (id: string, min: number, name: string) => kv({
    id, ts: T(min), op: "SecretGet", object: name, ip: atk, by: deploy, clientInfo: UA_PY, severity: "high", mitre: "T1555.006", tactic: CRED,
    description: `Key Vault: SecretGet of ${name} in ${vault.name} by the application ${deploy.name} from ${atk}, client python-requests.`,
  });
  return withIncident([
    ticket({ id: "r7azkv00", ts: T(-2950), table: "change_request", number: "CHG0064120", state: "Implement", caller: it, severity: "informational",
      shortDescription: `Access policy on ${vault.name} for the certificate renewal job`, eventType: "policy_modification",
      description: `ServiceNow change CHG0064120 (Implement): an access policy on ${vault.name} for the certificate renewal job.`,
      extra: changeFields({ requestedBy: it, group: "Service Desk", ci: vault.name, from: "2026-11-16T22:00:00Z", hours: 4, detail: `Add an access policy on ${vault.name} that lets the certificate renewal job get and list certificates. No change to secret permissions.` }) }),
    benign(az({ ...res, id: "r7azkv01", ts: T(-2900), op: "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", caller: it, ip: OFFICE_EGRESS, role: "Key Vault Contributor", subResource: "accessPolicies/add",
      severity: "medium", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `Azure Activity: access policy written on ${vault.name} by ${it} from the office egress.` }),
      "The approved change CHG0064120: the service desk's own account, from the office, inside the change window, on the vault the change names."),
    benign(spSignIn({ id: "r7azkv02", ts: T(-1440), by: deploy, ip: OFFICE_EGRESS, resource: "Azure Key Vault", keyId: deployKey, severity: "informational",
      description: `Entra ID service principal sign-in of ${deploy.name} to Azure Key Vault from the office egress, client secret ${deployKey.slice(0, 8)}.` }),
      "The nightly deployment: the pipeline's self-hosted agent sits behind the office egress and signs in at the same time every night."),
    benign(kv({ id: "r7azkv03", ts: T(-1439.5), op: "SecretGet", object: "webshop-db-connection", ip: OFFICE_EGRESS, by: deploy, clientInfo: UA_AZCLI, severity: "low", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretGet of webshop-db-connection in ${vault.name} by the application ${deploy.name} from the office egress, client Azure CLI.` }),
      "The nightly deployment reads the one secret it needs, by name, from the build agent's address, with the Azure CLI. It never lists the vault."),
    spSignIn({ id: "r7azkv04", ts: T(42), by: deploy, ip: atk, resource: "Windows Azure Service Management API", resourceId: TENANT_APP, keyId: deployKey, severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID service principal sign-in of ${deploy.name} to the Azure management API from ${atk}, the same client secret ${deployKey.slice(0, 8)}. Its sign-ins come from the office egress.` }),
    azApp({ ...res, id: "r7azkv05", ts: T(44), op: "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE", by: deploy, ip: atk, role: "Contributor", subResource: "accessPolicies/add", geo: AMS, asOrg: "hosting provider",
      severity: "high", mitre: "T1098.003", tactic: "Privilege Escalation",
      description: `Azure Activity: access policy written on ${vault.name} by the application ${deploy.name} from ${atk}. Its role on ${vault.group} is Contributor.` }),
    spSignIn({ id: "r7azkv06", ts: T(45), by: deploy, ip: atk, resource: "Azure Key Vault", keyId: deployKey, severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID service principal sign-in of ${deploy.name} to Azure Key Vault from ${atk}.` }),
    kv({ id: "r7azkv07", ts: T(45.4), op: "SecretList", ip: atk, by: deploy, clientInfo: UA_PY, severity: "high", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretList on ${vault.name} by the application ${deploy.name} from ${atk}, client python-requests.` }),
    ...secrets.map((s, i) => read(`r7azkv${String(8 + i).padStart(2, "0")}`, 45.6 + i * 0.15, s)),
    dfc({ id: "r7azkv13", ts: T(58), name: "Suspicious policy change and secret query in a key vault", type: "KV_PutGetAnomaly", sev: "Medium", intent: "CredentialAccess",
      text: "A user or service principal has performed an anomalous Vault Put policy change operation followed by one or more Secret Get operations. This pattern is not normally performed by the specified user or service principal.",
      entity: vault.name, resourceId: vaultId(vault), group: vault.group, ip: atk, geo: AMS, extended: { "Application ID": deploy.appId, "Object ID": deploy.objectId },
      severity: "medium", mitre: "T1555.006", tactic: CRED,
      description: `Defender for Cloud alert: Suspicious policy change and secret query in a key vault, ${vault.name}, application ${deploy.name} from ${atk}.` }),
    spSignIn({ id: "r7azkv14", ts: T(71), by: orders, ip: atk, resource: "Azure Storage", keyId: ordersKey, severity: "high", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `Entra ID service principal sign-in of ${orders.name} to Azure Storage from ${atk}, the address that read the secret named orders-api-client-secret in ${vault.name}.` }),
  ], "inc:r7az:kv-policy-sweep");
}

// ══════════════════════════════════════════════════════════════════════════════
// 1b. Key Vault, solo: a finance analyst's session from outside reads secrets she has a role on
// ══════════════════════════════════════════════════════════════════════════════
function keyVaultUserRead(): TelemetryEvent[] {
  const T = clock("2026-11-20T08:40:00Z");
  const u = "j.chen@nexacorp.com";
  const ops = "m.levi@nexacorp.com";
  const atk = "198.51.100.40";
  const vault = { name: "kv-finance-reports", group: "rg-finance-reporting" };
  const kv = vaultLog(vault);
  const person = (name: string): App => ({ name, objectId: guid(`user:${name}`), appId: AZ_CLI_APP });
  const session = guid("session:kv-user");
  const read = (id: string, min: number, name: string) => kv({
    id, ts: T(min), op: "SecretGet", object: name, ip: atk, by: person(u), upn: u, clientInfo: UA_AZCLI, severity: "high", mitre: "T1555.006", tactic: CRED,
    description: `Key Vault: SecretGet of ${name} in ${vault.name} by ${u} from ${atk}, client Azure CLI on Linux.`,
  });
  return withIncident([
    benign(kv({ id: "r7azku01", ts: T(0), op: "SecretGet", object: "sftp-bank-upload", ip: OFFICE_EGRESS, by: person(u), upn: u, clientInfo: UA_AZCLI_WIN, severity: "low", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretGet of sftp-bank-upload in ${vault.name} by ${u} from the office egress, client Azure CLI on Windows.` }),
      "The morning bank upload: the analyst's reporting script reads the SFTP password from her own workstation in the office. She holds Key Vault Secrets User on this vault for that job."),
    benign(kv({ id: "r7azku02", ts: T(95), op: "SecretGet", object: "erp-readonly-password", ip: OFFICE_EGRESS, by: person(ops), upn: ops, clientInfo: UA_AZCLI_WIN, severity: "low", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretGet of erp-readonly-password in ${vault.name} by ${ops} from the office egress, client Azure CLI on Windows.` }),
      "The operations lead refreshes the ERP extract every morning from the office with the read-only password this vault holds."),
    entraSignIn({
      companyId: CX, id: "r7azku03", ts: T(680), user: u, srcIp: atk, app: "Microsoft Azure CLI", appId: AZ_CLI_APP, resource: "Azure Key Vault", isInteractive: false, mfa: true,
      userAgent: UA_AZCLI, sessionId: session, riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID non-interactive sign-in for ${u} to Microsoft Azure CLI from ${atk} in the evening, risk medium (unfamiliarFeatures). ${u} works from the office on a Windows workstation.`,
    }),
    read("r7azku04", 682, "sftp-bank-upload"),
    read("r7azku05", 689, "erp-readonly-password"),
    read("r7azku06", 697, "bank-api-token"),
    read("r7azku07", 704, "reports-storage-key"),
    sentinel({
      id: "r7azku08", ts: T(712), user: u, srcIp: atk, severity: "medium", eventType: "cloud_api_call", mitre: "T1555.006", tactic: CRED,
      alertName: "Secret values read by a user from an address new for that user",
      detail: "SecretGet operations by a user token from an address the user has not used in the last 14 days, on more secrets than that user read in the same period.",
      extendedProperties: { UserPrincipalName: u, CallerIpAddress: atk, Vault: vault.name, SecretsRead: "4", UsualSecrets: "1" },
      description: `Microsoft Sentinel: ${u} read 4 secrets of ${vault.name} from ${atk}; from the office she reads one.`,
    }),
    entraSignIn({
      companyId: CX, id: "r7azku09", ts: T(731), user: u, srcIp: atk, app: "Microsoft Azure CLI", appId: AZ_CLI_APP, resource: "Windows Azure Service Management API", isInteractive: false, mfa: false,
      userAgent: UA_AZCLI, result: "failure", errorCode: "53003", severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID sign-in for ${u} to the Azure management API from ${atk} blocked by Conditional Access (53003).`,
    }),
  ], "inc:r7az:kv-user-read");
}

const AZ = ["nexacorp", "medcore"];
export const CLOUD_ROUND7_AZURE: AiStoryDef[] = [
  { id: "cloud-az-keyvault-policy-sweep", title: "Deployment Application Writes a Key Vault Access Policy at Night, Then Lists and Reads Every Secret",
    complexity: "core", family: "cloud-azure-keyvault-secrets", mode: "team", companies: AZ, officeEgress: OFFICE_EGRESS, events: keyVaultPolicySweep() },
  { id: "cloud-az-keyvault-user-backup", title: "Finance Analyst's Evening Session from a New Address Reads Four Key Vault Secrets",
    complexity: "core", family: "cloud-azure-keyvault-secrets", mode: "solo", companies: AZ, officeEgress: OFFICE_EGRESS, events: keyVaultUserRead() },
];

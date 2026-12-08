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
 *  family cloud-azure-storage-exposure (storage data exposed or pulled, T1530 / T1619)
 *   - cloud-az-storage-container-public  team, found. A private container's ACL is written with the account key, then
 *                                                     listed and downloaded with no authentication.
 *   - cloud-az-storage-sas-pull          solo, core   An account SAS issued from a new address, then used from another.
 *  family cloud-azure-rbac-grant (role assignments that grant more than they should, T1098.003)
 *   - cloud-az-rbac-wider-than-ticket    team, found. The change says Reader on one resource group; the assignment is
 *                                                     Owner on the subscription, and the grantee uses it.
 *   - cloud-az-rbac-access-admin         solo, core   An application is given the right to assign roles and assigns
 *                                                     itself a storage data role.
 *  family cloud-azure-managed-identity-host (a VM's managed identity token, T1552.005)
 *   - cloud-az-identity-token-offhost    team, adv.   The web worker requests the VM's token; the identity then reads a
 *                                                     vault and an archive from a public address.
 *   - cloud-az-identity-vm-reach         solo, adv.   A person on a batch VM borrows its identity to read a vault.
 *
 * Data plane and control plane are separate logs. A secret read is a Key Vault resource log record (AuditEvent); the
 * Activity Log holds only what changed the vault itself.
 *
 * Effects only: operation names, callers, addresses and object names, never a secret's value, a token or a script.
 */
import type { TelemetryEvent, Severity } from "@/lib/sim/types";
import { entraSignIn } from "@/lib/sim/emitters/entra";
import { managedIdentitySignIn, servicePrincipalSignIn } from "@/lib/sim/emitters/entraWorkload";
import { keyVaultAudit, type KeyVaultOperation } from "@/lib/sim/emitters/azureKeyVault";
import { storageBlobLog, type StorageBlobLogOpts } from "@/lib/sim/emitters/azureStorage";
import { makeCtx } from "@/lib/logs/native/ctx";
import type { GeoLite } from "@/lib/sim/emitters/azureAi";
import { makeSha256 } from "@/lib/sim/iocs";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, DEV, OFFICE_EGRESS, SUB, azureOp, benign, netRow, proc, sameSeverityPerOperation, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";
import { changeFields, clock } from "../web-stories/entry";

const UA_PY = "python-requests/2.32.3";
const UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.3537.57";
const UA_NET_BLOBS = "azsdk-net-Storage.Blobs/12.22.2 (.NET 8.0.11; Microsoft Windows 10.0.20348)";
const UA_NET_SECRETS = "azsdk-net-Security.KeyVault.Secrets/4.7.0 (.NET 8.0.11; Microsoft Windows 10.0.20348)";
const UA_PSH = "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.22621.4391";
/** The authoring tenant: the native modules print the rendering company's. */
const TENANT = makeCtx(CX).tenant.azureTenantId;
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
  return servicePrincipalSignIn({ ...o, correlationId: guid(`spsignin:${o.id}`) });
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
    context({ id: "r7azkv00", ts: T(-2950), table: "change_request", number: "CHG0064120", state: "Implement", caller: it, severity: "informational",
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
    benign(azApp({ provider: "Microsoft.Web", type: "sites", name: "app-webshop-prod", group: vault.group, role: "Contributor", id: "r7azkv03b", ts: T(-1436), op: "MICROSOFT.WEB/SITES/RESTART/ACTION", by: deploy, ip: OFFICE_EGRESS, severity: "low",
      description: `Azure Activity: app-webshop-prod restarted by the application ${deploy.name} from the office egress.` }),
      "The last step of the nightly deployment: the pipeline restarts the web app it has just deployed, from the build agent's address."),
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

/** A StorageBlobLogs record of one storage account's blob service. */
function blobLog(acct: { name: string; group: string }) {
  return (o: Omit<StorageBlobLogOpts, "subscriptionId" | "group" | "account">): TelemetryEvent => storageBlobLog({ subscriptionId: SUB, group: acct.group, account: acct.name, ...o });
}
const storageId = (a: { name: string; group: string }) => `/subscriptions/${SUB}/resourceGroups/${a.group}/providers/Microsoft.Storage/storageAccounts/${a.name}`;
const BLOB_READ = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read";
const BLOB_WRITE = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write";
/** Built-in role definition ids (learn.microsoft.com azure/role-based-access-control/built-in-roles). */
const ROLE = {
  owner: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", contributor: "b24988ac-6180-42a0-ab88-20f7382dd24c", reader: "acdd72a7-3385-48ef-bd42-f606fba81ae7",
  userAccessAdmin: "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", rbacAdmin: "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
  blobDataReader: "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1", blobDataContributor: "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
};
const COLLECT = "Collection", DISCOVER = "Discovery";

// ══════════════════════════════════════════════════════════════════════════════
// 2a. Storage, team: a private container's ACL is written with the account key, then read with no credential
// ══════════════════════════════════════════════════════════════════════════════
function storageContainerPublic(): TelemetryEvent[] {
  const T = clock("2026-11-21T01:50:00Z");
  const it = "l.ferreira@nexacorp.com";
  const keyHolder = "203.0.113.123";
  const reader = "198.51.100.41";
  const acct = { name: "stportalfiles", group: "rg-portal-data" };
  const blob = blobLog(acct);
  const byKey = (id: string, min: number, operation: "ListContainers" | "ListBlobs" | "SetContainerACL", severity: Severity, description: string, mitre?: string, tactic?: string) => blob({
    id, ts: T(min), operation, container: operation === "ListContainers" ? undefined : "statements", callerIp: keyHolder, auth: "AccountKey", key: "key1", userAgent: UA_PY,
    responseBytes: operation === "SetContainerACL" ? 0 : 1_840, severity, mitre, tactic, description,
  });
  const anonGet = (id: string, min: number, name: string, size: number) => blob({
    id, ts: T(min), operation: "GetBlob", container: "statements", blob: name, callerIp: reader, auth: "Anonymous", userAgent: UA_PY, responseBytes: size, severity: "medium", mitre: "T1530", tactic: COLLECT,
    description: `Storage: GetBlob of statements/${name} on ${acct.name} from ${reader} with no authentication (AnonymousSuccess), ${size.toLocaleString("en-US")} bytes returned.`,
  });
  return withIncident([
    context({ id: "r7azst00", ts: T(-1500), table: "change_request", number: "CHG0064377", state: "Implement", caller: it, severity: "informational",
      shortDescription: `Publish the public-assets container of ${acct.name} for the new portal theme`, eventType: "policy_modification",
      description: `ServiceNow change CHG0064377 (Implement): the public-assets container of ${acct.name} published for the new portal theme.`,
      extra: changeFields({ requestedBy: it, group: "Service Desk", ci: acct.name, from: "2026-11-19T23:00:00Z", hours: 4, detail: `Set the access level of the container public-assets on ${acct.name} so the new portal theme's images and style sheets load for visitors. No other container changes.` }) }),
    benign(blob({ id: "r7azst01", ts: T(-1460), operation: "SetContainerACL", container: "public-assets", callerIp: OFFICE_EGRESS, auth: "AccountKey", key: "key1", userAgent: UA_EDGE, severity: "low",
      description: `Storage: SetContainerACL on the container public-assets of ${acct.name} from the office egress, authenticated with the account key key1.` }),
      "The approved change CHG0064377: the container the change names, from the office, in a browser, inside the change window."),
    benign(blob({ id: "r7azst02", ts: T(-30), operation: "GetBlob", container: "public-assets", blob: "img/hero-banner.jpg", callerIp: "192.0.2.30", auth: "Anonymous", userAgent: UA_EDGE, responseBytes: 284_112, severity: "informational",
      description: `Storage: GetBlob of public-assets/img/hero-banner.jpg on ${acct.name} from 192.0.2.30 with no authentication (AnonymousSuccess).` }),
      "A portal visitor's browser loading an image from the container that is published on purpose."),
    benign(blob({ id: "r7azst03", ts: T(-12), operation: "GetBlob", container: "public-assets", blob: "css/portal.css", callerIp: "192.0.2.31", auth: "Anonymous", userAgent: UA_EDGE, responseBytes: 41_208, severity: "informational",
      description: `Storage: GetBlob of public-assets/css/portal.css on ${acct.name} from 192.0.2.31 with no authentication (AnonymousSuccess).` }),
      "Another visitor loading the portal's style sheet from the public container."),
    byKey("r7azst04", 0, "ListContainers", "medium", `Storage: ListContainers on ${acct.name} from ${keyHolder}, authenticated with the account key key1, client python-requests.`, "T1619", DISCOVER),
    byKey("r7azst05", 0.4, "ListBlobs", "medium", `Storage: ListBlobs on the container statements of ${acct.name} from ${keyHolder}, authenticated with the account key key1.`, "T1619", DISCOVER),
    byKey("r7azst06", 2, "SetContainerACL", "high", `Storage: SetContainerACL on the container statements of ${acct.name} from ${keyHolder}, authenticated with the account key key1. The record does not state the access level that was set.`),
    blob({ id: "r7azst07", ts: T(9), operation: "ListBlobs", container: "statements", callerIp: reader, auth: "Anonymous", userAgent: UA_PY, responseBytes: 1_840, severity: "high", mitre: "T1619", tactic: DISCOVER,
      description: `Storage: ListBlobs on the container statements of ${acct.name} from ${reader} with no authentication (AnonymousSuccess).` }),
    anonGet("r7azst08", 9.5, "2026-10/index.csv", 96_412),
    anonGet("r7azst09", 10, "2026-10/statements-batch-01.zip", 18_442_880),
    anonGet("r7azst10", 11, "2026-10/statements-batch-02.zip", 17_906_112),
    dfc({ id: "r7azst11", ts: T(34), name: "Unusual unauthenticated access to a storage container", type: "Storage.Blob_AnonymousAccessAnomaly", sev: "Informational", intent: "InitialAccess",
      text: "This storage account was accessed without authentication, which is a change in the common access pattern. Read access to this container is usually authenticated.",
      entity: acct.name, resourceId: storageId(acct), group: acct.group, ip: reader, geo: FRA, extended: { Container: "statements", "Operations": "ListBlobs, GetBlob" },
      severity: "low", mitre: "T1530", tactic: COLLECT,
      description: `Defender for Cloud alert (Informational): Unusual unauthenticated access to a storage container, ${acct.name}, container statements, from ${reader}.` }),
  ], "inc:r7az:st-container-public");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2b. Storage, solo: an account SAS issued from a new address, then used from another
// ══════════════════════════════════════════════════════════════════════════════
function storageSasPull(): TelemetryEvent[] {
  const T = clock("2026-11-22T19:10:00Z");
  const u = "s.patel@nexacorp.com";
  const issuer = "203.0.113.127";
  const puller = "198.51.100.42";
  const auditor = "192.0.2.32";
  const acct = { name: "stauditevidence", group: "rg-audit-data" };
  const blob = blobLog(acct);
  const st = { provider: "Microsoft.Storage", type: "storageAccounts", name: acct.name, group: acct.group, role: "Storage Account Contributor" };
  const sasGet = (id: string, min: number, name: string, size: number, from: string, sasId: string, ua: string, severity: Severity, tagged: boolean) => blob({
    id, ts: T(min), operation: "GetBlob", container: "evidence-2026", blob: name, callerIp: from, auth: "SAS", key: "key1", sasId, userAgent: ua, responseBytes: size, severity,
    ...(tagged ? { mitre: "T1530", tactic: COLLECT } : {}),
    description: `Storage: GetBlob of evidence-2026/${name} on ${acct.name} from ${from}, authenticated with a shared access signature (SASSuccess), ${size.toLocaleString("en-US")} bytes returned.`,
  });
  return withIncident([
    context({ id: "r7azss00", ts: T(-4400), table: "change_request", number: "CHG0064291", state: "Implement", caller: u, severity: "informational",
      shortDescription: `Read-only download link on ${acct.name} for the external auditor`, eventType: "policy_modification",
      description: `ServiceNow change CHG0064291 (Implement): a read-only download link on ${acct.name} for the external auditor.`,
      extra: changeFields({ requestedBy: u, group: "Risk and Compliance", ci: acct.name, from: "2026-11-19T16:00:00Z", hours: 6, detail: `Issue a read-only shared access signature on the container evidence-2026 of ${acct.name} for the external auditor, valid for the audit fortnight, restricted to the auditor's address.` }) }),
    benign(az({ ...st, id: "r7azss01", ts: T(-4380), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTSERVICESAS/ACTION", caller: u, ip: OFFICE_EGRESS, severity: "low",
      description: `Azure Activity: listServiceSas on storage account ${acct.name} by ${u} from the office egress.` }),
      "The approved change CHG0064291: the risk analyst issues the auditor's download link from the office, inside the change window."),
    benign(sasGet("r7azss02", -1300, "controls/access-review-q3.xlsx", 318_440, auditor, "auditor", UA_EDGE, "informational", false),
      "The external auditor's download with the link issued under CHG0064291: the auditor's address, a browser, one file."),
    benign(sasGet("r7azss03", -1296, "controls/change-sample-q3.xlsx", 204_872, auditor, "auditor", UA_EDGE, "informational", false),
      "The same auditor session, the same link, the next file of the sample."),
    entraSignIn({
      companyId: CX, id: "r7azss04", ts: T(0), user: u, srcIp: issuer, geo: { country: AMS.country, city: AMS.city, latitude: AMS.lat, longitude: AMS.lon, countryCode: AMS.iso }, app: "Azure Portal", resource: "Windows Azure Service Management API", isInteractive: true, mfa: true,
      userAgent: UA_EDGE, os: "Windows 10", browser: "Edge 141.0.0", riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], severity: "medium", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID sign-in for ${u} to the Azure Portal from ${issuer}, MFA satisfied, risk medium (unfamiliarFeatures).`,
    }),
    az({ ...st, id: "r7azss05", ts: T(4), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION", caller: u, ip: issuer, geo: AMS, asOrg: "hosting provider", severity: "high",
      description: `Azure Activity: listAccountSas on storage account ${acct.name} by ${u} from ${issuer}: a shared access signature for the whole account, where the approved link was for one container.` }),
    blob({ id: "r7azss06", ts: T(11), operation: "ListBlobs", container: "evidence-2026", callerIp: puller, auth: "SAS", key: "key1", sasId: "account", userAgent: UA_PY, responseBytes: 6_220, severity: "medium", mitre: "T1619", tactic: DISCOVER,
      description: `Storage: ListBlobs on the container evidence-2026 of ${acct.name} from ${puller}, authenticated with a shared access signature, client python-requests.` }),
    sasGet("r7azss07", 11.5, "controls/access-review-q3.xlsx", 318_440, puller, "account", UA_PY, "high", true),
    sasGet("r7azss08", 12, "incidents/incident-register-2026.xlsx", 1_204_880, puller, "account", UA_PY, "high", true),
    sasGet("r7azss09", 12.6, "pentest/external-test-report-2026.pdf", 4_812_208, puller, "account", UA_PY, "high", true),
    sasGet("r7azss10", 13.4, "pentest/open-findings.xlsx", 96_120, puller, "account", UA_PY, "high", true),
    sentinel({
      id: "r7azss11", ts: T(21), user: u, srcIp: puller, severity: "medium", eventType: "cloud_api_call", mitre: "T1530", tactic: COLLECT,
      alertName: "Account SAS issued from a new address and used from another",
      detail: "A listAccountSas by a user from an address new for that user, followed within an hour by SAS-authenticated reads on the same storage account from a second address.",
      extendedProperties: { Caller: u, IssuedFrom: issuer, UsedFrom: puller, StorageAccount: acct.name, BlobsRead: "4" },
      description: `Microsoft Sentinel: ${u} issued an account SAS on ${acct.name} from ${issuer}, and 4 blobs were then read with a SAS from ${puller}.`,
    }),
  ], "inc:r7az:st-sas-pull");
}

/** A change record that is context for the rows around it, not a step of the attack. */
const context = (o: Parameters<typeof ticket>[0]): TelemetryEvent => ({ ...ticket(o), is_baseline: true });

/** A role assignment write. `group` undefined: the assignment is at subscription scope. */
function roleAssignment(o: {
  id: string; ts: string; ip: string; caller?: string; by?: App; group?: string; principalId: string; principalType: "User" | "ServicePrincipal"; roleId: string; evidenceRole: string;
  severity: Severity; description: string; geo?: GeoLite; assignmentId?: string;
}): TelemetryEvent {
  const assignmentId = o.assignmentId ?? guid(`ra:${o.id}`);
  const scope = o.group ? `/subscriptions/{subscriptionId}/resourceGroups/${o.group}` : "/subscriptions/{subscriptionId}";
  const common = {
    id: o.id, ts: o.ts, op: "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", ip: o.ip, provider: "Microsoft.Authorization", type: "roleAssignments", name: assignmentId, group: o.group ?? "subscription",
    role: o.evidenceRole, severity: o.severity, description: o.description, mitre: "T1098.003", tactic: "Privilege Escalation", geo: o.geo, asOrg: o.geo ? "hosting provider" : undefined,
    body: { Id: assignmentId, Properties: { PrincipalId: o.principalId, PrincipalType: o.principalType, RoleDefinitionId: `/providers/Microsoft.Authorization/roleDefinitions/${o.roleId}`, Scope: scope } },
  };
  const e = o.by ? azApp({ ...common, by: o.by }) : az({ ...common, caller: o.caller! });
  if (o.group) return e;
  // At subscription scope the assignment has no resource group in its id.
  const rid = `/SUBSCRIPTIONS/${SUB.toUpperCase()}/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/${assignmentId.toUpperCase()}`;
  const { "azure.resource.group": _group, ...raw } = e.raw ?? {};
  return { ...e, raw: { ...raw, "azure.resource.id": rid, "azure.activitylogs.identity.authorization.scope": `/subscriptions/${SUB}` } };
}

// ══════════════════════════════════════════════════════════════════════════════
// 3a. RBAC, team: the change says Reader on one resource group; the assignment is Owner on the subscription
// ══════════════════════════════════════════════════════════════════════════════
function rbacWiderThanTicket(): TelemetryEvent[] {
  const T = clock("2026-11-24T13:20:00Z");
  const it = "l.ferreira@nexacorp.com";
  const atk = "203.0.113.128";
  const vendor = app("ext-uptime-monitor");
  const earlier = app("ext-backup-reporter");
  const backup = app("sp-backup-jobs");
  const vendorKey = guid("key:ext-uptime-monitor");
  const unknown = guid("principal:unrecognised");
  const st = { provider: "Microsoft.Storage", type: "storageAccounts", name: "stclaimsdocs", group: "rg-claims-data", role: "Owner" };
  return withIncident([
    benign(roleAssignment({ id: "r7azrb01", ts: T(-1470), ip: OFFICE_EGRESS, caller: it, group: "rg-portal-web", principalId: earlier.objectId, principalType: "ServicePrincipal", roleId: ROLE.reader, evidenceRole: "User Access Administrator", severity: "medium",
      description: `Azure Activity: role assignment written on rg-portal-web by ${it} from the office egress, role definition ${ROLE.reader} for the application ${earlier.name}.` }),
      "The previous vendor onboarding, done the day before from the office: the Reader role definition, one resource group, the scope its request named."),
    benign(spSignIn({ id: "r7azrb01a", ts: T(-641), by: backup, ip: OFFICE_EGRESS, resource: "Windows Azure Service Management API", resourceId: TENANT_APP, keyId: guid("key:sp-backup-jobs"), severity: "informational",
      description: `Entra ID service principal sign-in of ${backup.name} to the Azure management API from the office egress, client secret ${guid("key:sp-backup-jobs").slice(0, 8)}.` }),
      "The nightly backup job signing in before it reads the account key: its own application and client secret, the backup server behind the office egress, the same hour every night."),
    benign(azApp({ ...st, role: "Contributor", id: "r7azrb01b", ts: T(-640), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", by: backup, ip: OFFICE_EGRESS, severity: "low", mitre: "T1552", tactic: CRED,
      description: `Azure Activity: listKeys on storage account ${st.name} in ${st.group} by the application ${backup.name} from the office egress.` }),
      "The nightly backup job reads the account key before it copies the claims documents: its own application, the backup server behind the office egress, the same account every night."),
    context({ id: "r7azrb02", ts: T(-200), table: "change_request", number: "CHG0064518", state: "Scheduled", caller: it, severity: "informational",
      shortDescription: `Reader on rg-claims-app for the vendor application ${vendor.name}`, eventType: "policy_modification",
      description: `ServiceNow change CHG0064518 (Scheduled): Reader on rg-claims-app for the vendor application ${vendor.name}.`,
      extra: changeFields({ requestedBy: it, group: "Service Desk", ci: "rg-claims-app", from: "2026-11-24T12:00:00Z", hours: 6, detail: `Assign the built-in role Reader on the resource group rg-claims-app to the vendor application ${vendor.name}. Read-only, one resource group.` }) }),
    entraSignIn({
      companyId: CX, id: "r7azrb03", ts: T(0), user: it, srcIp: atk, app: "Azure Portal", resource: "Windows Azure Service Management API", isInteractive: true, mfa: true,
      userAgent: UA_EDGE, os: "Windows 10", browser: "Edge 141.0.0", riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], severity: "low", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID sign-in for ${it} to the Azure Portal from ${atk}, MFA satisfied, risk medium (unfamiliarFeatures).`,
    }),
    roleAssignment({ id: "r7azrb04", ts: T(6), ip: atk, caller: it, principalId: vendor.objectId, principalType: "ServicePrincipal", roleId: ROLE.owner, evidenceRole: "User Access Administrator", severity: "high", geo: AMS,
      description: `Azure Activity: role assignment written at subscription scope by ${it} from ${atk}, role definition ${ROLE.owner} for the application ${vendor.name}. Change CHG0064518 names the role Reader and the scope rg-claims-app.` }),
    spSignIn({ id: "r7azrb05", ts: T(13), by: vendor, ip: atk, resource: "Windows Azure Service Management API", resourceId: TENANT_APP, keyId: vendorKey, severity: "high", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `Entra ID service principal sign-in of ${vendor.name} to the Azure management API from ${atk}, the address the role assignment was written from.` }),
    azApp({ ...st, id: "r7azrb06", ts: T(15), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", by: vendor, ip: atk, geo: AMS, asOrg: "hosting provider", severity: "high", mitre: "T1552", tactic: CRED,
      description: `Azure Activity: listKeys on storage account ${st.name} in ${st.group} by the application ${vendor.name} from ${atk}. Reader does not allow listKeys, and the change names another resource group.` }),
    azApp({ ...st, name: "stclaimsintake", id: "r7azrb06b", ts: T(16), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", by: vendor, ip: atk, geo: AMS, asOrg: "hosting provider", severity: "high", mitre: "T1552", tactic: CRED,
      description: `Azure Activity: listKeys on storage account stclaimsintake in ${st.group} by the application ${vendor.name} from ${atk}.` }),
    azApp({ ...st, name: "sthrdocuments", group: "rg-hr-data", id: "r7azrb06c", ts: T(16.5), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", by: vendor, ip: atk, geo: AMS, asOrg: "hosting provider", severity: "high", mitre: "T1552", tactic: CRED,
      description: `Azure Activity: listKeys on storage account sthrdocuments in rg-hr-data by the application ${vendor.name} from ${atk}.` }),
    azApp({ ...st, name: "stfinanceledger", group: "rg-finance-data", id: "r7azrb06d", ts: T(17), op: "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", by: vendor, ip: atk, geo: AMS, asOrg: "hosting provider", severity: "high", mitre: "T1552", tactic: CRED,
      description: `Azure Activity: listKeys on storage account stfinanceledger in rg-finance-data by the application ${vendor.name} from ${atk}.` }),
    roleAssignment({ id: "r7azrb07", ts: T(19), ip: atk, by: vendor, principalId: unknown, principalType: "ServicePrincipal", roleId: ROLE.userAccessAdmin, evidenceRole: "Owner", severity: "critical", geo: AMS,
      description: `Azure Activity: role assignment written at subscription scope by the application ${vendor.name} from ${atk}, role definition ${ROLE.userAccessAdmin} for the principal ${unknown}.` }),
    sentinel({
      id: "r7azrb08", ts: T(24), user: it, srcIp: atk, severity: "high", eventType: "cloud_api_call", mitre: "T1098.003", tactic: "Privilege Escalation",
      alertName: "Owner assigned at subscription scope to an application",
      detail: "A roleAssignments/write whose request body carries the Owner role definition and a subscription scope, with a service principal as the assignee.",
      extendedProperties: { Caller: it, CallerIp: atk, PrincipalId: vendor.objectId, RoleDefinitionId: ROLE.owner, Scope: "subscription" },
      description: `Microsoft Sentinel: ${it} assigned Owner on the subscription to the application ${vendor.name} from ${atk}.`,
    }),
  ], "inc:r7az:rbac-wider");
}

// ══════════════════════════════════════════════════════════════════════════════
// 3b. RBAC, solo: an application is given the right to assign roles, and assigns itself a data role
// ══════════════════════════════════════════════════════════════════════════════
function rbacAccessAdmin(): TelemetryEvent[] {
  const T = clock("2026-11-25T22:05:00Z");
  const lead = "t.harris@nexacorp.com";
  const atk = "198.51.100.45";
  const appIp = "203.0.113.130";
  const build = app("sp-build-agents");
  const inv = app("ops-inventory-sync");
  const invKey = guid("key:ops-inventory-sync");
  const selfGrant = guid("ra:self-grant");
  const acct = { name: "stdatalakecurated", group: "rg-data-platform" };
  const blob = blobLog(acct);
  const requester = { objectId: inv.objectId, appId: inv.appId, tenantId: TENANT, principalType: "ServicePrincipal" as const };
  const grant = { action: BLOB_READ, roleDefinitionId: ROLE.blobDataReader, roleAssignmentId: selfGrant };
  const read = (id: string, min: number, name: string, size: number) => blob({
    id, ts: T(min), operation: "GetBlob", container: "curated", blob: name, callerIp: appIp, auth: "OAuth", requester, grant, userAgent: UA_PY, responseBytes: size, severity: "high", mitre: "T1530", tactic: COLLECT,
    description: `Storage: GetBlob of curated/${name} on ${acct.name} by the application ${inv.name} from ${appIp} with an Entra token, allowed by role assignment ${selfGrant.slice(0, 8)}.`,
  });
  return withIncident([
    context({ id: "r7azra00", ts: T(-2000), table: "change_request", number: "CHG0064610", state: "Implement", caller: lead, severity: "informational",
      shortDescription: `Contributor on rg-dev-sandbox for the build application ${build.name}`, eventType: "policy_modification",
      description: `ServiceNow change CHG0064610 (Implement): Contributor on rg-dev-sandbox for the build application ${build.name}.`,
      extra: changeFields({ requestedBy: lead, group: "Platform Engineering", ci: "rg-dev-sandbox", from: "2026-11-24T12:00:00Z", hours: 4, detail: `Assign the built-in role Contributor on the resource group rg-dev-sandbox to the build application ${build.name}, so the new build agents can deploy test environments.` }) }),
    benign(roleAssignment({ id: "r7azra01", ts: T(-1960), ip: OFFICE_EGRESS, caller: lead, group: "rg-dev-sandbox", principalId: build.objectId, principalType: "ServicePrincipal", roleId: ROLE.contributor, evidenceRole: "Owner", severity: "medium",
      description: `Azure Activity: role assignment written on rg-dev-sandbox by ${lead} from the office egress, role definition ${ROLE.contributor} (Contributor) for the application ${build.name}.` }),
      "The approved change CHG0064610, implemented as written: the build application, the sandbox resource group, from the office."),
    entraSignIn({
      companyId: CX, id: "r7azra02", ts: T(0), user: lead, srcIp: atk, app: "Microsoft Azure CLI", appId: AZ_CLI_APP, resource: "Windows Azure Service Management API", isInteractive: false, mfa: true,
      userAgent: UA_AZCLI, riskLevel: "high", riskEventTypes: ["anomalousToken"], severity: "high", mitre: "T1078.004", tactic: "Initial Access",
      description: `Entra ID non-interactive sign-in for ${lead} to Microsoft Azure CLI from ${atk}, risk high (anomalousToken).`,
    }),
    roleAssignment({ id: "r7azra03", ts: T(3), ip: atk, caller: lead, group: acct.group, principalId: inv.objectId, principalType: "ServicePrincipal", roleId: ROLE.rbacAdmin, evidenceRole: "Owner", severity: "high", geo: FRA,
      description: `Azure Activity: role assignment written on ${acct.group} by ${lead} from ${atk}, role definition ${ROLE.rbacAdmin} (Role Based Access Control Administrator) for the application ${inv.name}.` }),
    spSignIn({ id: "r7azra04", ts: T(18), by: inv, ip: appIp, resource: "Windows Azure Service Management API", resourceId: TENANT_APP, keyId: invKey, severity: "medium", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `Entra ID service principal sign-in of ${inv.name} to the Azure management API from ${appIp}.` }),
    roleAssignment({ id: "r7azra05", ts: T(19), ip: appIp, by: inv, group: acct.group, principalId: inv.objectId, principalType: "ServicePrincipal", roleId: ROLE.blobDataReader, evidenceRole: "Role Based Access Control Administrator", severity: "critical", geo: AMS, assignmentId: selfGrant,
      description: `Azure Activity: role assignment ${selfGrant.slice(0, 8)} written on ${acct.group} by the application ${inv.name} from ${appIp}, role definition ${ROLE.blobDataReader} (Storage Blob Data Reader) for the application ${inv.name} itself.` }),
    spSignIn({ id: "r7azra06", ts: T(24), by: inv, ip: appIp, resource: "Azure Storage", keyId: invKey, severity: "medium", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `Entra ID service principal sign-in of ${inv.name} to Azure Storage from ${appIp}.` }),
    blob({ id: "r7azra07", ts: T(24.5), operation: "ListBlobs", container: "curated", callerIp: appIp, auth: "OAuth", requester, grant, userAgent: UA_PY, responseBytes: 9_412, severity: "medium", mitre: "T1619", tactic: DISCOVER,
      description: `Storage: ListBlobs on the container curated of ${acct.name} by the application ${inv.name} from ${appIp} with an Entra token.` }),
    read("r7azra08", 25, "customers/customer-master-2026-11.parquet", 88_412_160),
    read("r7azra09", 27, "billing/invoices-2026-10.parquet", 142_880_256),
    read("r7azra10", 30, "billing/payment-methods-tokenised.parquet", 31_204_352),
    sentinel({
      id: "r7azra11", ts: T(36), srcIp: appIp, entity: inv.name, severity: "high", eventType: "cloud_api_call", mitre: "T1098.003", tactic: "Privilege Escalation",
      alertName: "Principal assigned a role to itself",
      detail: "A roleAssignments/write whose caller's object id equals the PrincipalId in the request body.",
      extendedProperties: { Application: inv.name, PrincipalId: inv.objectId, RoleDefinitionId: ROLE.blobDataReader, Scope: acct.group, CallerIp: appIp },
      description: `Microsoft Sentinel: the application ${inv.name} assigned Storage Blob Data Reader on ${acct.group} to itself from ${appIp}.`,
    }),
  ], "inc:r7az:rbac-access-admin");
}

/** A VM and its system-assigned managed identity: the service principal carries the VM's name. */
interface Vm { host: string; ip: string; user: string; group: string; mi: App }
const vmOf = (host: string, ip: string, user: string, group: string): Vm => ({ host, ip, user, group, mi: { name: host, objectId: guid(`mi:${host}`), appId: guid(`miapp:${host}`) } });
const vmId = (v: Vm) => `/subscriptions/${SUB}/resourceGroups/${v.group}/providers/Microsoft.Compute/virtualMachines/${v.host}`;
const IMDS = "169.254.169.254";
/** The token request to the instance metadata endpoint; the resource is a query value, so it is URL-encoded. */
const imdsUrl = (resource: string) => `http://${IMDS}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(resource)}`;

/** A managed identity sign-in (Entra ManagedIdentitySignInLogs). Microsoft records no address for these. */
function miSignIn(o: { id: string; ts: string; vm: Vm; resource: string; severity: Severity; description: string; mitre?: string; tactic?: string }): TelemetryEvent {
  const correlation = guid(`misignin:${o.id}`);
  return managedIdentitySignIn({
    id: o.id, ts: o.ts, identity: o.vm.mi, correlationId: correlation, associatedResourceId: vmId(o.vm), resource: o.resource,
    severity: o.severity, mitre: o.mitre, tactic: o.tactic, description: `${o.description} Correlation id ${correlation}.`,
  });
}

// ══════════════════════════════════════════════════════════════════════════════
// 4a. Managed identity, team: a VM's identity token is requested by the web worker and used from a public address
// ══════════════════════════════════════════════════════════════════════════════
function identityTokenOffHost(): TelemetryEvent[] {
  const T = clock("2026-11-26T03:40:00Z");
  const atk = "203.0.113.131";
  const vm = vmOf("app-claims-vm01", "10.10.40.51", "NT AUTHORITY\\NETWORK SERVICE", "rg-claims-prod");
  const vault = { name: "kv-claims-shared", group: "rg-claims-prod" };
  const templates = { name: "stclaimstemplates", group: "rg-claims-prod" };
  const archive = { name: "stclaimsarchive", group: "rg-claims-archive" };
  const kv = vaultLog(vault);
  const requester = { objectId: vm.mi.objectId, appId: vm.mi.appId, tenantId: TENANT, principalType: "ServicePrincipal" as const };
  const grantOn = (a: { name: string }) => ({ action: BLOB_READ, roleDefinitionId: ROLE.blobDataReader, roleAssignmentId: guid(`ra:mi:${a.name}`) });
  const curl = (id: string, min: number, pid: number, resource: string) => [
    proc(vm, { id, ts: T(min), pid, processName: "curl.exe", processPath: "C:\\Windows\\System32\\curl.exe", parentName: "w3wp.exe", parentPid: 5128,
      cmdline: `curl.exe -s -H Metadata:true "${imdsUrl(resource)}"`, runAsUser: vm.user, integrity: "high", severity: "high", mitre: "T1552.005", tactic: CRED,
      description: `On ${vm.host}, the IIS worker process w3wp.exe started curl.exe with a request to the instance metadata endpoint for a managed identity token, resource ${resource}.` }),
    netRow(vm, { id: `${id}n`, ts: T(min + 0.02), remoteIp: IMDS, remotePort: 80, application: "http", processName: "curl.exe", processPath: "C:\\Windows\\System32\\curl.exe", pid, parentName: "w3wp.exe", parentPid: 5128,
      bytesOut: 212, bytesIn: 2_240, severity: "medium", mitre: "T1552.005", tactic: CRED,
      description: `curl.exe (process ${pid}) on ${vm.host} connected to ${IMDS} port 80, the instance metadata endpoint.` }),
  ];
  const get = (id: string, min: number, name: string) => kv({ id, ts: T(min), op: "SecretGet", object: name, ip: atk, by: vm.mi, clientInfo: UA_PY, severity: "high", mitre: "T1555.006", tactic: CRED,
    description: `Key Vault: SecretGet of ${name} in ${vault.name} by the managed identity of ${vm.host} from ${atk}, client python-requests.` });
  const pull = (id: string, min: number, name: string, size: number) => blobLog(archive)({ id, ts: T(min), operation: "GetBlob", container: "closed-claims", blob: name, callerIp: atk, auth: "OAuth", requester, grant: grantOn(archive),
    userAgent: UA_PY, responseBytes: size, severity: "high", mitre: "T1530", tactic: COLLECT,
    description: `Storage: GetBlob of closed-claims/${name} on ${archive.name} by the managed identity of ${vm.host} from ${atk} with an Entra token, ${size.toLocaleString("en-US")} bytes returned.` });
  return withIncident([
    benign(miSignIn({ id: "r7azmi01", ts: T(-1440), vm, resource: "Azure Storage", severity: "informational",
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Storage. The record carries no address.` }),
      "The claims application asks for a storage token every night to load its document templates."),
    benign(blobLog(templates)({ id: "r7azmi02", ts: T(-1439.6), operation: "GetBlob", container: "templates", blob: "letters/decision-letter-v7.docx", callerIp: vm.ip, auth: "OAuth", requester, grant: grantOn(templates),
      userAgent: UA_NET_BLOBS, responseBytes: 184_320, severity: "low", mitre: "T1530", tactic: COLLECT,
      description: `Storage: GetBlob of templates/letters/decision-letter-v7.docx on ${templates.name} by the managed identity of ${vm.host} from the VM's own address with an Entra token.` }),
      "The application's nightly template load: its own storage account, its own container, from the VM's private address."),
    benign(miSignIn({ id: "r7azmi02a", ts: T(-1439.4), vm, resource: "Azure Key Vault", severity: "informational",
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Key Vault. The record carries no address.` }),
      "The claims application asks for a vault token when it starts its nightly run, to read its database connection string."),
    benign(kv({ id: "r7azmi02b", ts: T(-1439.2), op: "SecretGet", object: "claims-db-connection", ip: vm.ip, by: vm.mi, clientInfo: UA_NET_SECRETS, severity: "low", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretGet of claims-db-connection in ${vault.name} by the managed identity of ${vm.host} from the VM's own address, client Azure SDK for .NET.` }),
      "The application reading the one secret it needs, by name, from the VM's private address with the Azure SDK it is built on. It never lists the vault."),
    benign(netRow(vm, { id: "r7azmi00", ts: T(-58), remoteIp: IMDS, remotePort: 80, application: "http", processName: "w3wp.exe", processPath: "C:\\Windows\\System32\\inetsrv\\w3wp.exe", pid: 5128, parentName: "svchost.exe", parentPid: 1120,
      bytesOut: 196, bytesIn: 2_240, severity: "informational",
      description: `w3wp.exe (process 5128) on ${vm.host} connected to ${IMDS} port 80, the instance metadata endpoint.` }),
      "The claims application's own token request: the Azure SDK inside the IIS worker process asks the instance metadata endpoint itself whenever its cached token runs out. No other program is started for it."),
    benign(miSignIn({ id: "r7azmi00s", ts: T(-57.95), vm, resource: "Azure Storage", severity: "informational",
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Storage. The record carries no address.` }),
      "The sign-in that the worker process's own token request produces: the application renewing its storage token."),
    ...curl("r7azmi03", 0, 7412, "https://vault.azure.net"),
    miSignIn({ id: "r7azmi05", ts: T(0.05), vm, resource: "Azure Key Vault", severity: "medium", mitre: "T1552.005", tactic: CRED,
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Key Vault. The record carries no address.` }),
    kv({ id: "r7azmi06", ts: T(3), op: "SecretList", ip: atk, by: vm.mi, clientInfo: UA_PY, severity: "high", mitre: "T1555.006", tactic: CRED,
      description: `Key Vault: SecretList on ${vault.name} by the managed identity of ${vm.host} from ${atk}, client python-requests.` }),
    get("r7azmi07", 3.2, "claims-db-connection"),
    get("r7azmi08", 3.4, "docusign-integration-key"),
    get("r7azmi09", 3.6, "archive-encryption-passphrase"),
    ...curl("r7azmi10", 6, 7588, "https://storage.azure.com/"),
    miSignIn({ id: "r7azmi12", ts: T(6.05), vm, resource: "Azure Storage", severity: "low", mitre: "T1552.005", tactic: CRED,
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Storage. The record carries no address.` }),
    blobLog(archive)({ id: "r7azmi13", ts: T(9), operation: "ListContainers", callerIp: atk, auth: "OAuth", requester, grant: grantOn(archive), userAgent: UA_PY, responseBytes: 2_412, severity: "medium", mitre: "T1619", tactic: DISCOVER,
      description: `Storage: ListContainers on ${archive.name} by the managed identity of ${vm.host} from ${atk} with an Entra token.` }),
    blobLog(archive)({ id: "r7azmi14", ts: T(9.3), operation: "ListBlobs", container: "closed-claims", callerIp: atk, auth: "OAuth", requester, grant: grantOn(archive), userAgent: UA_PY, responseBytes: 14_880, severity: "medium", mitre: "T1619", tactic: DISCOVER,
      description: `Storage: ListBlobs on the container closed-claims of ${archive.name} by the managed identity of ${vm.host} from ${atk}.` }),
    pull("r7azmi15", 10, "2025/closed-claims-2025-q4.zip", 412_880_128),
    pull("r7azmi16", 14, "2025/medical-attachments-2025-q4.zip", 1_204_224_512),
    sentinel({
      id: "r7azmi17", ts: T(22), srcIp: atk, entity: vm.host, host: vm.host, severity: "high", eventType: "cloud_api_call", mitre: "T1552.005", tactic: CRED,
      alertName: "Managed identity of a VM used on Key Vault and Storage from a public address",
      detail: "Key Vault and Storage requests carrying a VM managed identity's object id from a public address, while the same identity's requests otherwise come from the VM's private address.",
      extendedProperties: { VirtualMachine: vm.host, IdentityObjectId: vm.mi.objectId, PublicCallerIp: atk, Vault: vault.name, StorageAccount: archive.name },
      description: `Microsoft Sentinel: the managed identity of ${vm.host} read ${vault.name} and ${archive.name} from ${atk}.`,
    }),
  ], "inc:r7az:mi-offhost");
}

// ══════════════════════════════════════════════════════════════════════════════
// 4b. Managed identity, solo: a person on a batch VM borrows its identity to read a vault
// ══════════════════════════════════════════════════════════════════════════════
function identityVmReach(): TelemetryEvent[] {
  const T = clock("2026-11-27T16:30:00Z");
  const vm = vmOf("app-batch-vm02", "10.10.40.62", DEV.bare, "rg-batch-prod");
  const vault = { name: "kv-batch-integrations", group: "rg-batch-prod" };
  const backups = { name: "stbatchbackups", group: "rg-batch-prod" };
  const kv = vaultLog(vault);
  const requester = { objectId: vm.mi.objectId, appId: vm.mi.appId, tenantId: TENANT, principalType: "ServicePrincipal" as const };
  const PSH = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  const get = (id: string, min: number, name: string) => kv({ id, ts: T(min), op: "SecretGet", object: name, ip: vm.ip, by: vm.mi, clientInfo: UA_PSH, severity: "high", mitre: "T1555.006", tactic: CRED,
    description: `Key Vault: SecretGet of ${name} in ${vault.name} by the managed identity of ${vm.host} from the VM's own address, client Windows PowerShell.` });
  return withIncident([
    benign(miSignIn({ id: "r7azmv01", ts: T(-870), vm, resource: "Azure Storage", severity: "informational",
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Storage. The record carries no address.` }),
      "The nightly backup job asks for a storage token before it uploads."),
    benign(blobLog(backups)({ id: "r7azmv02", ts: T(-869), operation: "PutBlob", container: "nightly", blob: "batch-db-2026-11-27.bak", callerIp: vm.ip, auth: "OAuth", requester,
      grant: { action: BLOB_WRITE, roleDefinitionId: ROLE.blobDataContributor, roleAssignmentId: guid("ra:mi:backups") }, userAgent: UA_NET_BLOBS,
      requestBytes: 2_412_880_896, severity: "low",
      description: `Storage: PutBlob of nightly/batch-db-2026-11-27.bak on ${backups.name} by the managed identity of ${vm.host} from the VM's own address.` }),
      "The identity's whole job: the nightly database backup, written to its one container from the VM."),
    proc(vm, { id: "r7azmv03", ts: T(0), pid: 6120, processName: "powershell.exe", processPath: PSH, parentName: "explorer.exe", parentPid: 3344,
      cmdline: `powershell.exe -NoProfile -Command "Invoke-RestMethod -Headers @{Metadata='true'} -Uri '${imdsUrl("https://vault.azure.net")}'"`, runAsUser: vm.user, integrity: "medium", severity: "high", mitre: "T1552.005", tactic: CRED,
      description: `On ${vm.host}, ${DEV.bare}'s interactive session started PowerShell with a request to the instance metadata endpoint for a managed identity token, resource https://vault.azure.net.` }),
    netRow(vm, { id: "r7azmv04", ts: T(0.03), remoteIp: IMDS, remotePort: 80, application: "http", processName: "powershell.exe", processPath: PSH, pid: 6120, parentName: "explorer.exe", parentPid: 3344,
      bytesOut: 248, bytesIn: 2_240, severity: "medium", mitre: "T1552.005", tactic: CRED,
      description: `powershell.exe on ${vm.host}, started by ${DEV.bare}, connected to ${IMDS} port 80, the instance metadata endpoint.` }),
    miSignIn({ id: "r7azmv05", ts: T(0.06), vm, resource: "Azure Key Vault", severity: "medium", mitre: "T1552.005", tactic: CRED,
      description: `Entra ID managed identity sign-in of ${vm.host} to Azure Key Vault. The record carries no address.` }),
    get("r7azmv06", 1, "erp-service-account-password"),
    get("r7azmv07", 1.5, "payments-sftp-private-key"),
    get("r7azmv08", 2.2, "hr-export-api-token"),
    sentinel({
      id: "r7azmv09", ts: T(14), entity: vm.host, host: vm.host, severity: "medium", eventType: "cloud_api_call", mitre: "T1555.006", tactic: CRED,
      alertName: "Managed identity read Key Vault secrets for the first time",
      detail: "SecretGet operations by a managed identity that has no Key Vault operations in the last 30 days.",
      extendedProperties: { VirtualMachine: vm.host, IdentityObjectId: vm.mi.objectId, Vault: vault.name, SecretsRead: "3" },
      description: `Microsoft Sentinel: the managed identity of ${vm.host} read 3 secrets of ${vault.name}; it has no earlier Key Vault activity.`,
    }),
  ], "inc:r7az:mi-vm-reach");
}

const AZ = ["nexacorp", "medcore"];
export const CLOUD_ROUND7_AZURE: AiStoryDef[] = ([
  { id: "cloud-az-keyvault-policy-sweep", title: "Deployment Application Writes a Key Vault Access Policy at Night, Then Lists and Reads Every Secret",
    complexity: "core", family: "cloud-azure-keyvault-secrets", mode: "team", companies: AZ, officeEgress: OFFICE_EGRESS, events: keyVaultPolicySweep() },
  { id: "cloud-az-keyvault-user-backup", title: "Finance Analyst's Evening Session from a New Address Reads Four Key Vault Secrets",
    complexity: "core", family: "cloud-azure-keyvault-secrets", mode: "solo", companies: AZ, officeEgress: OFFICE_EGRESS, events: keyVaultUserRead() },
  { id: "cloud-az-storage-container-public", title: "Private Container's Access Level Written with the Account Key, Then Listed and Downloaded with No Authentication",
    complexity: "foundation", family: "cloud-azure-storage-exposure", mode: "team", companies: AZ, officeEgress: OFFICE_EGRESS, events: storageContainerPublic() },
  { id: "cloud-az-storage-sas-pull", title: "Account SAS Issued from a New Address, Then Audit Evidence Read with a Shared Access Signature from Another",
    complexity: "core", family: "cloud-azure-storage-exposure", mode: "solo", companies: AZ, officeEgress: OFFICE_EGRESS, events: storageSasPull() },
  { id: "cloud-az-rbac-wider-than-ticket", title: "Role Assignment for a Vendor Application Under an Open Change, Written from a New Address at Subscription Scope",
    complexity: "foundation", family: "cloud-azure-rbac-grant", mode: "team", companies: AZ, officeEgress: OFFICE_EGRESS, events: rbacWiderThanTicket() },
  { id: "cloud-az-rbac-access-admin", title: "Application Given the Right to Assign Roles, Then Assigns Itself a Storage Data Role and Reads the Data Lake",
    complexity: "core", family: "cloud-azure-rbac-grant", mode: "solo", companies: AZ, officeEgress: OFFICE_EGRESS, events: rbacAccessAdmin() },
  { id: "cloud-az-identity-token-offhost", title: "Web Worker Process Requests the VM's Managed Identity Token, Then the Identity Reads a Vault and an Archive from a Public Address",
    complexity: "advanced", family: "cloud-azure-managed-identity-host", mode: "team", companies: AZ, ownServers: true, events: identityTokenOffHost() },
  { id: "cloud-az-identity-vm-reach", title: "Interactive Session on a Batch VM Requests Its Managed Identity Token and Reads Three Key Vault Secrets",
    complexity: "advanced", family: "cloud-azure-managed-identity-host", mode: "solo", companies: AZ, ownServers: true, events: identityVmReach() },
] as AiStoryDef[]).map(s => ({ ...s, events: sameSeverityPerOperation(s.events) }));

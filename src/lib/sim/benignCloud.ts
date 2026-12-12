/**
 * Ordinary traffic of the cloud services a company runs, built with the same emitters the attack stories use.
 *
 * A story's rows on Key Vault, Blob Storage, Azure OpenAI, the Kubernetes audit log, a service principal's or a
 * managed identity's sign-ins, and an endpoint's network events used to be the only rows of their kind in a feed
 * (QA 2026-11-30: filtering on the source returned the story). A vault is read by its applications all day, a storage
 * account serves blobs, a cluster's kubelets and controllers write audit events, an AI account answers its
 * application: these rows are that traffic, in modest numbers, for the company's own identities and addresses.
 *
 * Shapes (one row per record, fields as the emitters and their schema cards define them):
 *  - Key Vault AuditEvent                      learn.microsoft.com/azure/key-vault/general/logging
 *  - StorageBlobLogs                           learn.microsoft.com/azure/azure-monitor/reference/tables/storagebloblogs
 *  - Azure OpenAI RequestResponse              learn.microsoft.com/azure/ai-services/openai/how-to/monitor-openai
 *  - Entra workload identity sign-ins          learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins
 *  - Kubernetes audit Event                    kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
 *    (a kubelet's heartbeat is an update of its Lease in kube-node-lease, group coordination.k8s.io:
 *    kubernetes.io/docs/concepts/architecture/leases/)
 *  - Cloud Audit Logs entries of people        cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
 *
 * No row here is an alert, and none is a look-alike of an attack: they are baseline.
 */
import type { TelemetryEvent } from "./types";
import { COMPANY_ASSETS, companyHostOs } from "./companyProfilesMeta";
import { makeCtx } from "@/lib/logs/native/ctx";
import { makeSha256 } from "./iocs";
import { ipFor } from "./fabric";
import { keyVaultAudit } from "./emitters/azureKeyVault";
import { storageBlobLog } from "./emitters/azureStorage";
import { azureOpenAiRequest, type AzureAiResource } from "./emitters/azureAi";
import { entraSignIn } from "./emitters/entra";
import { managedIdentitySignIn, servicePrincipalSignIn, type WorkloadIdentity } from "./emitters/entraWorkload";
import { oktaSignIn } from "./emitters/okta";
import { k8sAudit } from "./emitters/kubernetes";
import { csNetwork, csProcess } from "./emitters/crowdstrike";
import { countryInfo, threadIdentityContext } from "@/lib/logs/native/sources/_identity-common";

/** The office's place and carrier, as an identity provider resolves the office egress address. */
function officePlace(c: string) {
  const o = COMPANY_ASSETS[c].office, k = countryInfo(o?.country);
  if (!o || !k) return null;
  return { geo: { country: o.country, city: o.city, latitude: k.lat, longitude: k.lon }, asn: k.asn, asOrg: k.asOrg, isp: k.isp };
}

const guid = (seed: string) => {
  const h = makeSha256(`bcloud:${seed}`);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${(8 + (parseInt(h[16], 16) % 4)).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const identity = (c: string, name: string): WorkloadIdentity => ({ name, objectId: guid(`${c}:sp:${name}`), appId: guid(`${c}:app:${name}`) });
const BLOB_READ = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read";
const BLOB_WRITE = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write";
const BLOB_DATA_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1", BLOB_DATA_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
const UA_NET_SECRETS = "azsdk-net-Security.KeyVault.Secrets/4.7.0 (.NET 8.0.11; Microsoft Windows 10.0.20348)";
const UA_NET_BLOBS = "azsdk-net-Storage.Blobs/12.22.2 (.NET 8.0.11; Microsoft Windows 10.0.20348)";
const UA_PY_SECRETS = "azsdk-python-keyvault-secrets/4.9.0 Python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39)";
const UA_AZCLI = "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)";
const UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.3537.57";
const MGMT_API = "797f4846-ba00-4fd7-ba43-dac1f8f63013"; // Windows Azure Service Management API

type Desk = { user: string; host: string; ip?: string };
/** People of the company with a machine of their own, as its pool's endpoint rows name them. */
function desks(pool: TelemetryEvent[], domain: string): Desk[] {
  const seen = new Map<string, Desk>();
  for (const e of pool) {
    if (e.source !== "edr" || !e.hostname || !e.user_email?.endsWith(`@${domain}`) || e.expected_verdict || e.mitre_technique) continue;
    if (/^(svc|adm|admin)[-_.]/i.test(e.user_email) || /^(SRV|DC|FS|APP|DB)[-_]?/i.test(e.hostname)) continue;
    if (!seen.has(e.user_email) && ![...seen.values()].some(d => d.host === e.hostname)) seen.set(e.user_email, { user: e.user_email, host: e.hostname });
  }
  // The machine's own address, as the pool's rows of that host print it (one host, one address).
  const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
  return [...seen.values()].map(d => ({ ...d, ip: pool.find(e => e.hostname === d.host && e.source === "edr" && !!e.src_ip && PRIVATE.test(e.src_ip))?.src_ip }));
}
const clock = (base: string) => { const b = Date.parse(base); return (min: number) => new Date(b + min * 60_000).toISOString(); };

/** Ordinary records of an Azure subscription: vaults, storage accounts, an AI account, workload identities. */
function azureRows(c: string, people: Desk[]): TelemetryEvent[] {
  const T = clock("2026-05-11T06:00:00Z");
  const a = COMPANY_ASSETS[c], t = makeCtx(c).tenant;
  const sub = t.azureSubscriptionId, tenantId = t.azureTenantId;
  const office = a.office?.ip ?? "192.0.2.150";
  const stem = a.domain.split(".")[0].replace(/[^a-z0-9]/g, "").slice(0, 10);
  const intranet = identity(c, "svc-intranet-api"), reports = identity(c, "svc-reporting-jobs"), pipeline = identity(c, "sp-platform-deploy");
  const appVm = { name: `${(a.serverPrefix ?? "SRV").toLowerCase()}-app01`, group: "rg-intranet-prod" };
  const vmIdentity = identity(c, appVm.name);
  const vmResource = `/subscriptions/${sub}/resourceGroups/${appVm.group}/providers/Microsoft.Compute/virtualMachines/${appVm.name}`;
  const appIp = ipFor(c, "bcloud:intranet-app"), jobIp = ipFor(c, "bcloud:reporting-jobs");
  const vault = { group: "rg-intranet-prod", vault: `kv-${stem}-intranet` };
  const docs = { group: "rg-intranet-prod", account: `st${stem}intranet` };
  const backups = { group: "rg-shared-backup", account: `st${stem}backups` };
  const ai: AzureAiResource = { subscriptionId: sub, resourceGroup: "rg-helpdesk-prod", account: `aoai-${stem}-helpdesk`, region: "westeurope" };
  const sp = (o: { objectId: string; appId: string }) => ({ objectId: o.objectId, appId: o.appId, tenantId, principalType: "ServicePrincipal" as const });
  const kv = (id: string, min: number, by: WorkloadIdentity, ip: string, object: string, clientInfo: string, what: string) => keyVaultAudit({
    id, ts: T(min), subscriptionId: sub, ...vault, operation: "SecretGet", object, objectVersion: makeSha256(`bcloud:kvver:${c}:${object}`).slice(0, 32),
    callerIp: ip, objectId: by.objectId, appId: by.appId, clientInfo, severity: "low",
    description: `Key Vault: SecretGet of ${object} in ${vault.vault} by ${what}.`,
  });
  const rows: TelemetryEvent[] = [
    // The intranet application reads its secrets when it starts and when its cache expires.
    kv("b_kv_01", 4, vmIdentity, appIp, "intranet-db-connection", UA_NET_SECRETS, `the managed identity of ${appVm.name} from its own address, client Azure SDK for .NET`),
    kv("b_kv_02", 64, vmIdentity, appIp, "smtp-relay-password", UA_NET_SECRETS, `the managed identity of ${appVm.name} from its own address, client Azure SDK for .NET`),
    kv("b_kv_03", 121, reports, jobIp, "warehouse-readonly-password", UA_PY_SECRETS, `the application ${reports.name} from the job server's address, client Azure SDK for Python`),
    kv("b_kv_04", 184, vmIdentity, appIp, "intranet-db-connection", UA_NET_SECRETS, `the managed identity of ${appVm.name} from its own address, client Azure SDK for .NET`),
    kv("b_kv_05", 301, pipeline, office, "intranet-db-connection", UA_AZCLI, `the application ${pipeline.name} from the office egress, client Azure CLI`),
    // The same application serves documents from its storage account; the backup job writes its database file.
    storageBlobLog({ id: "b_blob_01", ts: T(9), subscriptionId: sub, ...docs, operation: "GetBlob", container: "documents", blob: "handbook/employee-handbook-2026.pdf", callerIp: appIp, auth: "OAuth",
      requester: sp(vmIdentity), grant: { action: BLOB_READ, roleDefinitionId: BLOB_DATA_READER, roleAssignmentId: guid(`${c}:ra:intranet-docs`) }, userAgent: UA_NET_BLOBS, responseBytes: 2_418_112, severity: "informational",
      description: `Storage: GetBlob of documents/handbook/employee-handbook-2026.pdf on ${docs.account} by the managed identity of ${appVm.name} from its own address with an Entra token.` }),
    storageBlobLog({ id: "b_blob_02", ts: T(77), subscriptionId: sub, ...docs, operation: "GetBlob", container: "documents", blob: "forms/expense-claim.docx", callerIp: appIp, auth: "OAuth",
      requester: sp(vmIdentity), grant: { action: BLOB_READ, roleDefinitionId: BLOB_DATA_READER, roleAssignmentId: guid(`${c}:ra:intranet-docs`) }, userAgent: UA_NET_BLOBS, responseBytes: 88_204, severity: "informational",
      description: `Storage: GetBlob of documents/forms/expense-claim.docx on ${docs.account} by the managed identity of ${appVm.name} from its own address with an Entra token.` }),
    storageBlobLog({ id: "b_blob_03", ts: T(141), subscriptionId: sub, ...docs, operation: "ListBlobs", container: "documents", callerIp: appIp, auth: "OAuth",
      requester: sp(vmIdentity), grant: { action: BLOB_READ, roleDefinitionId: BLOB_DATA_READER, roleAssignmentId: guid(`${c}:ra:intranet-docs`) }, userAgent: UA_NET_BLOBS, responseBytes: 7_904, severity: "informational",
      description: `Storage: ListBlobs on the container documents of ${docs.account} by the managed identity of ${appVm.name} from its own address with an Entra token.` }),
    storageBlobLog({ id: "b_blob_04", ts: T(-240), subscriptionId: sub, ...backups, operation: "PutBlob", container: "db-backups", blob: "intranet-db-full.bak", callerIp: jobIp, auth: "OAuth",
      requester: sp(reports), grant: { action: BLOB_WRITE, roleDefinitionId: BLOB_DATA_CONTRIBUTOR, roleAssignmentId: guid(`${c}:ra:backups`) }, userAgent: UA_NET_BLOBS, requestBytes: 1_288_490_188, severity: "informational",
      description: `Storage: PutBlob of db-backups/intranet-db-full.bak on ${backups.account} by the application ${reports.name} from the job server's address with an Entra token.` }),
    // The website's logo is served to visitors from a container published on purpose; the backup tool lists with the account key.
    storageBlobLog({ id: "b_blob_05", ts: T(52), subscriptionId: sub, ...docs, operation: "GetBlob", container: "public-site", blob: "img/logo.svg", callerIp: "192.0.2.33", auth: "Anonymous", userAgent: UA_EDGE, responseBytes: 6_412, severity: "informational",
      description: `Storage: GetBlob of public-site/img/logo.svg on ${docs.account} from 192.0.2.33 with no authentication (AnonymousSuccess).` }),
    storageBlobLog({ id: "b_blob_06", ts: T(-236), subscriptionId: sub, ...backups, operation: "ListBlobs", container: "db-backups", callerIp: jobIp, auth: "AccountKey", key: "key1", userAgent: UA_NET_BLOBS, responseBytes: 3_180, severity: "informational",
      description: `Storage: ListBlobs on the container db-backups of ${backups.account} from the job server's address, authenticated with the account key key1.` }),
    // The help desk assistant answers the service desk's questions with its managed identity.
    ...[[18, 3_204, 1_870], [96, 2_611, 1_422], [203, 4_090, 2_236]].map(([min, reqLen, respLen], i) => azureOpenAiRequest({
      id: `b_aoai_0${i + 1}`, ts: T(min), resource: ai, deployment: "gpt-4o-helpdesk", callerIp: appIp, objectId: vmIdentity.objectId, status: 200, durationMs: 1_480 + i * 310, requestLength: reqLen, responseLength: respLen,
      severity: "informational",
      description: `Azure OpenAI RequestResponse log on ${ai.account}: ChatCompletions_Create on gpt-4o-helpdesk, HTTP 200, ${reqLen.toLocaleString("en-US")} bytes in, caller object id ${vmIdentity.objectId}.`,
    })),
    // Workload identities sign in for their tokens: the deployment pipeline with its client secret, the VM with its managed identity.
    servicePrincipalSignIn({ id: "b_spn_01", ts: T(300), by: pipeline, ip: office, correlationId: guid(`${c}:spn:1`), resource: "Azure Key Vault", keyId: guid(`${c}:key:${pipeline.name}`), severity: "informational",
      description: `Entra ID service principal sign-in of ${pipeline.name} to Azure Key Vault from the office egress.` }),
    servicePrincipalSignIn({ id: "b_spn_02", ts: T(302), by: pipeline, ip: office, correlationId: guid(`${c}:spn:2`), resource: "Windows Azure Service Management API", resourceId: MGMT_API, keyId: guid(`${c}:key:${pipeline.name}`), severity: "informational",
      description: `Entra ID service principal sign-in of ${pipeline.name} to the Azure management API from the office egress.` }),
    servicePrincipalSignIn({ id: "b_spn_03", ts: T(120), by: reports, ip: office, correlationId: guid(`${c}:spn:3`), resource: "Azure Key Vault", keyId: guid(`${c}:key:${reports.name}`), severity: "informational",
      description: `Entra ID service principal sign-in of ${reports.name} to Azure Key Vault from the office egress.` }),
    servicePrincipalSignIn({ id: "b_spn_04", ts: T(-241), by: reports, ip: office, correlationId: guid(`${c}:spn:4`), resource: "Azure Storage", keyId: guid(`${c}:key:${reports.name}`), severity: "informational",
      description: `Entra ID service principal sign-in of ${reports.name} to Azure Storage from the office egress.` }),
    managedIdentitySignIn({ id: "b_msi_01", ts: T(3), identity: vmIdentity, correlationId: guid(`${c}:msi:1`), associatedResourceId: vmResource, resource: "Azure Key Vault", severity: "informational",
      description: `Entra ID managed identity sign-in of ${appVm.name} to Azure Key Vault. The record carries no address.` }),
    managedIdentitySignIn({ id: "b_msi_02", ts: T(8), identity: vmIdentity, correlationId: guid(`${c}:msi:2`), associatedResourceId: vmResource, resource: "Azure Storage", severity: "informational",
      description: `Entra ID managed identity sign-in of ${appVm.name} to Azure Storage. The record carries no address.` }),
  ];
  // People signing in to the Azure portal from the office, with the place every sign-in record carries.
  const place = officePlace(c);
  const signIns = people.slice(0, 3).map((p, i) => entraSignIn({
    companyId: c, id: `b_aadp_0${i + 1}`, ts: T(130 + i * 47), user: p.user, srcIp: office, app: "Azure Portal", resource: "Windows Azure Service Management API", isInteractive: true, mfa: true,
    userAgent: UA_EDGE, os: "Windows 10", browser: "Edge 141.0.0", deviceName: p.host, managed: true, compliant: true,
    ...(place ? { geo: place.geo, asn: place.asn } : {}), severity: "informational",
    description: `Entra ID sign-in for ${p.user} to the Azure Portal from the office egress, MFA satisfied.`,
  }));
  return [...rows, ...threadIdentityContext(signIns)];
}

/** Ordinary network and process events of people's workstations, in the shape the endpoint emitters write. */
function endpointRows(c: string, people: Desk[]): TelemetryEvent[] {
  const T = clock("2026-05-11T07:30:00Z");
  const apps: [string, string, string, string, number, number, string][] = [
    ["msedge.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --type=utility --utility-sub-type=network.mojom.NetworkService", "learn.microsoft.com", 4_812, 612_480, "192.0.2.211"],
    ["OUTLOOK.EXE", "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE\"", "outlook.office365.com", 18_204, 244_096, "192.0.2.212"],
    ["ms-teams.exe", "C:\\Program Files\\WindowsApps\\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\\ms-teams.exe", "\"C:\\Program Files\\WindowsApps\\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\\ms-teams.exe\"", "teams.microsoft.com", 96_330, 1_204_776, "192.0.2.213"],
    ["svchost.exe", "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s wuauserv", "fe2.update.microsoft.com", 2_208, 9_417_728, "192.0.2.214"],
  ];
  // The desk's own OS from the company inventory (TSA-067): a MacBook runs the macOS builds of the same apps and a
  // Linux laptop uses them in its browser, never EXCEL.EXE from C:\Program Files. Same destinations either way.
  const MAC: [string, string][] = [
    ["Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
    ["Microsoft Outlook", "/Applications/Microsoft Outlook.app/Contents/MacOS/Microsoft Outlook"],
    ["MSTeams", "/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams"],
    ["Microsoft AutoUpdate", "/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/Microsoft AutoUpdate"],
  ];
  const appFor = (os: string, i: number): { name: string; path: string; cmdline: string; parent: string; system: boolean } => {
    const [name, path, cmdline] = apps[i % apps.length];
    if (os === "mac") { const [n, pth] = MAC[i % MAC.length]; return { name: n, path: pth, cmdline: `"${pth}"`, parent: "launchd", system: false }; }
    if (os === "linux") return { name: "firefox", path: "/usr/lib/firefox/firefox", cmdline: "/usr/lib/firefox/firefox", parent: "systemd", system: false };
    const system = name === "svchost.exe";
    return { name, path, cmdline, parent: system ? "services.exe" : "explorer.exe", system };
  };
  const rows: TelemetryEvent[] = [];
  people = people.filter(p => !!p.ip);
  people.slice(0, 4).forEach((p, i) => {
    const [, , , domain, out, inn, ip] = apps[i % apps.length];
    const a = appFor(companyHostOs(c, p.host), i);
    const pid = 4200 + i * 388;
    rows.push(csNetwork({ companyId: c, id: `b_epn_0${i + 1}`, ts: T(i * 53 + 2), host: p.host, user: p.user, srcIp: p.ip, remoteIp: ip, remotePort: 443, application: "tls", domain,
      processName: a.name, processPath: a.path, cmdline: a.cmdline, pid, parentName: a.parent, parentPid: a.system ? 764 : a.parent === "launchd" ? 1 : 3980 + i * 12, bytesOut: out, bytesIn: inn, severity: "informational",
      description: `${a.name} on ${p.host} connected to ${domain} over TLS.` }));
  });
  people.slice(0, 2).forEach((p, i) => {
    const os = companyHostOs(c, p.host);
    const win = { name: i ? "WINWORD.EXE" : "EXCEL.EXE", path: `C:\\Program Files\\Microsoft Office\\root\\Office16\\${i ? "WINWORD.EXE" : "EXCEL.EXE"}`, parent: "explorer.exe" };
    const doc = os === "mac" ? { name: i ? "Microsoft Word" : "Microsoft Excel", path: `/Applications/${i ? "Microsoft Word" : "Microsoft Excel"}.app/Contents/MacOS/${i ? "Microsoft Word" : "Microsoft Excel"}`, parent: "launchd" }
      : os === "linux" ? { name: "soffice.bin", path: "/usr/lib/libreoffice/program/soffice.bin", parent: "systemd" } : win;
    rows.push(csProcess({ companyId: c, id: `b_epp_0${i + 1}`, ts: T(i * 61 + 20), host: p.host, user: p.user, srcIp: p.ip, pid: 6100 + i * 212,
      processName: doc.name, processPath: doc.path, parentName: doc.parent, parentPid: doc.parent === "launchd" ? 1 : 3980 + i * 12,
      cmdline: `"${doc.path}"`, signed: true, severity: "informational",
      description: `${doc.name} started by ${doc.parent} on ${p.host}.` }));
  });
  return rows;
}

/** Ordinary audit events of a GKE cluster: kubelets, controllers, the CI deployer and an engineer at the office. */
function kubernetesRows(c: string, people: Desk[]): TelemetryEvent[] {
  const T = clock("2026-05-11T05:00:00Z");
  const a = COMPANY_ASSETS[c];
  const office = a.office?.ip ?? "198.51.100.220";
  const nodes = ["gke-prod-pool-1-5f3a9c2e-x7k4", "gke-prod-pool-1-5f3a9c2e-b91t"];
  const nodeIp = (n: string) => ipFor(c, `bcloud:node:${n}`);
  const groups = (gs: string[]) => Object.fromEntries(gs.map((grp, i) => [`kubernetes.audit.user.groups[${i}]`, grp]));
  const KUBELET = "kubelet/v1.30.5 (linux/amd64) kubernetes/74e84a9";
  const row = (o: { id: string; min: number; verb: string; resource: string; subresource?: string; apiGroup?: string; namespace?: string; name?: string; username: string; groups: string[];
    ip: string; ua: string; code: number; uri: string; level: "Metadata" | "RequestResponse"; reason?: string; description: string }) => k8sAudit({
    companyId: c, id: o.id, ts: T(o.min), verb: o.verb, resource: o.resource, subresource: o.subresource, namespace: o.namespace, name: o.name, username: o.username, srcIp: o.ip, userAgent: o.ua,
    responseCode: o.code, requestUri: o.uri, eventType: "cloud_api_call", severity: "informational", description: o.description,
    extra: { "kubernetes.audit.level": o.level, ...(o.apiGroup ? { "kubernetes.audit.objectRef.apiGroup": o.apiGroup } : {}), ...groups(o.groups),
      ...(o.reason ? { "kubernetes.audit.annotations.authorization.k8s.io/reason": o.reason } : {}) },
  });
  const rows: TelemetryEvent[] = [];
  nodes.forEach((n, i) => {
    rows.push(row({ id: `b_gke_0${i * 2 + 1}`, min: 3 + i * 41, verb: "update", resource: "leases", apiGroup: "coordination.k8s.io", namespace: "kube-node-lease", name: n, username: `system:node:${n}`, groups: ["system:nodes", "system:authenticated"],
      ip: nodeIp(n), ua: KUBELET, code: 200, uri: `/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/${n}?timeout=10s`, level: "Metadata",
      description: `The kubelet of the node ${n} updated its lease in kube-node-lease: the node's heartbeat.` }));
    rows.push(row({ id: `b_gke_0${i * 2 + 2}`, min: 9 + i * 41, verb: "patch", resource: "nodes", subresource: "status", name: n, username: `system:node:${n}`, groups: ["system:nodes", "system:authenticated"],
      ip: nodeIp(n), ua: KUBELET, code: 200, uri: `/api/v1/nodes/${n}/status?timeout=10s`, level: "Metadata",
      description: `The kubelet of the node ${n} patched the node's status.` }));
  });
  const deployer = "system:serviceaccount:ci:deployer", ci = "192.0.2.139";
  const edit = "RBAC: allowed by ClusterRoleBinding \"ci-deployer\" of ClusterRole \"ci-deployer\" to ServiceAccount \"deployer/ci\"";
  rows.push(row({ id: "b_gke_05", min: 96, verb: "get", resource: "deployments", apiGroup: "apps", namespace: "shop", name: "catalog-api", username: deployer, groups: ["system:serviceaccounts", "system:serviceaccounts:ci", "system:authenticated"],
    ip: ci, ua: "kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9", code: 200, uri: "/apis/apps/v1/namespaces/shop/deployments/catalog-api", level: "Metadata", reason: edit,
    description: `The CI service account deployer (namespace ci) read the deployment catalog-api in shop from the CI runners' address ${ci}.` }));
  rows.push(row({ id: "b_gke_06", min: 97, verb: "list", resource: "pods", namespace: "shop", username: deployer, groups: ["system:serviceaccounts", "system:serviceaccounts:ci", "system:authenticated"],
    ip: ci, ua: "kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9", code: 200, uri: "/api/v1/namespaces/shop/pods?labelSelector=app%3Dcatalog-api&limit=500", level: "Metadata", reason: edit,
    description: `The CI service account deployer listed the pods of catalog-api in shop from the CI runners' address ${ci}: the rollout check of a release.` }));
  const eng = people[0]?.user;
  if (eng) {
    const admin = `RBAC: allowed by ClusterRoleBinding "platform-view" of ClusterRole "view" to Group "engineering@${a.domain}"`;
    rows.push(row({ id: "b_gke_07", min: 188, verb: "list", resource: "pods", namespace: "shop", username: eng, groups: ["system:authenticated"], ip: office, ua: "kubectl/v1.30.5 (darwin/arm64) kubernetes/74e84a9", code: 200,
      uri: "/api/v1/namespaces/shop/pods?limit=500", level: "Metadata", reason: admin, description: `${eng} listed the pods of the namespace shop from the office address ${office}, with kubectl on macOS.` }));
    rows.push(row({ id: "b_gke_08", min: 189, verb: "get", resource: "pods", subresource: "log", namespace: "shop", name: "catalog-api-7b9c6d5f48-k2x8p", username: eng, groups: ["system:authenticated"], ip: office, ua: "kubectl/v1.30.5 (darwin/arm64) kubernetes/74e84a9", code: 200,
      uri: "/api/v1/namespaces/shop/pods/catalog-api-7b9c6d5f48-k2x8p/log?container=api&tailLines=200", level: "Metadata", reason: admin,
      description: `${eng} read the log of the pod catalog-api-7b9c6d5f48-k2x8p in shop from the office address ${office}.` }));
  }
  return rows;
}

/** People of a Google Cloud shop calling Cloud APIs with gcloud from the office, and signing in to Okta. */
function googleRows(c: string, people: Desk[]): TelemetryEvent[] {
  const T = clock("2026-05-11T08:10:00Z");
  const a = COMPANY_ASSETS[c];
  const office = a.office?.ip ?? "198.51.100.220";
  const proj = "rocketstack-platform-prod";
  const gcloud = (cmd: string, inv: string) => `google-cloud-sdk gcloud/501.0.0 command/gcloud.${cmd} invocation-id/${inv} environment/None environment-version/None client-os/MACOSX interactive/True from-script/False python/3.12.4,gzip(gfe)`;
  const entry = (o: { id: string; min: number; who: string; service: string; method: string; resource: string; resourceType: string; permission: string; ua: string; items?: number; description: string }): TelemetryEvent => ({
    id: o.id, ts: T(o.min), source: "cloud_gcp", vendor: "GCP Cloud Audit Logs", event_type: "cloud_api_call", severity: "informational", user_email: o.who, src_ip: office, description: o.description,
    raw: {
      "gcp.audit.type": "type.googleapis.com/google.cloud.audit.AuditLog",
      "gcp.audit.log_name": `projects/${proj}/logs/cloudaudit.googleapis.com%2Fdata_access`,
      "gcp.audit.service_name": o.service, "gcp.audit.method_name": o.method, "gcp.audit.resource_name": o.resource, "gcp.audit.resource_type": o.resourceType,
      "gcp.audit.authentication_info.principal_email": o.who,
      "gcp.audit.request_metadata.caller_ip": office, "gcp.audit.request_metadata.caller_supplied_user_agent": o.ua,
      "gcp.audit.authorization_info.permission": o.permission, "gcp.audit.authorization_info.granted": "true",
      ...(o.items !== undefined ? { "gcp.audit.num_response_items": String(o.items) } : {}),
      "gcp.project.id": proj,
    },
  });
  const rows: TelemetryEvent[] = [];
  const [p1, p2, p3] = people;
  if (p1) rows.push(entry({ id: "b_gcpp_01", min: 4, who: p1.user, service: "storage.googleapis.com", method: "storage.objects.list", resource: "projects/_/buckets/rs-web-static-dev", resourceType: "gcs_bucket", permission: "storage.objects.list",
    ua: gcloud("storage.ls", "9a41c7e2"), items: 61, description: `${p1.user} listed rs-web-static-dev from the office address ${office} with the gcloud CLI on macOS: 61 objects.` }));
  if (p1) rows.push(entry({ id: "b_gcpp_02", min: 6, who: p1.user, service: "storage.googleapis.com", method: "storage.objects.get", resource: "projects/_/buckets/rs-web-static-dev/objects/build/manifest.json", resourceType: "gcs_bucket", permission: "storage.objects.get",
    ua: gcloud("storage.cp", "c05d2b18"), description: `${p1.user} read build/manifest.json from rs-web-static-dev from the office address ${office} with the gcloud CLI on macOS.` }));
  if (p2) rows.push(entry({ id: "b_gcpp_03", min: 71, who: p2.user, service: "iam.googleapis.com", method: "google.iam.admin.v1.ListServiceAccounts", resource: `projects/${proj}`, resourceType: "project", permission: "iam.serviceAccounts.list",
    ua: gcloud("iam.service-accounts.list", "47e0a9d3"), items: 14, description: `${p2.user} listed the project's service accounts from the office address ${office} with the gcloud CLI on macOS: 14 accounts.` }));
  if (p3) rows.push(entry({ id: "b_gcpp_04", min: 143, who: p3.user, service: "storage.googleapis.com", method: "storage.buckets.list", resource: `projects/${proj}`, resourceType: "project", permission: "storage.buckets.list",
    ua: gcloud("storage.buckets.list", "e7b3f601"), items: 17, description: `${p3.user} listed the project's buckets from the office address ${office} with the gcloud CLI on macOS: 17 buckets.` }));
  const place = officePlace(c);
  const signIns = people.slice(0, 3).map((p, i) => oktaSignIn({
    companyId: c, id: `b_oktap_0${i + 1}`, ts: T(-9 + i * 66), user: p.user, srcIp: office, mfaUsed: true, factor: "OKTA_VERIFY_PUSH", os: "Windows 10", browser: "CHROME",
    ...(place ? { geo: place.geo, asn: place.asn, asOrg: place.asOrg, isp: place.isp, isProxy: false } : {}), severity: "informational",
    description: `Okta sign-in for ${p.user} from the office address ${office} with an Okta Verify push.`,
  }));
  return [...rows, ...threadIdentityContext(signIns)];
}

/** A company's ordinary cloud traffic, for the platforms it runs. `pool` is the company's own pool (its people and machines). */
export function benignCloud(companyId: string, pool: TelemetryEvent[]): TelemetryEvent[] {
  const a = COMPANY_ASSETS[companyId];
  if (!a) return [];
  const people = desks(pool, a.domain);
  const azure = companyId === "nexacorp" || companyId === "medcore";
  const google = companyId === "rocketstack";
  return [
    ...(azure ? azureRows(companyId, people) : []),
    ...(google ? [...kubernetesRows(companyId, people), ...googleRows(companyId, people)] : []),
    ...(azure || google ? endpointRows(companyId, people) : []),
  ];
}

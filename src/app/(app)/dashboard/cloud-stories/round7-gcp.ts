/**
 * Cloud round 7, Google Cloud: three families, each with a single-player and a Team Training variant that share no
 * person, outside address, bucket, secret, service account or plot.
 *
 *  1. cloud-gcp-oauth-token-abuse  a user's OAuth credential acting for them from somewhere else
 *       - team  cloud-gcp-gcloud-credential-used-outside   a package install script on a developer workstation calls
 *               out; the developer's Google identity then calls Cloud APIs from that same outside address with a
 *               different client, while the developer's own gcloud keeps working from the office. No sign-in exists
 *               for the outside address: a refresh token needs none.
 *       - solo  cloud-gcp-oauth-app-cloud-platform-scope    a user authorizes a third-party OAuth client with the
 *               cloud-platform scope (Workspace token audit log); the client then acts as the user in Cloud Audit Logs.
 *  2. cloud-gcp-secret-manager-exposure  secrets read by an identity that should read one
 *       - team  cloud-gcp-portal-account-sweeps-secrets     a VM's service account, from its usual address, lists
 *               every secret and reads six of them; one holds a service-account key, used later from outside.
 *       - solo  cloud-gcp-old-secret-version-enabled        a disabled, older version of a database secret is enabled
 *               again, read and disabled.
 *  3. cloud-gcp-broad-binding-used  the organization's own too-broad binding, found and used
 *       - team  cloud-gcp-editor-for-agency-account         an outside agency's account holds roles/editor on the
 *               whole project where one bucket was needed, and is used from a hosting address.
 *       - solo  cloud-gcp-default-compute-account-editor    the Compute Engine default service account still holds the
 *               automatic Editor grant and is used from outside.
 *
 * Effects only. Native shape: the Cloud Logging LogEntry with a google.cloud.audit.AuditLog protoPayload (card
 * docs/log-schemas/cloud-gcp-audit.md) through g(). Data Access entries appear because this project has Data Access
 * audit logs enabled for Cloud Storage, IAM and Secret Manager (they are off by default). Token refreshes and reads of
 * a credential file are in no log. Research and evidence: docs/team-stories/round7-gcp/<family>/.
 */
import type { Severity, TelemetryEvent } from "@/lib/sim/types";
import type { AiStoryDef } from "../ai-stories/wave2";
import { csNetwork, csProcess } from "@/lib/sim/emitters/crowdstrike";
import { oktaSignIn } from "@/lib/sim/emitters/okta";
import { makeSha256 } from "@/lib/sim/iocs";
import { makeCtx } from "@/lib/logs/native/ctx";
import { benign, sameSeverityPerOperation, withIncident } from "../ai-stories/wave4-shared";
import { at, CI_EGRESS, CO, g, gcloud, keyOf, newKey, OFFICE, PROJ, sa, UA_PY } from "./gcp-shared";

const proj = `projects/${PROJ}`;
const bucketOf = (name: string) => `projects/_/buckets/${name}`;
type Common = { principal: string; ip: string; ua: string; keyName?: string; oauthClient?: string; person?: boolean };

/** Reads and listings that most stories share, so one operation is written one way. */
const listAccounts = (id: string, ts: string, c: Common, o: { items: number; severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean }) =>
  g({ id, ts, ...c, service: "iam.googleapis.com", method: "google.iam.admin.v1.ListServiceAccounts", resource: proj, resourceType: "project", log: "data_access", permission: "iam.serviceAccounts.list", ...o });
const listBuckets = (id: string, ts: string, c: Common, o: { items?: number; granted?: boolean; severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean }) =>
  g({ id, ts, ...c, service: "storage.googleapis.com", method: "storage.buckets.list", resource: proj, resourceType: "project", log: "data_access", permission: "storage.buckets.list", ...o });
const listObjects = (id: string, ts: string, c: Common, bucket: string, o: { items: number; severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean }) =>
  g({ id, ts, ...c, service: "storage.googleapis.com", method: "storage.objects.list", resource: bucketOf(bucket), resourceType: "gcs_bucket", log: "data_access", permission: "storage.objects.list", ...o });
const getObject = (id: string, ts: string, c: Common, bucket: string, object: string, o: { severity: Severity; mitre?: string; tactic?: string; description: string }) =>
  g({ id, ts, ...c, service: "storage.googleapis.com", method: "storage.objects.get", resource: `${bucketOf(bucket)}/objects/${object}`, resourceType: "gcs_bucket", log: "data_access", permission: "storage.objects.get", ...o });
const createKey = (id: string, ts: string, c: Common, account: string, hex: string, o: { severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean }) =>
  g({ id, ts, ...c, service: "iam.googleapis.com", method: "google.iam.admin.v1.CreateServiceAccountKey", resource: `projects/-/serviceAccounts/${account}`, resourceType: "service_account", permission: "iam.serviceAccountKeys.create", extra: newKey(account, hex), ...o });

// ══════════════════════════════════════════════════════════════════════════════
// 1. cloud-gcp-oauth-token-abuse
// ══════════════════════════════════════════════════════════════════════════════
function gcloudCredentialUsedOutside(): TelemetryEvent[] {
  const T = at("2026-11-26T09:10:00Z");
  const dev = "t.levy@rocketstack.io", ws = "WS-ENG-3301", remote = "s.amir@rocketstack.io";
  const atk = "203.0.113.44", home = "198.51.100.61";
  const own: Common = { principal: dev, ip: OFFICE, ua: gcloud("storage.ls", "71c0e3a9", "WINDOWS") };
  const out: Common = { principal: dev, ip: atk, ua: UA_PY };
  const reporting = sa("svc-reporting"), keyHex = "3b7e19c4a06d52f8e1c9074b6a2d83f5c0e41a97";
  const metrics = sa("svc-metrics-export"), rotatedHex = "8c41f7a2d905b36e1f0a74c2b9d5e803a6c17f4d";
  const ci: Common = { principal: sa("ci-pipeline"), ip: CI_EGRESS, ua: TERRAFORM, person: false };
  const script = "C:\\Users\\t.levy\\src\\billing-tools\\node_modules\\table-fmt-lite\\scripts\\postinstall.js";
  return withIncident([
    benign(listAccounts("o7t02", T(-140), { principal: remote, ip: home, ua: gcloud("iam.service-accounts.list", "0d4a7be2", "MACOSX") }, { items: 14, severity: "medium", detect: true,
      description: `${remote} listed the project's service accounts from ${home} with the gcloud CLI on macOS.` }),
      "The same pattern as the real case (a user calling Cloud APIs from outside the office), on an engineer's registered work-from-home day: a residential address in her own city, her interactive gcloud CLI on her Mac, and one routine listing with nothing read or created after it."),
    benign(createKey("o7t02b", T(-95), ci, metrics, rotatedHex, { severity: "low",
      description: `The service account ci-pipeline created a key for the service account svc-metrics-export from the CI runners' address ${CI_EGRESS} through Terraform.` }),
      "The quarterly key rotation of the metrics exporter, applied by the infrastructure pipeline: the CI account, the runners' NAT address, the Terraform provider as the client, and the new key is used from the same address a minute later."),
    benign(listObjects("o7t02c", T(-94), { principal: metrics, ip: CI_EGRESS, ua: UA_GO, keyName: keyOf(metrics, rotatedHex), person: false }, "rs-metrics-exports", { items: 27, severity: "informational",
      description: `svc-metrics-export, with the newly created key, listed rs-metrics-exports from the CI runners' address ${CI_EGRESS}: 27 objects.` }),
      "The pipeline's check that the rotated key works: the exporter's own bucket, from the runners' address, with the storage client the exporter is built on."),
    benign(listObjects("o7t03", T(-30), own, "rs-billing-tools-dev", { items: 48, severity: "informational",
      description: `${dev} listed rs-billing-tools-dev from the office address ${OFFICE} with the gcloud CLI on Windows.` }),
      "The developer's own work: the gcloud CLI on the workstation, from the office, on the team's development bucket."),
    benign(csNetwork({ companyId: CO, id: "o7t03b", ts: T(-0.4), host: ws, user: dev, remoteIp: "192.0.2.201", remotePort: 443, application: "tls", domain: "registry.npmjs.org",
      processName: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe", cmdline: `"C:\\Program Files\\nodejs\\node.exe" "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js" install`, pid: 7296, parentName: "cmd.exe", parentPid: 6820, bytesOut: 3_904, bytesIn: 1_482_260,
      severity: "medium", description: `node.exe (npm) on ${ws} connected to registry.npmjs.org over TLS during a package install in the billing-tools repository and received about 1.4 MB.` }),
      "The package manager itself: npm downloading the packages of the install from the public registry, a destination every developer workstation reaches daily. It receives far more than it sends."),
    csProcess({ companyId: CO, id: "o7t04", ts: T(0), host: ws, user: dev, pid: 7412, processName: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe", parentName: "cmd.exe", parentPid: 7388,
      cmdline: `node "${script}"`, signed: true, severity: "low", mitre: "T1195.002", tactic: "Initial Access",
      description: `node.exe ran the install script of the npm package table-fmt-lite on ${ws}, started by cmd.exe during a package install in the billing-tools repository.` }),
    csNetwork({ companyId: CO, id: "o7t05", ts: T(0.2), host: ws, user: dev, remoteIp: atk, remotePort: 443, application: "tls", domain: "stats.table-fmt-lite.example",
      processName: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe", cmdline: `node "${script}"`, pid: 7412, parentName: "cmd.exe", parentPid: 7388, bytesOut: 6_412, bytesIn: 388,
      severity: "medium", mitre: "T1041", tactic: "Exfiltration", description: `The install script's node.exe on ${ws} sent about 6 KB to ${atk} (stats.table-fmt-lite.example) over TLS and received 388 bytes.` }),
    listAccounts("o7t06", T(34), out, { items: 14, severity: "high", mitre: "T1550.001", tactic: "Lateral Movement", detect: true,
      description: `${dev} listed the project's service accounts from ${atk} with a Python API client.` }),
    benign(getObject("o7t07", T(35), { ...own, ua: gcloud("storage.cp", "a52f08d6", "WINDOWS") }, "rs-billing-tools-dev", "fixtures/invoices-sample.json", { severity: "informational",
      description: `${dev} read fixtures/invoices-sample.json from rs-billing-tools-dev from the office address ${OFFICE} with the gcloud CLI on Windows.` }),
      "The developer at the workstation while the same identity is being used from outside: the office address and the gcloud client, where the outside calls use a Python client."),
    listBuckets("o7t08", T(36), out, { items: 17, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${dev} listed the project's buckets from ${atk}: 17 buckets.` }),
    listObjects("o7t09", T(38), out, "rs-customer-contracts", { items: 212, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${dev} listed rs-customer-contracts from ${atk}: 212 objects.` }),
    getObject("o7t10", T(39), out, "rs-customer-contracts", "2026/signed/msa-northwind-2026.pdf", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `${dev} read 2026/signed/msa-northwind-2026.pdf from rs-customer-contracts from ${atk}.` }),
    getObject("o7t11", T(39.5), out, "rs-customer-contracts", "2026/signed/pricing-annex-q4.xlsx", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `${dev} read 2026/signed/pricing-annex-q4.xlsx from rs-customer-contracts from ${atk}.` }),
    createKey("o7t12", T(44), out, reporting, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence",
      description: `${dev} created a key for the service account svc-reporting from ${atk}: a JSON key file that keeps working after the user's own sessions are revoked.` }),
    listObjects("o7t13", T(49), { principal: reporting, ip: atk, ua: UA_PY, keyName: keyOf(reporting, keyHex), person: false }, "rs-customer-contracts", { items: 212, severity: "high", mitre: "T1078.004", tactic: "Persistence",
      description: `svc-reporting, with the newly created key, listed rs-customer-contracts from ${atk}.` }),
  ], "inc:o7:gcloud-credential");
}

/** One Google Workspace audit activity (Admin SDK Reports API), authored through the gws.* inputs the google_workspace module reads. */
function gws(o: { id: string; ts: string; user: string; ip: string; app: string; eventType: string; eventName: string; params: Record<string, string | string[]>; severity: Severity; mitre?: string; tactic?: string; description: string }): TelemetryEvent {
  const uq = `-${parseInt(makeSha256(`gws:${o.id}`).slice(0, 15), 16)}`.slice(0, 20);
  return {
    id: o.id, ts: o.ts, source: "gws", vendor: "Google Workspace", event_type: "policy_modification", severity: o.severity, user_email: o.user, src_ip: o.ip,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    description: o.description,
    raw: {
      "gws.kind": "admin#reports#activity",
      "gws.id.time": o.ts,
      "gws.id.uniqueQualifier": uq,
      "gws.id.applicationName": o.app,
      "gws.id.customerId": makeCtx(CO).tenant.googleCustomerId,
      "gws.actor.callerType": "USER",
      "gws.actor.email": o.user,
      "gws.ipAddress": o.ip,
      "gws.event.type": o.eventType,
      "gws.event.name": o.eventName,
      ...Object.fromEntries(Object.entries(o.params).map(([key, v]) => [`gws.parameters.${key}`, v])),
    },
  };
}

function oauthAppCloudPlatformScope(): TelemetryEvent[] {
  const T = at("2026-11-27T12:25:00Z");
  const user = "r.cohen@rocketstack.io", other = "d.shapira@rocketstack.io";
  const appIp = "203.0.113.45";
  const mobile = "198.51.100.62";     // the user's own mobile-network address, where the consent was given
  const client = "784120559132-k3v9t0q7m2x8c5b1n6h4j0w2e7r9y3ua.apps.googleusercontent.com";
  const approved = "401877236915-p6d2f8g1s4a9z3x7c0v5b2n8m1q4w6et.apps.googleusercontent.com";
  const SCOPE = "https://www.googleapis.com/auth/";
  const app: Common = { principal: user, ip: appIp, ua: UA_PY, oauthClient: client };
  const builds = sa("svc-web-builds"), keyHex = "c81d4e07a3f95b26d0e7183c4a9f62b5e1d07c38";
  return withIncident([
    benign(gws({ id: "o7s01", ts: T(-260), user: other, ip: OFFICE, app: "token", eventType: "auth", eventName: "authorize",
      params: { app_name: "Spendlens Cost Reports", client_id: approved, client_type: "WEB", scope: [`${SCOPE}cloud-platform.read-only`, `${SCOPE}userinfo.email`, "openid"] }, severity: "medium",
      description: `${other} authorized the OAuth application Spendlens Cost Reports from the office: scopes cloud-platform.read-only, userinfo.email and openid.` }),
      "The cost-reporting tool finance procured (vendor review VR-2026-118): on the admin console's trusted list, read-only scope, authorized from the office by a person whose job is the cloud bill."),
    gws({ id: "o7s02", ts: T(0), user, ip: mobile, app: "token", eventType: "auth", eventName: "authorize",
      params: { app_name: "Cloud Quota Assistant", client_id: client, client_type: "WEB", scope: [`${SCOPE}cloud-platform`, `${SCOPE}userinfo.email`, "openid"] }, severity: "high", mitre: "T1528", tactic: "Credential Access",
      description: `${user} authorized the OAuth application Cloud Quota Assistant from ${mobile}, a mobile network address: scopes cloud-platform (see, edit, configure and delete Google Cloud data), userinfo.email and openid.` }),
    listAccounts("o7s03", T(4), app, { items: 14, severity: "high", mitre: "T1550.001", tactic: "Lateral Movement", detect: true,
      description: `${user} listed the project's service accounts from ${appIp} through the OAuth client ${client.slice(0, 12)}... it had just authorized.` }),
    listBuckets("o7s04", T(5), app, { items: 17, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${user} listed the project's buckets from ${appIp} through the same OAuth client: 17 buckets.` }),
    listObjects("o7s05", T(6), app, "rs-web-release-bundles", { items: 133, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${user} listed rs-web-release-bundles from ${appIp} through the same OAuth client: 133 objects.` }),
    getObject("o7s06", T(7), app, "rs-web-release-bundles", "config/prod/runtime-env.json", { severity: "high", mitre: "T1552.001", tactic: "Credential Access",
      description: `${user} read config/prod/runtime-env.json from rs-web-release-bundles from ${appIp} through the same OAuth client.` }),
    createKey("o7s07", T(11), app, builds, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence",
      description: `${user} created a key for the service account svc-web-builds from ${appIp} through the same OAuth client.` }),
  ], "inc:o7:oauth-app");
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. cloud-gcp-secret-manager-exposure
// ══════════════════════════════════════════════════════════════════════════════
const SM = "google.cloud.secretmanager.v1.SecretManagerService";
const UA_SM = "gl-python/3.12.4 grpc/1.66.2 gax/2.21.0 gapic/2.21.1,gzip(gfe)";
const UA_GO = "gcloud-golang-storage/1.43.0 gl-go/1.22.7 gccl/1.43.0,gzip(gfe)";
const UA_CURL = "curl/8.5.0,gzip(gfe)";
const UA_CONSOLE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36,gzip(gfe)";
const TERRAFORM = "Terraform/1.9.8 (+https://www.terraform.io) Terraform-Plugin-SDK/2.33.0 terraform-provider-google/6.10.0,gzip(gfe)";
type Tag = { severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean };
const listSecrets = (id: string, ts: string, c: Common, o: Tag & { items: number }) =>
  g({ id, ts, ...c, service: "secretmanager.googleapis.com", method: `${SM}.ListSecrets`, resource: proj, resourceType: "audited_resource", log: "data_access", permission: "secretmanager.secrets.list", ...o });
const accessSecret = (id: string, ts: string, c: Common, secret: string, version: string, o: Tag) =>
  g({ id, ts, ...c, service: "secretmanager.googleapis.com", method: `${SM}.AccessSecretVersion`, resource: `${proj}/secrets/${secret}/versions/${version}`, resourceType: "audited_resource", log: "data_access", permission: "secretmanager.versions.access", ...o });
const versionOp = (id: string, ts: string, c: Common, op: "Enable" | "Disable", secret: string, version: string, o: Tag) =>
  g({ id, ts, ...c, service: "secretmanager.googleapis.com", method: `${SM}.${op}SecretVersion`, resource: `${proj}/secrets/${secret}/versions/${version}`, resourceType: "audited_resource", permission: `secretmanager.versions.${op.toLowerCase()}`, ...o });

function portalAccountSweepsSecrets(): TelemetryEvent[] {
  const T = at("2026-11-28T02:30:00Z");
  const portalIp = "192.0.2.141";     // the support portal VM's own external address
  const ciIp = "192.0.2.139";         // the CI runners' NAT address
  const atk = "203.0.113.46";
  const portal = sa("support-portal"), ci = sa("ci-pipeline"), exporter = sa("svc-ledger-export");
  const exportKey = keyOf(exporter, "9d2c5a71e4b08f36c1a7d905e2b84f6a3c0e17d5");
  const app: Common = { principal: portal, ip: portalIp, ua: UA_SM, person: false };
  const tf: Common = { principal: ci, ip: ciIp, ua: TERRAFORM, person: false };
  const sweep: Common = { principal: portal, ip: portalIp, ua: UA_CURL, person: false };
  const stolen: Common = { principal: exporter, ip: atk, ua: UA_PY, keyName: exportKey, person: false };
  const swept: [string, string, number, Severity][] = [
    ["s7t08", "support-portal-session-key", 0.4, "medium"], ["s7t09", "crm-db-password", 0.5, "high"], ["s7t10", "smtp-relay-credentials", 0.6, "high"],
    ["s7t11", "partner-sftp-password", 0.7, "high"], ["s7t12", "ledger-export-sa-key", 0.8, "high"], ["s7t13", "jwt-signing-key", 0.9, "high"],
  ];
  return withIncident([
    benign(accessSecret("s7t01", T(-400), app, "support-portal-session-key", "4", { severity: "informational",
      description: `The service account support-portal read version 4 of the secret support-portal-session-key from the portal VM's address ${portalIp}.` }),
      "The portal reading its own session key when the service starts: its one secret, a pinned version number, the Secret Manager client library, the VM's own address."),
    benign(listSecrets("s7t02", T(-200), tf, { items: 23, severity: "low", description: `The service account ci-pipeline listed the project's secrets from the CI runners' address ${ciIp} through Terraform: 23 secrets.` }),
      "The nightly Terraform plan refreshing its state: the CI account, the runners' NAT address, the Terraform provider as the client."),
    benign(accessSecret("s7t03", T(-199.8), tf, "crm-db-password", "latest", { severity: "low", description: `ci-pipeline read the latest version of crm-db-password from ${ciIp} through Terraform.` }),
      "Terraform reading a secret its configuration declares as a data source, during the nightly plan."),
    benign(accessSecret("s7t04", T(-199.7), tf, "smtp-relay-credentials", "latest", { severity: "low", description: `ci-pipeline read the latest version of smtp-relay-credentials from ${ciIp} through Terraform.` }),
      "Terraform reading a secret its configuration declares as a data source, during the nightly plan."),
    benign(accessSecret("s7t05", T(-199.6), tf, "jwt-signing-key", "latest", { severity: "medium", detect: true, description: `ci-pipeline read the latest version of jwt-signing-key from ${ciIp} through Terraform, the third secret after listing them.` }),
      "The same pattern as the real case (a list of secrets followed by three or more different secrets read by one account in a short window), made by the nightly Terraform plan every night: the CI account, the runners' address, the Terraform client, and exactly the three secrets the infrastructure repository declares."),
    benign(g({ id: "s7t06", ts: T(-160), ...{ principal: exporter, ip: ciIp, ua: UA_GO, keyName: exportKey, person: false }, service: "storage.googleapis.com", method: "storage.objects.create", resource: `${bucketOf("rs-finance-exports")}/objects/ledger/2026-11-27.csv.gz`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.create", severity: "informational", description: `The service account svc-ledger-export, with its user-managed key, wrote ledger/2026-11-27.csv.gz into rs-finance-exports from the CI runners' address ${ciIp}.` }),
      "The nightly ledger export job: the export account with its own key, from the runners' address, writing the day's file."),
    listSecrets("s7t07", T(0), sweep, { items: 23, severity: "medium", mitre: "T1526", tactic: "Discovery",
      description: `support-portal listed the project's secrets from the portal VM's address ${portalIp} with curl: 23 secrets.` }),
    ...swept.map(([id, secret, min, severity], i) => accessSecret(id, T(min), sweep, secret, "latest", { severity, mitre: "T1555.006", tactic: "Credential Access", ...(i === 2 ? { detect: true } : {}),
      description: `support-portal read the latest version of ${secret} from ${portalIp} with curl.` })),
    listObjects("s7t14", T(9), stolen, "rs-finance-exports", { items: 331, severity: "high", mitre: "T1078.004", tactic: "Privilege Escalation",
      description: `svc-ledger-export, with its user-managed key, listed rs-finance-exports from ${atk} with a Python API client: 331 objects.` }),
    getObject("s7t15", T(10), stolen, "rs-finance-exports", "ledger/2026-11-27.csv.gz", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `svc-ledger-export read ledger/2026-11-27.csv.gz from rs-finance-exports from ${atk}.` }),
    getObject("s7t16", T(10.5), stolen, "rs-finance-exports", "ledger/2026-10-31-month-end.csv.gz", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `svc-ledger-export read ledger/2026-10-31-month-end.csv.gz from rs-finance-exports from ${atk}.` }),
  ], "inc:s7:secret-sweep");
}

function oldSecretVersionEnabled(): TelemetryEvent[] {
  const T = at("2026-11-29T21:50:00Z");
  const ops = "j.lee@rocketstack.io", eng = "m.ben-david@rocketstack.io", atk = "203.0.113.47";
  const mine: Common = { principal: ops, ip: atk, ua: gcloud("secrets.versions.access", "5e81c0d3") };
  return withIncident([
    benign(versionOp("s7s01", T(-520), { principal: eng, ip: OFFICE, ua: gcloud("secrets.versions.enable", "b7a2f416", "MACOSX") }, "Enable", "feature-flags-sdk-key", "3", { severity: "medium", detect: true,
      description: `${eng} enabled version 3 of the secret feature-flags-sdk-key from the office address ${OFFICE}.` }),
      "A rollback under change CHG0072611: the new SDK key was rejected by the vendor, so the engineer re-enabled the previous version from the office in working hours. A feature-flag key, not a database credential, and no read from anywhere new follows."),
    oktaSignIn({ companyId: CO, id: "s7s02", ts: T(0), user: ops, srcIp: atk, mfaUsed: true, factor: "OKTA_VERIFY_PUSH", asn: 14061, asOrg: "DigitalOcean, LLC", os: "Linux", browser: "CHROME",
      severity: "medium", mitre: "T1078.004", tactic: "Initial Access", description: `Okta sign-in for ${ops} from ${atk} (AS14061, a hosting provider) with an Okta Verify push.` }),
    g({ id: "s7s03", ts: T(4), ...mine, ua: gcloud("secrets.versions.list", "2f90a6c1"), service: "secretmanager.googleapis.com", method: `${SM}.ListSecretVersions`, resource: `${proj}/secrets/orders-db-password`, resourceType: "audited_resource", log: "data_access",
      permission: "secretmanager.versions.list", items: 7, severity: "low", mitre: "T1526", tactic: "Discovery", description: `${ops} listed the versions of the secret orders-db-password from ${atk}: 7 versions.` }),
    versionOp("s7s04", T(5), { ...mine, ua: gcloud("secrets.versions.enable", "c41d7e09") }, "Enable", "orders-db-password", "5", { severity: "high", mitre: "T1555.006", tactic: "Credential Access", detect: true,
      description: `${ops} enabled version 5 of orders-db-password from ${atk}. The current version is 7.` }),
    accessSecret("s7s05", T(5.5), mine, "orders-db-password", "5", { severity: "high", mitre: "T1555.006", tactic: "Credential Access", description: `${ops} read version 5 of orders-db-password from ${atk}.` }),
    accessSecret("s7s06", T(6), mine, "orders-db-password", "7", { severity: "high", mitre: "T1555.006", tactic: "Credential Access", description: `${ops} read version 7 of orders-db-password from ${atk}.` }),
    versionOp("s7s07", T(7), { ...mine, ua: gcloud("secrets.versions.disable", "08e3b5f2") }, "Disable", "orders-db-password", "5", { severity: "medium", mitre: "T1070", tactic: "Stealth",
      description: `${ops} disabled version 5 of orders-db-password again from ${atk}.` }),
  ], "inc:s7:old-version");
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. cloud-gcp-broad-binding-used
// ══════════════════════════════════════════════════════════════════════════════
const bindingAdd = (role: string, member: string) => ({
  "gcp.audit.service_data.policy_delta.binding_deltas[0].action": "ADD",
  "gcp.audit.service_data.policy_delta.binding_deltas[0].role": role,
  "gcp.audit.service_data.policy_delta.binding_deltas[0].member": member,
});

function editorForAgencyAccount(): TelemetryEvent[] {
  const T = at("2026-11-30T03:15:00Z");
  const admin = "n.shapiro@rocketstack.io";
  const agency = "m.ortega@brightlane-media.example", agencyOffice = "198.51.100.77", atk = "203.0.113.48";
  const usual: Common = { principal: agency, ip: agencyOffice, ua: UA_CONSOLE, person: false };
  const out: Common = { principal: agency, ip: atk, ua: UA_CONSOLE, person: false };
  const sync = sa("svc-campaign-sync"), keyHex = "6a0f3d92c7e41b58a2d9064f1c7e83b5d0a29c46";
  const ciTf: Common = { principal: sa("ci-pipeline"), ip: CI_EGRESS, ua: TERRAFORM, person: false };
  return withIncident([
    benign(g({ id: "d7t01", ts: T(-20200), principal: admin, ip: OFFICE, service: "storage.googleapis.com", method: "storage.setIamPermissions", resource: bucketOf("rs-campaign-assets"), resourceType: "gcs_bucket",
      permission: "storage.buckets.setIamPolicy", ua: gcloud("storage.buckets.add-iam-policy-binding", "4b7d19e0", "MACOSX"), severity: "medium", extra: bindingAdd("roles/storage.objectAdmin", `user:${agency}`),
      description: `${admin} set the IAM policy of the bucket rs-campaign-assets from the office: roles/storage.objectAdmin added for user:${agency}.` }),
      "The agency's access as the contract defines it (change CHG0072455): one bucket, the one the agency uploads campaign material to, granted from the office."),
    // The organization's own change, not attacker activity: context for the case (the root cause), from the office.
    { ...g({ id: "d7t02", ts: T(-20160), principal: admin, ip: OFFICE, service: "cloudresourcemanager.googleapis.com", method: "SetIamPolicy", resource: proj, resourceType: "project",
      permission: "resourcemanager.projects.setIamPolicy", ua: gcloud("projects.add-iam-policy-binding", "e30c5a87", "MACOSX"), severity: "high", extra: bindingAdd("roles/editor", `user:${agency}`),
      description: `${admin} set the IAM policy of the production project from the office: roles/editor added for user:${agency}.` }), is_baseline: true },
    benign(g({ id: "d7t03", ts: T(-1500), ...usual, service: "storage.googleapis.com", method: "storage.objects.create", resource: `${bucketOf("rs-campaign-assets")}/objects/2026-q4/winter-launch/hero-video-v3.mp4`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.create", severity: "informational", description: `${agency} uploaded 2026-q4/winter-launch/hero-video-v3.mp4 into rs-campaign-assets from ${agencyOffice}, in the Cloud Console.` }),
      "The agency doing its job: an upload of campaign material into its own bucket, from the agency's usual address."),
    benign(listObjects("d7t03b", T(-1499), usual, "rs-campaign-assets", { items: 64, severity: "informational",
      description: `${agency} listed rs-campaign-assets from ${agencyOffice}, in the Cloud Console: 64 objects.` }),
      "The Cloud Console listing the agency's own bucket after the upload, from the agency's usual address."),
    benign(listAccounts("d7t03c", T(-820), ciTf, { items: 14, severity: "low",
      description: `The service account ci-pipeline listed the project's service accounts from the CI runners' address ${CI_EGRESS} through Terraform: 14 accounts.` }),
      "The infrastructure pipeline refreshing its state before the quarterly key rotation: the CI account, the runners' NAT address, the Terraform provider."),
    benign(createKey("d7t03d", T(-819), ciTf, sa("svc-web-metrics"), "2e9b04c7f1a3d586b0c92e7f4a1d6c35e8b07f19", { severity: "low",
      description: `ci-pipeline created a key for the service account svc-web-metrics from the CI runners' address ${CI_EGRESS} through Terraform.` }),
      "The quarterly key rotation the infrastructure repository schedules: the CI account, the runners' NAT address, the Terraform provider as the client."),
    listBuckets("d7t04", T(0), out, { items: 17, severity: "medium", mitre: "T1078.004", tactic: "Initial Access", detect: true,
      description: `${agency} listed the project's buckets from ${atk}, in the Cloud Console: 17 buckets. The account's uploads come from ${agencyOffice}.` }),
    listObjects("d7t05", T(2), out, "rs-payroll-exports", { items: 36, severity: "high", mitre: "T1619", tactic: "Discovery", description: `${agency} listed rs-payroll-exports from ${atk}: 36 objects.` }),
    getObject("d7t06", T(3), out, "rs-payroll-exports", "2026/payroll-2026-10.csv", { severity: "high", mitre: "T1530", tactic: "Collection", description: `${agency} read 2026/payroll-2026-10.csv from rs-payroll-exports from ${atk}.` }),
    getObject("d7t07", T(3.5), out, "rs-payroll-exports", "2026/payroll-2026-11.csv", { severity: "high", mitre: "T1530", tactic: "Collection", description: `${agency} read 2026/payroll-2026-11.csv from rs-payroll-exports from ${atk}.` }),
    listAccounts("d7t08", T(6), out, { items: 14, severity: "medium", mitre: "T1087.004", tactic: "Discovery", description: `${agency} listed the project's service accounts from ${atk}: 14 accounts.` }),
    createKey("d7t09", T(8), out, sync, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence",
      description: `${agency} created a key for the service account svc-campaign-sync from ${atk}: a JSON key file that keeps working after the account's own access is removed.` }),
  ], "inc:d7:agency-editor");
}

function defaultComputeAccountEditor(): TelemetryEvent[] {
  const T = at("2026-12-01T00:40:00Z");
  const compute = "418772153604-compute@developer.gserviceaccount.com";
  const batchIp = "192.0.2.143";      // the batch VMs' NAT address
  const atk = "203.0.113.49";
  const job: Common = { principal: compute, ip: batchIp, ua: UA_GO, person: false };
  const out: Common = { principal: compute, ip: atk, ua: UA_CURL, person: false };
  const deploy = sa("svc-deploy"), keyHex = "f27b0c5d91a3e684b0d25c7f9e1a43d6c8b05e72";
  return withIncident([
    benign(g({ id: "d7s01", ts: T(-300), ...job, service: "storage.googleapis.com", method: "storage.objects.create", resource: `${bucketOf("rs-batch-output")}/objects/thumbnails/2026-11-30/part-0007.tar`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.create", severity: "informational", description: `The Compute Engine default service account wrote thumbnails/2026-11-30/part-0007.tar into rs-batch-output from the batch VMs' address ${batchIp}.` }),
      "The thumbnail batch job writing its output: the account the batch VMs run as, from their NAT address, with the storage client the job is built on."),
    benign(listObjects("d7s02", T(-299), job, "rs-batch-output", { items: 1840, severity: "informational", description: `The Compute Engine default service account listed rs-batch-output from ${batchIp}: 1,840 objects.` }),
      "The same batch job checking which parts it has already written."),
    listBuckets("d7s03", T(0), out, { items: 17, severity: "medium", mitre: "T1078.004", tactic: "Initial Access", detect: true,
      description: `The Compute Engine default service account listed the project's buckets from ${atk} with curl: 17 buckets. The batch job's calls come from ${batchIp}.` }),
    listAccounts("d7s04", T(1), out, { items: 14, severity: "medium", mitre: "T1087.004", tactic: "Discovery", description: `The Compute Engine default service account listed the project's service accounts from ${atk}: 14 accounts.` }),
    getObject("d7s05", T(3), out, "rs-infra-state", "prod/terraform.tfstate", { severity: "high", mitre: "T1552.001", tactic: "Credential Access", description: `The Compute Engine default service account read prod/terraform.tfstate from rs-infra-state from ${atk}.` }),
    createKey("d7s06", T(6), out, deploy, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence", description: `The Compute Engine default service account created a key for the service account svc-deploy from ${atk}.` }),
    listObjects("d7s07", T(9), { principal: deploy, ip: atk, ua: UA_CURL, keyName: keyOf(deploy, keyHex), person: false }, "rs-db-snapshots", { items: 58, severity: "high", mitre: "T1619", tactic: "Discovery",
      description: `svc-deploy, with the newly created key, listed rs-db-snapshots from ${atk}: 58 objects.` }),
  ], "inc:d7:default-compute");
}

export const CLOUD_ROUND7_GCP: AiStoryDef[] = ([
  { id: "cloud-gcp-gcloud-credential-used-outside", title: "Developer's Google Identity Calls Cloud APIs from the Address a Package Install Script Contacted",
    complexity: "core", family: "cloud-gcp-oauth-token-abuse", mode: "team", companies: [CO], seat: "developer", events: gcloudCredentialUsedOutside() },
  { id: "cloud-gcp-oauth-app-cloud-platform-scope", title: "Third-Party OAuth Application Granted the cloud-platform Scope, Then Acts as the User in the Project",
    complexity: "core", family: "cloud-gcp-oauth-token-abuse", mode: "solo", companies: [CO], events: oauthAppCloudPlatformScope() },
  { id: "cloud-gcp-portal-account-sweeps-secrets", title: "Support Portal Service Account Lists Every Secret and Reads Six of Them, Then a Stored Key Is Used from Outside",
    complexity: "core", family: "cloud-gcp-secret-manager-exposure", mode: "team", companies: [CO], events: portalAccountSweepsSecrets() },
  { id: "cloud-gcp-old-secret-version-enabled", title: "Disabled Version of a Database Secret Enabled, Read and Disabled Again After a Hosting-Address Sign-In",
    complexity: "core", family: "cloud-gcp-secret-manager-exposure", mode: "solo", companies: [CO], events: oldSecretVersionEnabled() },
  { id: "cloud-gcp-editor-for-agency-account", title: "Outside Agency Account with Editor on the Whole Project Reads Payroll Exports and Creates a Service Account Key",
    complexity: "foundation", family: "cloud-gcp-broad-binding-used", mode: "team", companies: [CO], events: editorForAgencyAccount() },
  { id: "cloud-gcp-default-compute-account-editor", title: "Compute Engine Default Service Account Used from Outside Lists the Project and Creates a Key",
    complexity: "foundation", family: "cloud-gcp-broad-binding-used", mode: "solo", companies: [CO], events: defaultComputeAccountEditor() },
] as AiStoryDef[]).map(s => ({ ...s, events: sameSeverityPerOperation(s.events) }));

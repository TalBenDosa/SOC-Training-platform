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
 *               every secret and reads nine in a minute; one holds a service-account key, used later from outside.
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
import { makeSha256 } from "@/lib/sim/iocs";
import { makeCtx } from "@/lib/logs/native/ctx";
import { benign, withIncident } from "../ai-stories/wave4-shared";
import { at, CO, g, gcloud, keyOf, newKey, OFFICE, PROJ, sa, UA_PY } from "./gcp-shared";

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
  const script = "C:\\Users\\t.levy\\src\\billing-tools\\node_modules\\table-fmt-lite\\scripts\\postinstall.js";
  return withIncident([
    benign(listAccounts("o7t02", T(-140), { principal: remote, ip: home, ua: gcloud("iam.service-accounts.list", "0d4a7be2", "MACOSX") }, { items: 14, severity: "medium", detect: true,
      description: `${remote} listed the project's service accounts from ${home} with the gcloud CLI on macOS.` }),
      "The same rule as the real case (a user calling Cloud APIs from outside the office), on an engineer's registered work-from-home day: a residential address in her own city, her interactive gcloud CLI on her Mac, and one routine listing with nothing read or created after it."),
    benign(listObjects("o7t03", T(-30), own, "rs-billing-tools-dev", { items: 48, severity: "informational",
      description: `${dev} listed rs-billing-tools-dev from the office address ${OFFICE} with the gcloud CLI on Windows.` }),
      "The developer's own work: the gcloud CLI on the workstation, from the office, on the team's development bucket."),
    csProcess({ companyId: CO, id: "o7t04", ts: T(0), host: ws, user: dev, pid: 7412, processName: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe", parentName: "cmd.exe", parentPid: 7388,
      cmdline: `node "${script}"`, signed: true, severity: "low", mitre: "T1195.002", tactic: "Initial Access",
      description: `node.exe ran the install script of the npm package table-fmt-lite on ${ws}, started by cmd.exe during a package install in the billing-tools repository.` }),
    csNetwork({ companyId: CO, id: "o7t05", ts: T(0.2), host: ws, user: dev, remoteIp: atk, remotePort: 443, application: "tls", domain: "stats.table-fmt-lite.example",
      processName: "node.exe", processPath: "C:\\Program Files\\nodejs\\node.exe", cmdline: `node "${script}"`, pid: 7412, parentName: "cmd.exe", parentPid: 7388, bytesOut: 6_412, bytesIn: 388,
      severity: "medium", mitre: "T1041", tactic: "Exfiltration", description: `The install script's node.exe on ${ws} sent about 6 KB to ${atk} (stats.table-fmt-lite.example) over TLS and received 388 bytes.` }),
    listAccounts("o7t06", T(34), out, { items: 14, severity: "high", mitre: "T1550.001", tactic: "Lateral Movement", detect: true,
      description: `${dev} listed the project's service accounts from ${atk} with a Python API client.` }),
    benign(getObject("o7t07", T(35), own, "rs-billing-tools-dev", "fixtures/invoices-sample.json", { severity: "informational",
      description: `${dev} read fixtures/invoices-sample.json from rs-billing-tools-dev from the office address ${OFFICE} with the gcloud CLI on Windows.` }),
      "The developer at the workstation, one minute after the same identity was used from outside: the office address and the gcloud client, where the outside calls use a Python client."),
    listBuckets("o7t08", T(36), out, { items: 17, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${dev} listed the project's buckets from ${atk}: 17 buckets.` }),
    listObjects("o7t09", T(38), out, "rs-customer-contracts", { items: 212, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${dev} listed rs-customer-contracts from ${atk}: 212 objects.` }),
    getObject("o7t10", T(39), out, "rs-customer-contracts", "2026/signed/msa-northwind-2026.pdf", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `${dev} read 2026/signed/msa-northwind-2026.pdf from rs-customer-contracts from ${atk}.` }),
    getObject("o7t11", T(39.5), out, "rs-customer-contracts", "2026/signed/pricing-annex-q4.xlsx", { severity: "high", mitre: "T1530", tactic: "Collection",
      description: `${dev} read 2026/signed/pricing-annex-q4.xlsx from rs-customer-contracts from ${atk}.` }),
    createKey("o7t12", T(44), out, reporting, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence",
      description: `${dev} created a key for the service account svc-reporting from ${atk}: a JSON key file that keeps working after the user's own sessions are revoked.` }),
    listObjects("o7t13", T(49), { principal: reporting, ip: atk, ua: UA_PY, keyName: keyOf(reporting, keyHex), person: false }, "rs-customer-contracts", { items: 212, severity: "high", mitre: "T1078.004", tactic: "Persistence",
      description: `svc-reporting, with the key created five minutes earlier, listed rs-customer-contracts from ${atk}.` }),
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
    gws({ id: "o7s02", ts: T(0), user, ip: OFFICE, app: "token", eventType: "auth", eventName: "authorize",
      params: { app_name: "Cloud Quota Assistant", client_id: client, client_type: "WEB", scope: [`${SCOPE}cloud-platform`, `${SCOPE}userinfo.email`, "openid"] }, severity: "high", mitre: "T1528", tactic: "Credential Access",
      description: `${user} authorized the OAuth application Cloud Quota Assistant from the office: scopes cloud-platform (see, edit, configure and delete Google Cloud data), userinfo.email and openid.` }),
    listAccounts("o7s03", T(4), app, { items: 14, severity: "high", mitre: "T1550.001", tactic: "Lateral Movement", detect: true,
      description: `${user} listed the project's service accounts from ${appIp} through the OAuth client ${client.slice(0, 12)}..., four minutes after authorizing it.` }),
    listBuckets("o7s04", T(5), app, { items: 17, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${user} listed the project's buckets from ${appIp} through the same OAuth client: 17 buckets.` }),
    listObjects("o7s05", T(6), app, "rs-web-release-bundles", { items: 133, severity: "medium", mitre: "T1619", tactic: "Discovery", description: `${user} listed rs-web-release-bundles from ${appIp} through the same OAuth client: 133 objects.` }),
    getObject("o7s06", T(7), app, "rs-web-release-bundles", "config/prod/runtime-env.json", { severity: "high", mitre: "T1552.001", tactic: "Credential Access",
      description: `${user} read config/prod/runtime-env.json from rs-web-release-bundles from ${appIp} through the same OAuth client.` }),
    createKey("o7s07", T(11), app, builds, keyHex, { severity: "critical", mitre: "T1098.001", tactic: "Persistence",
      description: `${user} created a key for the service account svc-web-builds from ${appIp} through the same OAuth client.` }),
  ], "inc:o7:oauth-app");
}

export const CLOUD_ROUND7_GCP: AiStoryDef[] = [
  { id: "cloud-gcp-gcloud-credential-used-outside", title: "Developer's Google Identity Calls Cloud APIs from the Address a Package Install Script Contacted",
    complexity: "core", family: "cloud-gcp-oauth-token-abuse", mode: "team", companies: [CO], seat: "developer", events: gcloudCredentialUsedOutside() },
  { id: "cloud-gcp-oauth-app-cloud-platform-scope", title: "Third-Party OAuth Application Granted the cloud-platform Scope, Then Acts as the User in the Project",
    complexity: "core", family: "cloud-gcp-oauth-token-abuse", mode: "solo", companies: [CO], events: oauthAppCloudPlatformScope() },
];

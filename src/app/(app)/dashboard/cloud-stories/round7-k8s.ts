/**
 * Cloud round 7, Kubernetes on Google Cloud (GKE): one family, a single-player and a Team Training variant that share
 * no person, outside address, namespace, pod, bucket or plot.
 *
 *  cloud-gke-workload-compromise  cluster credentials that end in a Google identity
 *    - team  cloud-gke-ci-token-pod-exec          the CI deployer's Kubernetes service-account token, used against the
 *            cluster endpoint from outside, lists pods, is refused the secrets, opens an exec session in a pod whose
 *            service account is bound to a Google service account (Workload Identity Federation for GKE), and that
 *            Google account then reads a bucket from the same outside address.
 *    - solo  cloud-gke-hostpath-pod-node-account  an engineer's Google identity, after a sign-in from a hosting address,
 *            creates a node debugging pod (host namespaces, the node's filesystem under /host); the node pool's service
 *            account is then used from outside.
 *
 * Effects only. Kubernetes rows are the audit.k8s.io/v1 Event (card docs/log-schemas/k8s-audit.md) through k8sAudit;
 * the cloud side is Cloud Audit Logs through g(). Levels follow the GKE audit policy: get / list and everything on
 * secrets and token requests at Metadata, other writes at RequestResponse. What is typed inside an exec session and
 * the token a pod fetches from the metadata server are in neither log.
 * Research and evidence: docs/team-stories/round7-gcp/cloud-gke-workload-compromise/.
 */
import type { EventType, Severity, TelemetryEvent } from "@/lib/sim/types";
import type { AiStoryDef } from "../ai-stories/wave2";
import { k8sAudit } from "@/lib/sim/emitters/kubernetes";
import { oktaSignIn } from "@/lib/sim/emitters/okta";
import { benign, sameSeverityPerOperation, withIncident } from "../ai-stories/wave4-shared";
import { at, CI_EGRESS, CO, g, gcloud, OFFICE, PROJ, sa } from "./gcp-shared";

/** The production cluster's Cloud NAT address: what Google APIs see when a pod calls them. */
const CLUSTER_EGRESS = "192.0.2.140";
const KUBECTL = (os: string) => `kubectl/v1.30.5 (${os}) kubernetes/74e84a9`;
const UA_GO_STORAGE = "gcloud-golang-storage/1.43.0 gl-go/1.22.7 gccl/1.43.0,gzip(gfe)";
const UA_CURL = "curl/8.5.0,gzip(gfe)";

/** One Kubernetes audit event. `groups` are the authenticated groups of the caller, in the order the API server prints them. */
function k(o: {
  id: string; ts: string; verb: string; resource: string; subresource?: string; apiGroup?: string; namespace?: string; name?: string;
  username: string; groups: string[]; ip: string; ua: string; code: number; uri: string; level: "Metadata" | "RequestResponse";
  eventType: EventType; forbidden?: string; reason?: string; body?: Record<string, string | number | boolean>;
  severity: Severity; mitre?: string; tactic?: string; description: string; detect?: boolean;
}): TelemetryEvent {
  const e = k8sAudit({
    companyId: CO, id: o.id, ts: o.ts, verb: o.verb, resource: o.resource, subresource: o.subresource, namespace: o.namespace, name: o.name,
    username: o.username, srcIp: o.ip, userAgent: o.ua, responseCode: o.code, requestUri: o.uri, eventType: o.eventType,
    severity: o.severity, mitre: o.mitre, tactic: o.tactic, description: o.description,
    extra: {
      "kubernetes.audit.level": o.level,
      ...(o.apiGroup ? { "kubernetes.audit.objectRef.apiGroup": o.apiGroup } : {}),
      ...Object.fromEntries(o.groups.map((grp, i) => [`kubernetes.audit.user.groups[${i}]`, grp])),
      ...(o.forbidden ? { "kubernetes.audit.responseStatus.status": "Failure", "kubernetes.audit.responseStatus.reason": "Forbidden", "kubernetes.audit.responseStatus.message": o.forbidden } : {}),
      ...(o.reason ? { "kubernetes.audit.annotations.authorization.k8s.io/reason": o.reason } : {}),
      ...(o.body ?? {}),
    },
  });
  return o.detect ? { ...e, is_detection: true } : e;
}
const ksa = (ns: string, name: string) => ({ username: `system:serviceaccount:${ns}:${name}`, groups: ["system:serviceaccounts", `system:serviceaccounts:${ns}`, "system:authenticated"] });
const person = (email: string) => ({ username: email, groups: ["system:authenticated"] });
const execUri = (ns: string, pod: string, container: string) => `/api/v1/namespaces/${ns}/pods/${pod}/exec?command=sh&container=${container}&stdin=true&stdout=true&tty=true`;

// ══════════════════════════════════════════════════════════════════════════════
// team: cloud-gke-ci-token-pod-exec
// ══════════════════════════════════════════════════════════════════════════════
function ciTokenPodExec(): TelemetryEvent[] {
  const T = at("2026-11-24T01:20:00Z");
  const atk = "203.0.113.41";
  const deployer = ksa("ci", "deployer");
  const sre = "n.shapiro@rocketstack.io", platform = "j.lee@rocketstack.io", dev = "s.amir@rocketstack.io";
  const gsa = sa("ledger-sync");
  const pod = "ledger-sync-5c8d9b7f64-q7v2k", shopPod = "checkout-api-6d9f7c5b8-x2m4q";
  const bucket = "projects/_/buckets/rs-ledger-exports";
  const edit = "RBAC: allowed by ClusterRoleBinding \"ci-deployer\" of ClusterRole \"ci-deployer\" to ServiceAccount \"deployer/ci\"";
  return withIncident([
    // The mapping the whole case turns on: which Google identity the ledger-sync pods carry.
    { ...g({ id: "k7c01", ts: T(-1500), principal: platform, ip: OFFICE, service: "iam.googleapis.com", method: "google.iam.admin.v1.SetIAMPolicy", resource: `projects/-/serviceAccounts/${gsa}`, resourceType: "service_account",
      permission: "iam.serviceAccounts.setIamPolicy", ua: gcloud("iam.service-accounts.add-iam-policy-binding", "2c9e41b7", "MACOSX"), severity: "low",
      extra: { "gcp.audit.request.policy.bindings[0].role": "roles/iam.workloadIdentityUser", "gcp.audit.request.policy.bindings[0].members[0]": `serviceAccount:${PROJ}.svc.id.goog[payments/ledger-sync]` },
      description: `${platform} set the IAM policy of the service account ledger-sync from the office: roles/iam.workloadIdentityUser for the Kubernetes service account ledger-sync in the namespace payments.` }), is_baseline: true },
    benign(k({ id: "k7c02", detect: true, ts: T(-380), verb: "create", resource: "pods", subresource: "exec", namespace: "shop", name: shopPod, ...person(sre), ip: OFFICE, ua: KUBECTL("darwin/arm64"),
      code: 101, uri: execUri("shop", shopPod, "api"), level: "RequestResponse", eventType: "k8s_exec", severity: "high",
      reason: "RBAC: allowed by ClusterRoleBinding \"sre-cluster-admin\" of ClusterRole \"cluster-admin\" to Group \"sre-oncall@rocketstack.io\"",
      description: `Exec session opened in the pod ${shopPod} (namespace shop, container api) by ${sre} from the office address ${OFFICE}, with kubectl on macOS.` }),
      "The on-call SRE debugging the checkout latency incident INC0094502: a named engineer's own Google identity, from the office, in a pod of the service the incident is about. An exec from an address outside the cluster, as the office is, is what the real case looks like too."),
    benign(k({ id: "k7c03", ts: T(-200), verb: "patch", resource: "deployments", apiGroup: "apps", namespace: "shop", name: "checkout-api", ...deployer, ip: CI_EGRESS, ua: KUBECTL("linux/amd64"),
      code: 200, uri: "/apis/apps/v1/namespaces/shop/deployments/checkout-api?fieldManager=kubectl-client-side-apply&fieldValidation=Strict", level: "RequestResponse", eventType: "cloud_api_call", severity: "low", reason: edit,
      body: { "kubernetes.audit.requestObject.spec.template.spec.containers[0].name": "api", "kubernetes.audit.requestObject.spec.template.spec.containers[0].image": "europe-west1-docker.pkg.dev/build-artifacts-4410/shop/checkout-api:2026.11.23-3",
        "kubernetes.audit.responseObject.kind": "Deployment", "kubernetes.audit.responseObject.apiVersion": "apps/v1", "kubernetes.audit.responseObject.metadata.name": "checkout-api", "kubernetes.audit.responseObject.metadata.namespace": "shop" },
      description: `The CI service account deployer (namespace ci) patched the deployment checkout-api in shop from the CI runners' address ${CI_EGRESS}: a new image tag.` }),
      "The evening release: the deployer account doing the one thing it exists for, from the CI runners' NAT address, with the image tag of the merged release."),
    benign(g({ id: "k7c04", ts: T(-90), principal: gsa, ip: CLUSTER_EGRESS, service: "storage.googleapis.com", method: "storage.objects.create", resource: `${bucket}/objects/2026/11/23/ledger-2026-11-23.parquet`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.create", ua: UA_GO_STORAGE, person: false, severity: "informational",
      description: `The service account ledger-sync wrote 2026/11/23/ledger-2026-11-23.parquet into rs-ledger-exports from the cluster's NAT address ${CLUSTER_EGRESS}.` }),
      "The ledger-sync job's own nightly export: the workload's Google identity writing today's file from the cluster's NAT address with the Go storage client it is built on."),
    benign(g({ id: "k7c04b", ts: T(-89.5), principal: gsa, ip: CLUSTER_EGRESS, service: "storage.googleapis.com", method: "storage.objects.list", resource: bucket, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.list", ua: UA_GO_STORAGE, items: 95, person: false, severity: "informational",
      description: `The service account ledger-sync listed rs-ledger-exports from the cluster's NAT address ${CLUSTER_EGRESS}: 95 objects.` }),
      "The same nightly job checking its export landed: the workload's own identity, the cluster's NAT address, the Go storage client."),
    benign(k({ id: "k7c04c", ts: T(-60), verb: "list", resource: "secrets", namespace: "payments", ...person(dev), ip: OFFICE, ua: KUBECTL("darwin/arm64"), code: 403, uri: "/api/v1/namespaces/payments/secrets?limit=500", level: "Metadata", eventType: "cloud_api_call",
      forbidden: `secrets is forbidden: User "${dev}" cannot list resource "secrets" in API group "" in the namespace "payments"`, severity: "medium",
      description: `${dev} asked for the secrets of the namespace payments from the office address ${OFFICE} and was refused (403 Forbidden).` }),
      "A developer running kubectl get secrets against the wrong namespace from the office: his role covers the shop namespace only, the API server refused, and nothing follows it."),
    k({ id: "k7c05", ts: T(0), verb: "list", resource: "pods", ...deployer, ip: atk, ua: KUBECTL("linux/amd64"), code: 200, uri: "/api/v1/pods?limit=500", level: "Metadata", eventType: "cloud_api_call",
      severity: "medium", mitre: "T1613", tactic: "Discovery", reason: edit,
      description: `The CI service account deployer listed the pods of every namespace from ${atk}. Its releases come from the CI runners' address ${CI_EGRESS}.` }),
    k({ id: "k7c06", ts: T(0.5), verb: "list", resource: "secrets", namespace: "payments", ...deployer, ip: atk, ua: KUBECTL("linux/amd64"), code: 403, uri: "/api/v1/namespaces/payments/secrets?limit=500", level: "Metadata", eventType: "cloud_api_call",
      forbidden: "secrets is forbidden: User \"system:serviceaccount:ci:deployer\" cannot list resource \"secrets\" in API group \"\" in the namespace \"payments\"",
      severity: "medium", mitre: "T1552.007", tactic: "Credential Access",
      description: `deployer asked for the secrets of the namespace payments from ${atk} and was refused (403 Forbidden).` }),
    k({ id: "k7c07", ts: T(1), verb: "list", resource: "pods", namespace: "payments", ...deployer, ip: atk, ua: KUBECTL("linux/amd64"), code: 200, uri: "/api/v1/namespaces/payments/pods?limit=500", level: "Metadata", eventType: "cloud_api_call",
      severity: "low", mitre: "T1613", tactic: "Discovery", reason: edit,
      description: `deployer listed the pods of the namespace payments from ${atk}.` }),
    k({ id: "k7c08", detect: true, ts: T(3), verb: "create", resource: "pods", subresource: "exec", namespace: "payments", name: pod, ...deployer, ip: atk, ua: KUBECTL("linux/amd64"),
      code: 101, uri: execUri("payments", pod, "sync"), level: "RequestResponse", eventType: "k8s_exec", severity: "high", mitre: "T1609", tactic: "Execution", reason: edit,
      description: `Exec session opened in the pod ${pod} (namespace payments, container sync) by the CI service account deployer from ${atk}, with kubectl on Linux.` }),
    g({ id: "k7c09", ts: T(6), principal: gsa, ip: atk, service: "storage.googleapis.com", method: "storage.objects.list", resource: bucket, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.list", ua: UA_CURL, items: 96, person: false, severity: "high", mitre: "T1619", tactic: "Discovery",
      description: `The service account ledger-sync listed rs-ledger-exports from ${atk} with curl: 96 objects. Its nightly writes come from the cluster's NAT address ${CLUSTER_EGRESS}.` }),
    g({ id: "k7c10", ts: T(7), principal: gsa, ip: atk, service: "storage.googleapis.com", method: "storage.objects.get", resource: `${bucket}/objects/2026/10/ledger-2026-10-31.parquet`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.get", ua: UA_CURL, person: false, severity: "high", mitre: "T1530", tactic: "Collection",
      description: `ledger-sync read 2026/10/ledger-2026-10-31.parquet from rs-ledger-exports from ${atk}.` }),
    g({ id: "k7c11", ts: T(7.5), principal: gsa, ip: atk, service: "storage.googleapis.com", method: "storage.objects.get", resource: `${bucket}/objects/2026/11/23/ledger-2026-11-23.parquet`, resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.get", ua: UA_CURL, person: false, severity: "high", mitre: "T1530", tactic: "Collection",
      description: `ledger-sync read 2026/11/23/ledger-2026-11-23.parquet, the file the job wrote that night, from ${atk}.` }),
    k({ id: "k7c12", ts: T(12), verb: "create", resource: "serviceaccounts", subresource: "token", namespace: "payments", name: "ledger-sync", ...deployer, ip: atk, ua: KUBECTL("linux/amd64"),
      code: 201, uri: "/api/v1/namespaces/payments/serviceaccounts/ledger-sync/token", level: "Metadata", eventType: "cloud_api_call", severity: "high", mitre: "T1528", tactic: "Credential Access", reason: edit,
      description: `deployer requested a token for the Kubernetes service account ledger-sync in payments from ${atk}: a credential for that workload's identity that needs no exec session.` }),
  ], "inc:k7:ci-token-exec");
}

// ══════════════════════════════════════════════════════════════════════════════
// solo: cloud-gke-hostpath-pod-node-account
// ══════════════════════════════════════════════════════════════════════════════
function hostpathPodNodeAccount(): TelemetryEvent[] {
  const T = at("2026-11-25T20:40:00Z");
  const eng = "m.ben-david@rocketstack.io", dev = "t.levy@rocketstack.io";
  const atk = "203.0.113.42", useIp = "203.0.113.43";
  const nodeSa = sa("gke-prod-nodes");
  const nodeA = "gke-rs-prod-pool-1-5f3a9c2e-x7k4", nodeB = "gke-rs-prod-pool-1-5f3a9c2e-b91t";
  const dbgA = `node-debugger-${nodeA}-m2c9t`, dbgB = `node-debugger-${nodeB}-pdx84`;
  const admin = "RBAC: allowed by ClusterRoleBinding \"platform-admins\" of ClusterRole \"cluster-admin\" to Group \"platform-eng@rocketstack.io\"";
  const debugPod = (id: string, min: number, who: string, ip: string, os: string, node: string, pod: string, description: string, sev: Severity, tag?: { mitre: string; tactic: string }) => k({
    id, ts: T(min), verb: "create", resource: "pods", namespace: "default", name: pod, ...person(who), ip, ua: KUBECTL(os), code: 201, uri: "/api/v1/namespaces/default/pods", level: "RequestResponse",
    eventType: "k8s_pod_create", severity: sev, reason: admin, ...(tag ?? {}), description,
    body: {
      "kubernetes.audit.requestObject.metadata.name": pod, "kubernetes.audit.requestObject.metadata.namespace": "default",
      "kubernetes.audit.requestObject.spec.nodeName": node, "kubernetes.audit.requestObject.spec.hostNetwork": true, "kubernetes.audit.requestObject.spec.hostPID": true, "kubernetes.audit.requestObject.spec.hostIPC": true,
      "kubernetes.audit.requestObject.spec.containers[0].name": "debugger", "kubernetes.audit.requestObject.spec.containers[0].image": "ubuntu",
      "kubernetes.audit.requestObject.spec.containers[0].volumeMounts[0].name": "host-root", "kubernetes.audit.requestObject.spec.containers[0].volumeMounts[0].mountPath": "/host",
      "kubernetes.audit.requestObject.spec.volumes[0].name": "host-root", "kubernetes.audit.requestObject.spec.volumes[0].hostPath.path": "/",
      "kubernetes.audit.responseObject.kind": "Pod", "kubernetes.audit.responseObject.apiVersion": "v1", "kubernetes.audit.responseObject.metadata.name": pod, "kubernetes.audit.responseObject.status.phase": "Pending",
    },
  });
  return withIncident([
    benign({ ...debugPod("k7h01", -310, dev, OFFICE, "darwin/arm64", nodeB, dbgB,
      `${dev} created the pod ${dbgB} in default from the office address ${OFFICE}: host network, PID and IPC namespaces, the node's filesystem mounted at /host, on the node ${nodeB}.`, "high"), is_detection: true },
      "A node debugging pod (kubectl debug node) for the disk-pressure ticket INC0094533 on that node: created from the office in working hours by the engineer assigned to the ticket, deleted when the work ended, and no cloud identity of the node used from anywhere new."),
    oktaSignIn({ companyId: CO, id: "k7h02", ts: T(0), user: eng, srcIp: atk, mfaUsed: true, factor: "OKTA_VERIFY_PUSH", asn: 9009, asOrg: "M247 Europe SRL", os: "Linux", browser: "CHROME",
      severity: "medium", mitre: "T1078.004", tactic: "Initial Access", description: `Okta sign-in for ${eng} from ${atk} (AS9009, a hosting provider) with an Okta Verify push.` }),
    k({ id: "k7h03", ts: T(5), verb: "list", resource: "nodes", ...person(eng), ip: atk, ua: KUBECTL("linux/amd64"), code: 200, uri: "/api/v1/nodes?limit=500", level: "Metadata", eventType: "cloud_api_call",
      severity: "low", mitre: "T1613", tactic: "Discovery", reason: admin, description: `${eng} listed the cluster's nodes from ${atk}.` }),
    { ...debugPod("k7h04", 7, eng, atk, "linux/amd64", nodeA, dbgA,
      `${eng} created the pod ${dbgA} in default from ${atk}: host network, PID and IPC namespaces, the node's filesystem mounted at /host, on the node ${nodeA}.`, "high", { mitre: "T1610", tactic: "Execution" }), is_detection: true },
    g({ id: "k7h05", ts: T(15), principal: nodeSa, ip: useIp, service: "storage.googleapis.com", method: "storage.buckets.list", resource: `projects/${PROJ}`, resourceType: "project", log: "data_access",
      permission: "storage.buckets.list", granted: false, ua: UA_CURL, person: false, severity: "medium", mitre: "T1619", tactic: "Discovery",
      description: `The node pool's service account gke-prod-nodes asked for the project's bucket list from ${useIp} and was denied (PERMISSION_DENIED).` }),
    g({ id: "k7h06", ts: T(16), principal: nodeSa, ip: useIp, service: "storage.googleapis.com", method: "storage.objects.list", resource: "projects/_/buckets/rs-deploy-artifacts", resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.list", ua: UA_CURL, items: 340, person: false, severity: "high", mitre: "T1619", tactic: "Discovery",
      description: `gke-prod-nodes listed the bucket rs-deploy-artifacts from ${useIp} with curl: 340 objects.` }),
    g({ id: "k7h07", ts: T(17), principal: nodeSa, ip: useIp, service: "storage.googleapis.com", method: "storage.objects.get", resource: "projects/_/buckets/rs-deploy-artifacts/objects/helm/prod/values-prod.yaml", resourceType: "gcs_bucket", log: "data_access",
      permission: "storage.objects.get", ua: UA_CURL, person: false, severity: "high", mitre: "T1552.001", tactic: "Credential Access",
      description: `gke-prod-nodes read helm/prod/values-prod.yaml from rs-deploy-artifacts from ${useIp}.` }),
    k({ id: "k7h08", ts: T(21), verb: "delete", resource: "pods", namespace: "default", name: dbgA, ...person(eng), ip: atk, ua: KUBECTL("linux/amd64"), code: 200, uri: `/api/v1/namespaces/default/pods/${dbgA}`, level: "RequestResponse", eventType: "k8s_pod_delete",
      severity: "medium", mitre: "T1070", tactic: "Stealth", reason: admin,
      body: { "kubernetes.audit.requestObject.kind": "DeleteOptions", "kubernetes.audit.requestObject.apiVersion": "v1", "kubernetes.audit.requestObject.gracePeriodSeconds": 0,
        "kubernetes.audit.responseObject.kind": "Pod", "kubernetes.audit.responseObject.apiVersion": "v1", "kubernetes.audit.responseObject.metadata.name": dbgA },
      description: `${eng} deleted the pod ${dbgA} from ${atk}.` }),
  ], "inc:k7:node-debug-pod");
}

export const CLOUD_ROUND7_K8S: AiStoryDef[] = ([
  { id: "cloud-gke-ci-token-pod-exec", title: "CI Deployer Token Used from Outside Opens a Shell in a GKE Pod, Then the Pod's Google Identity Reads a Bucket",
    complexity: "core", family: "cloud-gke-workload-compromise", mode: "team", companies: [CO], events: ciTokenPodExec() },
  { id: "cloud-gke-hostpath-pod-node-account", title: "Node Debugging Pod Created After a Hosting-Address Sign-In, Then the Node Pool's Service Account Used from Outside",
    complexity: "core", family: "cloud-gke-workload-compromise", mode: "solo", companies: [CO], events: hostpathPodNodeAccount() },
] as AiStoryDef[]).map(s => ({ ...s, events: sameSeverityPerOperation(s.events) }));

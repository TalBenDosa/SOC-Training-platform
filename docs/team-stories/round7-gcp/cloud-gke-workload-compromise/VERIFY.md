# Verification: cloud-gke-workload-compromise

Rendered with the story pinned: `buildTeamTimeline("nexacorp", "medium", seed, "cloud-gke-ci-token-pod-exec", ...,
env {azure, linux, gcp, k8s})`, each story row printed as its native record and read top to bottom. The solo twin
was rendered with `instantiateStory` on rocketstack.

## Level 1: each log on its own

| Row(s) | Check | Result |
|---|---|---|
| all Kubernetes rows | `audit.k8s.io/v1` Event fields: kind, apiVersion, level, auditID, stage, requestURI, verb, user{username, groups}, sourceIPs[], userAgent, objectRef{resource, namespace, name, subresource, apiGroup, apiVersion}, responseStatus, timestamps, annotations | all real fields (Kubernetes audit reference). Zero `validateNative` violations |
| exec rows | exec is `verb: create` on `objectRef.resource: pods`, `subresource: exec`, response 101, command in the request URI | matches card K1. The emitter's older habit of writing `resource: "pods/exec"` was not followed |
| list rows | `level: Metadata`, no request or response object | GKE audit policy: get, list and watch at Metadata |
| secrets 403 | `responseStatus` status Failure, reason Forbidden, code 403, message in the API server's wording; decision `forbid`, empty reason | matches card K5 |
| token request | `create` on `serviceaccounts`, subresource `token`, Metadata level | Kubernetes RBAC good practices ("create rights on serviceaccounts/token"); GKE policy puts token and secret resources at Metadata |
| patch, pod create, pod delete | `level: RequestResponse` with request and response objects | GKE audit policy: writes at RequestResponse |
| debug pod spec | hostNetwork, hostPID, hostIPC, host root at `/host`, name `node-debugger-<node>-<suffix>` | Kubernetes "debugging a node with kubectl" page |
| service-account usernames | `system:serviceaccount:<ns>:<name>`, groups `system:serviceaccounts`, `system:serviceaccounts:<ns>`, `system:authenticated` | Kubernetes service accounts admin page |
| binding row | `google.iam.admin.v1.SetIAMPolicy` (this spelling), `iam.googleapis.com`, resource type `service_account`, member `serviceAccount:PROJECT.svc.id.goog[NS/KSA]`, role `roles/iam.workloadIdentityUser` | IAM audit log examples; GKE Workload Identity how-to |
| storage rows | `storage.objects.list / get / create`, Data Access log, `authorizationInfo.resource`, bucket resource labels | card GC4 and the AuditLog reference |
| denied bucket list (solo) | `status.code 7`, `granted: false`, severity ERROR | card GC6 |

Found and fixed while rendering: the authored project id inside nested request values (the Workload Identity member)
rendered as `nexacorp-platform-prod` while every other field carried the tenant's project id. The `gcp_audit` module
now applies the same project swap to nested `request` and `metadata` values. This also corrects round-6 rows that
carry a project path in a request or metadata value.

## Level 2: the logs as a story

- **Can a Tier-1 find the first sign without the answer, and is the look-alike a real trap?** Yes. Two alerts of the
  same rule arrive in one shift with identical shape. Nothing in the raw record marks either. The difference is who
  (a person's email against a CI service account), from where (office against an address seen nowhere else) and why
  (an incident ticket against nothing).
- **Is every step provable from rows, and do pivots match?** Yes. In the rendered timeline the outside address is one
  value (`203.0.113.52` in the read render) in all five Kubernetes attack rows and all three Cloud Audit rows. The
  binding row's member reads `serviceAccount:<tenant project>.svc.id.goog[payments/ledger-sync]` and its resource is
  the same `ledger-sync@<tenant project>` principal the storage rows carry.
- **Is the order physically possible?** Token in use (0), probing (0.5 to 1), exec (3), Google identity used (6 to
  7.5), workload token requested (12). The Google identity appears only after the exec. Gaps of 30 seconds to a few
  minutes fit a person at a terminal.
- **Does any row contradict another?** No. One address for the outside caller, one user agent per client (kubectl on
  Linux for the caller, kubectl on macOS for the SRE, the Go storage client for the workload, curl for the outside
  use). The deployer is refused `list secrets` and is allowed by a role named `ci-deployer`, not by the built-in
  `edit` role (which would allow reading secrets and contradict the 403).
- **Is anything claimed that no row shows?** The row descriptions state only what the record shows. The pod's
  Kubernetes service account is not in the exec event; the story relies on the workload's naming and the binding row,
  and STORY.md says so.
- **Would the real product raise this alert?** Security Command Center's Event Threat Detection has an exec rule only
  for system pods ("Execution: Suspicious Exec or Attach to a System Pod"), so no vendor finding is shown. The alert
  is the SOC's own rule on the audit stream (exec from a non-cluster address), which is why it also fires on the
  office exec.

Limits accepted and recorded in `evidence.json` under `unverified`: the audit level printed on an exec event under the
GKE policy, how a Workload Identity call names the federated identity in `authenticationInfo` (left out), the
`resourceName` form of service-account entries (email form, the platform's convention; Google prints the numeric id),
and kubectl's exec transport (kubectl 1.30 is used so the documented `create` verb applies).

Found, not fixed (outside this change): when the engine re-draws the victim of a solo story, an Okta row's
`actor.displayName` keeps the authored person's name while `actor.alternateId` changes. The same happens in the
round-6 Google Cloud solo stories.

## Team render

`cloud-gke-ci-token-pod-exec` pinned in a named organization (template tenant, default products). One block per story row, in feed order: row id, feed time, native source and record kind, expected verdict, alert flag; then the native record (long records cut at 900 characters).

```
== e2026e3464fec 08:03:52 gcp_audit/AuditLog benign det=false host= | 
   {"insertId":"194cdaefbbc9","logName":"projects/nexacorp-prod-c6eb33/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"t.harris@nexacorp.com"},"authorizationInfo":[{"granted":true,"permission":"iam.serviceAccounts.setIamPolicy","permissionType":"ADMIN_WRITE","resourceAttributes":{}}],"methodName":"google.iam.admin.v1.SetIAMPolicy","requestMetadata":{"callerIp":"198.51.100.220","callerSuppliedUserAgent":"google-cloud-sdk gcloud/501.0.0 command/gcloud.iam.service-accounts.add-iam-policy-binding invocation-id/2c9e41b7 environment/None environment-version/None client-os/MACOSX interactive/True from-script/False python/3.12.4,gzip(gfe)","requestAttributes":{"time":"2026-01-01T08:03:52.475621096Z","auth":{}},"destinationAttributes":{}},"resourceName":"projects/-/serviceAccounts/ledger-sync
== e1f26e1b3cb55 08:04:27 k8s_audit/Event fp det=true host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"1fade3ca-19ff-443e-9b6d-d7ca8021e08e","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/shop/pods/checkout-api-6d9f7c5b8-x2m4q/exec?command=sh&container=api&stdin=true&stdout=true&tty=true","verb":"create","user":{"username":"j.chen@nexacorp.com","groups":["system:authenticated"]},"objectRef":{"resource":"pods","namespace":"shop","name":"checkout-api-6d9f7c5b8-x2m4q","subresource":"exec","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":101},"requestReceivedTimestamp":"2026-01-01T08:04:27.118819Z","stageTimestamp":"2026-01-01T08:04:27.118259Z","userAgent":"kubectl/v1.30.5 (darwin/arm64) kubernetes/74e84a9","sourceIPs":["198.51.100.220"],"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"sre-cluster-adm
== e2326e7ffd693 08:05:14 k8s_audit/Event benign det=false host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"7325ca80-dc0a-40da-b3e7-f387f06d9b6d","stage":"ResponseComplete","requestURI":"/apis/apps/v1/namespaces/shop/deployments/checkout-api?fieldManager=kubectl-client-side-apply&fieldValidation=Strict","verb":"patch","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"deployments","namespace":"shop","name":"checkout-api","apiGroup":"apps","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":200},"requestReceivedTimestamp":"2026-01-01T08:05:14.868103Z","stageTimestamp":"2026-01-01T08:05:14.868775Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["192.0.2.139"],"requestObject":{"spec":{"template":{"spec":{"containers":[{"name":"api","image":"europe-west1-docker.pkg.
== e26292b4f1e16 08:05:48 gcp_audit/AuditLog benign det=false host= | 
   {"insertId":"52035a5b1589","logName":"projects/nexacorp-prod-c6eb33/logs/cloudaudit.googleapis.com%2Fdata_access","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ledger-sync@nexacorp-prod-c6eb33.iam.gserviceaccount.com"},"authorizationInfo":[{"granted":true,"permission":"storage.objects.create","resource":"projects/_/buckets/rs-ledger-exports/objects/2026/11/23/ledger-2026-11-23.parquet","permissionType":"DATA_WRITE","resourceAttributes":{}}],"methodName":"storage.objects.create","requestMetadata":{"callerIp":"192.0.2.140","callerSuppliedUserAgent":"gcloud-golang-storage/1.43.0 gl-go/1.22.7 gccl/1.43.0,gzip(gfe)","requestAttributes":{"time":"2026-01-01T08:05:48.005452980Z","auth":{}},"destinationAttributes":{}},"resourceName":"projects/_/buckets/rs-ledger-exports/objects/2026/11/23/ledger-2026-11-23.parquet","serviceName":
== e27292ce21147 08:06:23 k8s_audit/Event tp det=false host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"bf3aedfd-4098-47db-bb0c-00ad59b28708","stage":"ResponseComplete","requestURI":"/api/v1/pods?limit=500","verb":"list","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"pods","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":200},"requestReceivedTimestamp":"2026-01-01T08:06:23.080111Z","stageTimestamp":"2026-01-01T08:06:23.080471Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["203.0.113.52"],"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"ci-deployer\" of ClusterRole \"ci-deployer\" to ServiceAccount \"deployer/ci\""}}
== e24292829e555 08:06:54 k8s_audit/Event tp det=false host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"929d3d39-9e21-46cf-bcbe-6e96a61c80de","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/payments/secrets?limit=500","verb":"list","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"secrets","namespace":"payments","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":403,"status":"Failure","reason":"Forbidden","message":"secrets is forbidden: User \"system:serviceaccount:ci:deployer\" cannot list resource \"secrets\" in API group \"\" in the namespace \"payments\""},"requestReceivedTimestamp":"2026-01-01T08:06:54.752184Z","stageTimestamp":"2026-01-01T08:06:54.752942Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["203.0.113.52"],"annotations
== e2d29365409e9 08:07:30 k8s_audit/Event tp det=false host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"369ca9d1-3a3f-4c2b-b3f4-1172018c0566","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/payments/pods?limit=500","verb":"list","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"pods","namespace":"payments","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":200},"requestReceivedTimestamp":"2026-01-01T08:07:30.197562Z","stageTimestamp":"2026-01-01T08:07:30.197736Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["203.0.113.52"],"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"ci-deployer\" of ClusterRole \"ci-deployer\" to ServiceAccount \"deployer/ci\""}}
== e1e17d5969020 08:08:05 k8s_audit/Event tp det=true host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"cd4f471c-e1c8-43a5-85eb-a9251f7e0357","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/payments/pods/ledger-sync-5c8d9b7f64-q7v2k/exec?command=sh&container=sync&stdin=true&stdout=true&tty=true","verb":"create","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"pods","namespace":"payments","name":"ledger-sync-5c8d9b7f64-q7v2k","subresource":"exec","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":101},"requestReceivedTimestamp":"2026-01-01T08:08:05.262391Z","stageTimestamp":"2026-01-01T08:08:05.262679Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["203.0.113.52"],"annotations":{"authorization.k8s.io/decision":"allow","authorizat
== e2117da4f8ebd 08:08:38 gcp_audit/AuditLog tp det=false host= | 
   {"insertId":"690b274ed7bd","logName":"projects/nexacorp-prod-c6eb33/logs/cloudaudit.googleapis.com%2Fdata_access","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ledger-sync@nexacorp-prod-c6eb33.iam.gserviceaccount.com"},"authorizationInfo":[{"granted":true,"permission":"storage.objects.list","resource":"projects/_/buckets/rs-ledger-exports","permissionType":"DATA_READ","resourceAttributes":{}}],"methodName":"storage.objects.list","requestMetadata":{"callerIp":"203.0.113.52","callerSuppliedUserAgent":"curl/8.5.0,gzip(gfe)","requestAttributes":{"time":"2026-01-01T08:08:38.540543497Z","auth":{}},"destinationAttributes":{}},"resourceName":"projects/_/buckets/rs-ledger-exports","serviceName":"storage.googleapis.com","status":{},"resourceLocation":{"currentLocations":["us-central1"]},"numResponseItems":"96"},"receiveTimestamp":
== e221a1a79f3d2 08:09:26 gcp_audit/AuditLog tp det=false host= | 
   {"insertId":"8c89dea9fd74","logName":"projects/nexacorp-prod-c6eb33/logs/cloudaudit.googleapis.com%2Fdata_access","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ledger-sync@nexacorp-prod-c6eb33.iam.gserviceaccount.com"},"authorizationInfo":[{"granted":true,"permission":"storage.objects.get","resource":"projects/_/buckets/rs-ledger-exports/objects/2026/10/ledger-2026-10-31.parquet","permissionType":"DATA_READ","resourceAttributes":{}}],"methodName":"storage.objects.get","requestMetadata":{"callerIp":"203.0.113.52","callerSuppliedUserAgent":"curl/8.5.0,gzip(gfe)","requestAttributes":{"time":"2026-01-01T08:09:26.783492005Z","auth":{}},"destinationAttributes":{}},"resourceName":"projects/_/buckets/rs-ledger-exports/objects/2026/10/ledger-2026-10-31.parquet","serviceName":"storage.googleapis.com","status":{},"resourceLocation"
== e251a1f320889 08:10:23 gcp_audit/AuditLog tp det=false host= | 
   {"insertId":"fb5aee90d7e3","logName":"projects/nexacorp-prod-c6eb33/logs/cloudaudit.googleapis.com%2Fdata_access","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ledger-sync@nexacorp-prod-c6eb33.iam.gserviceaccount.com"},"authorizationInfo":[{"granted":true,"permission":"storage.objects.get","resource":"projects/_/buckets/rs-ledger-exports/objects/2026/11/23/ledger-2026-11-23.parquet","permissionType":"DATA_READ","resourceAttributes":{}}],"methodName":"storage.objects.get","requestMetadata":{"callerIp":"203.0.113.52","callerSuppliedUserAgent":"curl/8.5.0,gzip(gfe)","requestAttributes":{"time":"2026-01-01T08:10:23.683200344Z","auth":{}},"destinationAttributes":{}},"resourceName":"projects/_/buckets/rs-ledger-exports/objects/2026/11/23/ledger-2026-11-23.parquet","serviceName":"storage.googleapis.com","status":{},"resourceLoc
== e291a257e9254 08:11:12 k8s_audit/Event tp det=false host= | 
   {"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"ea6221ce-5136-40f3-8ffa-a37471bad8cf","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/payments/serviceaccounts/ledger-sync/token","verb":"create","user":{"username":"system:serviceaccount:ci:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci","system:authenticated"]},"objectRef":{"resource":"serviceaccounts","namespace":"payments","name":"ledger-sync","subresource":"token","apiGroup":"","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":201},"requestReceivedTimestamp":"2026-01-01T08:11:12.218616Z","stageTimestamp":"2026-01-01T08:11:12.218254Z","userAgent":"kubectl/v1.30.5 (linux/amd64) kubernetes/74e84a9","sourceIPs":["203.0.113.52"],"annotations":{"authorization.k8s.io/decision":"allow","authorization.k8s.io/reason":"RBAC: allowed by ClusterRoleBinding \"ci-deployer\" of
```

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.

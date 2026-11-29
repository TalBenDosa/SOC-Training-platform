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

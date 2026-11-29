# Team Training cloud round 7, Google Cloud and Kubernetes: build plan

Batch: four use cases (GKE Compromise, GCP OAuth Token Abuse, Secret Manager Exposure, GCP IAM Misconfiguration).
Branch `feat/team-cloud-round7-gcp`, worktree `C:/dev/soc-cloud-gcp`. Nothing here is pushed.

## 1. Why this batch (measured on the base branch, named organization, default product stack)

`teamStoryPool(...).filter(teamStoryFilter(...))`, the same two calls `/api/team/storylines` makes:

| Environment platforms | Easy | Medium | Hard |
|---|---|---|---|
| azure + linux (default) | 10 | 33 | 27 |
| + gcp | +0 | +0 | +6 |
| + k8s | +0 | +0 | +0 |
| + gcp + k8s | +0 | +0 | +6 |

Every Google Cloud team story is `advanced`; the only Kubernetes story (`k8s-pod-escape`) is single-player.

## 2. Catalog map (TEAM pool only)

| Use case | Team pool today | Verdict |
|---|---|---|
| GKE Compromise | none. `k8s-pod-escape` is solo and rocketstack only; no team story has a `k8s_audit` row | missing |
| GCP OAuth Token Abuse | none. `oauth`, `oauth-consent`, `rs-oauth-consent-chaining` are Microsoft / SaaS consent stories; no story uses a Google user credential against Google Cloud APIs | missing |
| Secret Manager Exposure | partly. `cloud-gcp-ci-key-grants-owner` and `cloud-gcp-function-as-data-admin` each contain two or three `AccessSecretVersion` rows as a late step; no team story is about the secrets themselves (which ones, which versions, what to rotate) | missing as its own story |
| GCP IAM Misconfiguration | partly. `cloud-gcp-ci-key-grants-owner` (advanced) is an attacker-made Owner grant; `cloud-gcp-dataops-key-opens-bucket` (advanced) is an attacker-made public grant. No story where the organization's own too-broad binding is found and used, and nothing below `advanced` | missing at lower difficulty |

## 3. Families to build

Each family has one `mode: "team"` and one `mode: "solo"` variant that share the technique and nothing else.

### 3.1 `cloud-gke-workload-compromise` (use case 1)

- Team `cloud-gke-ci-token-pod-exec`, **core**. A long-lived token of the CI deployer Kubernetes service account is used
  against the cluster's public endpoint from an outside address. It asks what it may do, lists pods and secrets, opens
  an exec session in a pod whose Kubernetes service account is bound to a Google service account (Workload Identity
  Federation for GKE), and minutes later that Google service account reads a bucket from the same outside address.
  The analyst has to join two logs that share no principal name: the Kubernetes audit log (who exec'd where) and
  Cloud Audit Logs (which Google identity that pod carries).
- Solo `cloud-gke-hostpath-pod-node-account`, **core**. An engineer's Google identity, after a sign-in from a hosting
  address, creates a pod that mounts the node's filesystem; the node pool's service account then calls Google APIs
  from outside.
- Data sources: `k8s_audit` (emitter `k8sAudit`, native module, card: all present), `cloud_gcp` (no emitter, native
  module `gcp_audit`, card present), `okta` (solo only).
- Realism note to settle in research: on GKE the API server audit events are delivered inside Cloud Audit Logs
  (`serviceName: k8s.io`). The platform's `k8s_audit` module standardises on the inner `audit.k8s.io/v1` event
  (card k8s-audit.md section 2), which is what these rows render as.

### 3.2 `cloud-gcp-oauth-token-abuse` (use case 2)

- Team `cloud-gcp-gcloud-credential-used-outside`, **core**. The gcloud credential store on a developer workstation is
  read by a process that is not gcloud; the developer's Google identity then calls Cloud APIs from an outside address
  with a different client, while the developer's own gcloud keeps working from the office. No sign-in exists for the
  outside address, because a refresh token needs none. Path chosen because Cloud Audit Logs record every one of
  these calls under the user's own principal, and the endpoint records the file read.
- Solo `cloud-gcp-oauth-app-cloud-platform-scope`, **core**. A user authorizes a third-party OAuth client with the
  `cloud-platform` scope (Google Workspace token audit log), and the client then acts as the user in Cloud Audit Logs.
- Data sources: `cloud_gcp`, endpoint (`csProcess` / `csFile`, relabelled to the session's EDR), `gws` (solo only:
  a named organization shows Workspace rows only when its collaboration product is Google Workspace, so the team
  variant does not depend on them).

### 3.3 `cloud-gcp-secret-manager-exposure` (use case 3)

- Team `cloud-gcp-portal-account-sweeps-secrets`, **core**. A VM's attached service account, which reads one secret at
  every start, lists all secrets and reads many of them within a minute from its usual address with a different
  client. One of the secrets holds a service-account key; that key is then used from an outside address. The
  analyst works out which secrets were read, which were denied, and that the address alone would have hidden it.
- Solo `cloud-gcp-old-secret-version-enabled`, **core**. An engineer's session re-enables a disabled, older version of
  a database secret and reads it.
- Data sources: `cloud_gcp` only (team), `cloud_gcp` + `okta` (solo). Secret Manager Data Access logs are off by
  default; STORY.md states they are enabled in this project.

### 3.4 `cloud-gcp-broad-binding-used` (use case 4)

- Team `cloud-gcp-editor-for-agency-account`, **foundation**. Under an approved change an administrator gave an outside
  agency's account `roles/editor` on the whole project where one bucket was needed. That account, from a hosting
  address, lists buckets, reads a finance export and creates a service-account key. The look-alike is the same
  administrator's narrow, bucket-level grant to the same agency. Nothing is exploited: the binding is the weakness.
- Solo `cloud-gcp-default-compute-account-editor`, **foundation**. The Compute Engine default service account still
  holds the automatic `roles/editor` grant; from a VM it does things no batch VM does.
- Data sources: `cloud_gcp` only.
- `allUsers` / `allAuthenticatedUsers` is deliberately not the path: Google does not write audit entries for access
  through a public binding, so "used" could not be shown (confirmed in research, and already the point of the
  existing bucket-public family).

## 4. Difficulty

Team variants: one `foundation` (3.4), three `core` (3.1, 3.2, 3.3). Easy draws foundation; Medium draws foundation
and core; Hard draws advanced. Expected after this batch for a named organization:

| Added platform | Easy | Medium | Hard |
|---|---|---|---|
| + gcp | +1 | +3 | +6 (unchanged) |
| + gcp + k8s | +1 | +4 | +6 (unchanged) |

Kubernetes alone still adds nothing: a GKE story needs Cloud Audit Logs for its cloud side, so it needs both
`gcp` and `k8s`. A Kubernetes story at Easy and at Hard remains open after this batch.

## 5. How the team reaches each story

| Team story | Environment platforms needed | Product stack needed | Built-in company |
|---|---|---|---|
| `cloud-gke-ci-token-pod-exec` | `gcp` and `k8s` | none | rocketstack |
| `cloud-gcp-gcloud-credential-used-outside` | `gcp` | none (endpoint rows follow the session's EDR) | rocketstack |
| `cloud-gcp-portal-account-sweeps-secrets` | `gcp` | none | rocketstack |
| `cloud-gcp-editor-for-agency-account` | `gcp` | none | rocketstack |

No team variant uses a Sentinel alert row (that would also require `azure`); the first detection is a SIEM rule on
the audit stream marked on the audit row itself, as the round-6 Google Cloud stories do. The round test proves the
offer with the same two calls the storylines route makes.

## 6. Files

- `src/app/(app)/dashboard/cloud-stories/gcp-shared.ts`: the `g()` audit-entry helper moved out of `round6-gcp.ts`.
- `src/app/(app)/dashboard/cloud-stories/round7-k8s.ts` (+ test): family 3.1, export `CLOUD_ROUND7_K8S`.
- `src/app/(app)/dashboard/cloud-stories/round7-gcp.ts` (+ test): families 3.2 to 3.4, export `CLOUD_ROUND7_GCP`.
- `attackStories.ts`: two imports and two spread lines after the round-6 spread.
- Per family: `docs/team-stories/round7-gcp/<family>/STORY.md`, `VERIFY.md`, `evidence.json`.

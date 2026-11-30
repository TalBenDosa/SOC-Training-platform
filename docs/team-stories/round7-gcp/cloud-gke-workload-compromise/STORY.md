# cloud-gke-workload-compromise

Use case: GKE Compromise. Stories: `cloud-gke-ci-token-pod-exec` (team, core), `cloud-gke-hostpath-pod-node-account`
(solo, core). Code: `src/app/(app)/dashboard/cloud-stories/round7-k8s.ts`.

## 1. Premise (team)

The organization runs its payment services on a GKE cluster whose control plane endpoint is reachable from the
internet. Its CI system deploys with a Kubernetes service account, `deployer` in the namespace `ci`. A token of that
account has left the CI system (how is outside every log the SOC has). Someone uses it from an outside address: looks
at what runs in the cluster, is refused the secrets of the payments namespace, and opens a shell in a `ledger-sync`
pod. That pod's Kubernetes service account is bound to a Google service account through Workload Identity Federation
for GKE, so a process in the pod can ask the node's metadata server for that Google identity's access token. Minutes
later the Google service account lists and reads the ledger export bucket from the same outside address. Finally
the caller asks the API server for a token of the `ledger-sync` Kubernetes service account itself.

## 2. Kill chain (team)

Times are minutes from the first outside call. Outside address authored `203.0.113.41` (re-drawn per render).

| # | Min | What happens | ATT&CK | Source | Operation as logged | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|---|
| ctx | -1500 | Platform engineer binds the Kubernetes account to the Google account | none (baseline) | Cloud Audit Logs, Admin Activity | `google.iam.admin.v1.SetIAMPolicy` on the service account | engineer's email | office | Pods running as `payments/ledger-sync` carry the Google identity `ledger-sync@...` |
| fp | -380 | On-call SRE opens a shell in a checkout pod | none (look-alike, alert) | Kubernetes audit | `create` `pods/exec`, 101 | SRE's email, group `system:authenticated` | office | An exec from a non-cluster address by a named person |
| fp | -200 | Evening release | none (look-alike) | Kubernetes audit | `patch` `deployments` (apps) | `system:serviceaccount:ci:deployer` | CI runners' NAT | What the deployer account normally does, and from where |
| fp | -90 | Nightly export | none (look-alike) | Cloud Audit Logs, Data Access | `storage.objects.create` | `ledger-sync@...` | cluster NAT | What the Google identity normally does, from where, with which client |
| 1 | 0 | Looks at every namespace's pods | T1613 Discovery | Kubernetes audit | `list` `pods`, `/api/v1/pods?limit=500` | deployer | outside | The deployer account is in use from an address that is not the CI runners |
| 2 | 0.5 | Asks for the payments secrets, refused | T1552.007 Credential Access | Kubernetes audit | `list` `secrets`, 403 Forbidden, decision `forbid` | deployer | outside | The caller is probing beyond what the account is for |
| 3 | 1 | Lists the payments pods | T1613 Discovery | Kubernetes audit | `list` `pods` in `payments` | deployer | outside | The target namespace is chosen |
| 4 | 3 | Opens a shell in a ledger-sync pod (first alert) | T1609 Execution | Kubernetes audit | `create` `pods/exec`, 101, `command=sh` | deployer | outside | Interactive access inside a production pod by a CI account |
| 5 | 6 | The pod's Google identity lists the export bucket | T1619 Discovery | Cloud Audit Logs, Data Access | `storage.objects.list`, 96 items | `ledger-sync@...` | outside | The Google identity is used from the same outside address, with curl |
| 6 | 7 | Reads an older export | T1530 Collection | Cloud Audit Logs, Data Access | `storage.objects.get` | `ledger-sync@...` | outside | Data left the bucket |
| 7 | 7.5 | Reads the newest export | T1530 Collection | Cloud Audit Logs, Data Access | `storage.objects.get` | `ledger-sync@...` | outside | Second object, same caller |
| 8 | 12 | Requests a token for the workload's Kubernetes account | T1528 Credential Access | Kubernetes audit | `create` `serviceaccounts/token`, 201 | deployer | outside | A second credential exists that needs no exec session |

## 3. What is deliberately not logged

- How the deployer token left the CI system. No row claims it.
- Anything typed inside the exec session. The audit event is the request that opened the session; the session's
  input and output are not audit data.
- The pod's request to the metadata server for the Google access token, and the token itself. Workload Identity token
  issuance by the GKE metadata server is not in the Kubernetes audit log. The story stays investigable through the
  binding row (which Kubernetes account maps to which Google account), the order of events (exec at minute 3, first
  use of the Google identity at minute 6) and the shared outside address.
- The body of the list responses and of the token request: the GKE audit policy records get and list, and everything
  on secrets and token requests, at Metadata level.
- Data Access audit logs for Cloud Storage and for the Kubernetes API (`k8s.io` reads) are off by default. This
  organization has them on; without them rows 1 to 3 and 5 to 7 would not exist and only the exec (row 4) and the
  token request (row 8), both writes, would remain.

Platform convention: on GKE the API server's audit events are delivered inside Cloud Audit Logs entries
(`serviceName: k8s.io`). The platform's Kubernetes source shows the inner `audit.k8s.io/v1` event for every
distribution (card `k8s-audit.md`, section 2). The fields an analyst pivots on are the same; the GKE wrapper is not
shown.

## 4. The benign look-alikes

- Exec: the SRE's exec from the office is the same operation, same subresource, same 101 response, same field set, and
  it raises the same alert (the rule fires on any exec from a non-cluster address). It differs only in context: a
  named person's Google identity, the office address, a pod of the service the open incident ticket is about.
- Deployer account: the evening `patch deployments` from the CI runners is the same principal the attack uses.
- Google identity: the nightly `storage.objects.create` is the same service account on the same bucket.

## 5. Pivots

| Value | Rows |
|---|---|
| outside address | 1, 2, 3, 4, 8 (Kubernetes `sourceIPs`) and 5, 6, 7 (Cloud Audit `callerIp`) |
| `system:serviceaccount:ci:deployer` | release look-alike, 1, 2, 3, 4, 8 |
| `payments` / `ledger-sync` | binding row (member `PROJECT.svc.id.goog[payments/ledger-sync]`), 3, 4 (pod name), 8 (service account name) |
| `ledger-sync@PROJECT.iam.gserviceaccount.com` | binding row (resource), export look-alike, 5, 6, 7 |
| bucket `rs-ledger-exports` | export look-alike, 5, 6, 7 |
| object `2026/11/23/ledger-2026-11-23.parquet` | export look-alike (written), 7 (read) |

## 6. Roles in the team

- Tier-1: two exec alerts in one shift. Closes the SRE's as a false positive (person, office, ticket) and escalates
  the deployer's (a CI account, an address that is not the runners', no release going on).
- Tier-2: establishes that the deployer account was probing (the 403 on secrets), and connects the exec to the cloud
  side: the binding row names the Google account, and that account appears from the same outside address three
  minutes after the exec.
- Tier-3: scope. Two objects read, one bucket listed, one token issued for the workload account at minute 12. States
  what the logs cannot show (the session's commands, the token fetch) and what would still work for the attacker after
  the exec session ends: the deployer token, the Google access token until it expires, the requested workload token.
- SOC Manager: asked to approve revoking the deployer credential and restarting the ledger-sync workload under a new
  Kubernetes service account. The hard call: the deployer account is the only release path, and a payment fix is
  queued for the morning; restricting the control plane endpoint to known addresses would stop the outside use at once
  but also cuts off engineers working remotely.

## 7. The solo twin

`cloud-gke-hostpath-pod-node-account`: an engineer's own Google identity is used after an Okta sign-in from a hosting
address. It lists the nodes and creates a node debugging pod (the pod `kubectl debug node` creates: host network, PID
and IPC namespaces, the node's filesystem at `/host`). Pods on the host network do not use Workload Identity; they
reach the node's own metadata server, so what leaves is the node pool's service account. That account is then used
from a second outside address: the bucket list is denied, a known bucket is listed and a deployment values file read.
The pod is deleted fourteen minutes after it was created. Look-alike: another engineer's node debugging pod from the
office for a disk-pressure ticket, identical in shape and raising the same alert. Shares with the team variant the
technique only: different people, addresses, namespace, pods, accounts and bucket.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- `k7c02` and `k7c08` (the two exec sessions) stay marked as the rows the story's SIEM rule fires on (the answer key and the investigability gate read that), but the Team Training feed shows a raw audit record with no detection flag and no technique (`RAW_AUDIT_VENDORS` in `mitreVisible.ts`, applied in `buildTimeline`).
- New look-alike `k7c04b`: the ledger-sync job lists its own bucket from the cluster's NAT address (the benign twin of the outside listing `k7c09`).
- New look-alike `k7c04c`: a developer is refused the secrets of the namespace payments from the office (the benign twin of the refused request `k7c06`, so a 403 with its status, reason and message is not the attacker's alone).
- One call, one level: `storage.objects.list`, `storage.objects.get`, `storage.objects.create` and `list pods` show the level the feed's ordinary rows of those calls show (informational); `create pods exec` and `list secrets` show their look-alike's level.
- The feed now carries ordinary Kubernetes audit events (kubelet leases and node status, the CI deployer, an engineer at the office): the story's Kubernetes rows are no longer the only ones.
- Team variant rows: 12 before, 14 now.

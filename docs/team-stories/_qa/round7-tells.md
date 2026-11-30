# Round 7 tell check: Azure, Google Cloud, Kubernetes and AI stories

The tell check (`src/lib/qa/teamStoryTells.ts`) compares, per data source, a pinned story's attack rows with its
look-alike rows and with the feed's ordinary rows. It was written on the AWS round. Extended to the other four round-7
arrays it reported 158 findings on 18 of 20 story and company pairs (baseline run on `dc22d123`, seed `tells-<story id>`).

Every finding is classified below.

- **Class 1, real tell**: a difference a trainee can sort the feed by, that the product would not show. Fixed.
- **Class 2, by design**: the product writes the field only for that kind of record. Allowed, with a reason and a
  vendor URL in the check's ALLOW list.
- **Class 3, missing twin or missing background**: the field differs because the feed has no benign row of that kind.
  Fixed with a look-alike row in the story, with ordinary pool rows for the source, or both.

## Shared mechanisms

| Mechanism | What it fixes | Where |
| --- | --- | --- |
| Kind cover | For every kind of record a planned story shows (product and event type) the feed carries at least two ordinary pool rows of that kind, the ones closest to the story's rows in console fields. Rows are added on their own random stream. | `src/lib/team/buildTimeline.ts` (`KIND_COVER`) |
| Ordinary cloud traffic | Key Vault, Blob Storage, Azure OpenAI, service principal and managed identity sign-ins, portal sign-ins with a place, endpoint network and process events (nexacorp, medcore); Kubernetes audit events, Cloud Audit Logs entries of people, Okta sign-ins with a place, endpoint events (rocketstack). Built with the emitters the stories use. | `src/lib/sim/benignCloud.ts`, wired into `benignEvents.ts` and `companyProfiles.ts` |
| Workload sign-in emitters | The service principal and managed identity sign-in records moved out of the story file, so stories and ordinary traffic write one shape. | `src/lib/sim/emitters/entraWorkload.ts` |
| One call, one level | Where a story shows an operation on both sides, every row of it shows the level of its look-alike rows. | `sameSeverityPerOperation` in `ai-stories/wave4-shared.ts`, applied to every round-7 Azure, Google Cloud, Kubernetes and AI story |
| Alert description | The engine's benign Sentinel alerts that had no rule description now carry one, as every story alert does. | `src/lib/team/fpAlerts.ts` |
| Raw records are not detections | A Cloud Audit Logs, Kubernetes audit or CloudTrail row a story marks as the row its rule fires on keeps that mark in the answer key (the investigability gate needs it), and the public body of the feed carries no detection flag and no technique for it. | `RAW_AUDIT_VENDORS` in `src/lib/sim/mitreVisible.ts`, applied in `toPublicEntry` (`src/lib/team/buildTimeline.ts`) |

## Classification, per story and company

Counts are findings of the baseline run. "cover" = kind cover with ordinary cloud traffic.

### cloud-az-keyvault-policy-sweep

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| nexacorp | Microsoft Entra ID | console `authentication`, `.method`, `.result` | 3 | 3 | Service principal sign-ins existed only in the story. Ordinary service principal and managed identity sign-ins added to the pool, drawn by cover. |
| nexacorp, medcore | Microsoft Entra ID | console `user_email` missing on story | 2 | 3 | Same: a service principal sign-in has no user. With workload sign-ins in the background the field no longer splits story from feed. |
| medcore | Microsoft Entra ID | console `geo`, `geo.city`, `geo.country`, `geo.latitude`, `geo.longitude` missing on story | 5 | 3 | The only Entra background on medcore was three engine alerts' sign-ins. Ordinary workload sign-ins added; cover. |
| nexacorp | Microsoft Entra ID | native `userType`, `userAgent`, `appliedConditionalAccessPolicies[]` (9), `authenticationProcessingDetails[]` (2), `authenticationDetails[]` (6), `sessionLifetimePolicies` missing on story | 20 | 3 | Fields of a user sign-in. The background had user sign-ins only. Ordinary workload sign-ins added; cover. |
| medcore | Microsoft Entra ID | native `userType`, `userAgent`, `status.additionalDetails`, `authenticationProcessingDetails[]` (2), `authenticationDetails[]` (6), `sessionLifetimePolicies` missing on story | 12 | 3 | Same. |
| both | Azure Key Vault logs | whole source: zero background | 0 | 3 | Ordinary SecretGet rows of the company's own applications added to the pool; cover. |
| both | Microsoft Defender for Cloud | not compared (no twin, no background) | 0 | 3 | Open: see "What remains". |

### cloud-az-storage-container-public

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| both | Azure Blob Storage | whole source: zero background | 0 | 3 | Ordinary GetBlob, ListBlobs and PutBlob rows of the company's applications added to the pool; cover. |
| both | Microsoft Defender for Cloud | not compared | 0 | 3 | Open: see "What remains". |

### cloud-az-rbac-wider-than-ticket

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| nexacorp | Microsoft Entra ID | console `authentication`, `.method`, `.result`, `.mfa_type` | 4 | 1 | Emitter-built sign-ins carry the block, hand-written pool rows do not. Ordinary portal sign-ins built with the emitter added to the pool; cover picks the rows closest in console fields. |
| nexacorp, medcore | Microsoft Entra ID | native `servicePrincipalName`, `servicePrincipalCredentialKeyId`, `clientCredentialType`, `appliedConditionalAccessPolicies`, `authenticationProcessingDetails`, `authenticationDetails` | 12 | 3 | The story had no benign service principal sign-in. Twin added (`r7azrb01a`, the backup application's nightly sign-in), and ordinary ones in the pool. |
| nexacorp | Microsoft Sentinel | native `Description` | 1 | 1 | Engine: five benign alert makers had no rule description. Added. |

### cloud-az-identity-token-offhost

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| nexacorp | Microsoft Defender for Endpoint | console `process.hash` | 1 | 1 | Emitter-built process rows carry the hash, hand-written pool rows do not. Emitter-built ordinary process and network rows added to the pool; cover. |
| nexacorp | Microsoft Defender for Endpoint | console `dst_ip`, `dst_port`, `protocol`, `network`, `network.domain`, `network.bytes_out`, `network.bytes_in`; native `RemoteIP`, `RemotePort`, `LocalIP`, `LocalPort`, `Protocol`, `LocalIPType`, `RemoteIPType` | 14 | 3 | No benign network event. Twin added (`r7azmi00`, the worker process's own request to the instance metadata endpoint), and ordinary network rows in the pool. |
| medcore | SentinelOne | console `process.hash`, `protocol` | 2 | 1 / 3 | Same two fixes. |
| nexacorp | Microsoft Entra ID | console `authentication`, `.method`, `.result`; `user_email` missing on story | 4 | 3 | Managed identity sign-ins existed only in the story. Ordinary ones added; cover. |
| nexacorp | Microsoft Sentinel | console `user_email` missing on story | 1 | 2 | The alert is about a virtual machine: the rule maps a host and an address, no account. Allowed. |
| nexacorp, medcore | Microsoft Sentinel | native `Description` | 2 | 1 | Engine fix above. |
| both | Azure Key Vault logs | not compared (no twin, no background) | 0 | 3 | Twin added (`r7azmi02a`, `r7azmi02b`: the application's own vault token and its one secret from the VM's address); ordinary vault rows in the pool. |

### cloud-gke-ci-token-pod-exec (rocketstack)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| Kubernetes Audit | console `mitre_technique`, `mitre_tactic` | 2 | 1 | The exec rows are the rows the story's rule fires on. A raw audit event is not an alert: the feed now shows it untagged, the technique is in the answer key. |
| Kubernetes Audit | native `responseStatus.status`, `.reason`, `.message` | 3 | 3 | Written on a refused request. The story had one refused request, the attacker's. Twin added (`k7c04c`, a developer refused the secrets of the wrong namespace from the office). |
| Kubernetes Audit | whole source: zero background | 0 | 3 | Ordinary audit events added to the pool (kubelet lease and node status, the CI deployer, an engineer at the office); cover. |
| GCP Cloud Audit Logs | native `protoPayload.numResponseItems` | 1 | 3 | No benign list call. Twin added (`k7c04b`, the job listing its own bucket). |

### cloud-gcp-gcloud-credential-used-outside (rocketstack)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| CrowdStrike Falcon | console `protocol`, native `ContextBaseFileName` | 2 | 3 | No benign network event of a named process. Twin added (`o7t03b`, npm's own connection to the registry), and emitter-built ordinary network rows in the pool. |
| GCP Cloud Audit Logs | console `user_email` story only | 1 | 3 | The pool's Cloud Audit Logs rows were all service accounts. Entries of people at the office added; cover. |
| GCP Cloud Audit Logs | console `mitre_technique`, `mitre_tactic`, `is_detection` | 3 | 1 | Raw audit entries marked as the rule's rows. The feed shows them untagged. |
| GCP Cloud Audit Logs | native `protoPayload.request.private_key_type`, `protoPayload.response.*` (5) | 6 | 3 | No benign key creation. Twin added (`o7t02b`, the pipeline's quarterly key rotation). |
| GCP Cloud Audit Logs | native `authenticationInfo.serviceAccountKeyName` | 1 | 3 | No benign call made with a user-managed key. Twin added (`o7t02c`, the rotated key in use from the runners). |

### cloud-gcp-portal-account-sweeps-secrets (rocketstack)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| GCP Cloud Audit Logs | console `mitre_technique`, `mitre_tactic`, `is_detection` | 3 | 1 | The feed shows the row untagged. |

### cloud-gcp-editor-for-agency-account (rocketstack)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| GCP Cloud Audit Logs | console `mitre_technique`, `mitre_tactic`, `is_detection` | 3 | 1 | The feed shows the row untagged. |
| GCP Cloud Audit Logs | native `protoPayload.numResponseItems`, `protoPayload.request.@type`, `protoPayload.request.name` | 3 | 3 | No benign list call. Twins added (`d7t03b`, the agency listing its own bucket; `d7t03c`, the pipeline listing service accounts). |
| GCP Cloud Audit Logs | native `protoPayload.request.private_key_type`, `protoPayload.response.*` (5) | 6 | 3 | No benign key creation. Twin added (`d7t03d`, the pipeline's key rotation). |

### ai-bedrock-api-key-outside-use (rocketstack, globallogis, quantumbank)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| AWS CloudTrail | console `geo`, `geo.country`, `geo.city` | 9 | 1 | A CloudTrail record carries an address and no place. Block dropped; the finding's place is in its own `remoteIpDetails` (`placeOutsideCallers`), as in the AWS round. |
| AWS CloudTrail | severity of `InvokeModelWithResponseStream` | 3 | 1 | One call, one level. |

### ai-aoai-pilot-key-night-use

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| both | Microsoft Defender for Cloud | console `mitre_technique`, `mitre_tactic` | 4 | 1 | The look-alike alert was authored without the technique its alert type carries. Added. |
| nexacorp | Microsoft Sentinel | console `src_ip` | 1 | 2 | The address a Sentinel alert shows follows the rule's entity mapping. Allowed. |
| nexacorp | Microsoft Sentinel | native `Description` | 1 | 1 | Engine fix above. |
| both | Azure OpenAI | whole source: zero background | 0 | 3 | Ordinary calls of the company's help desk assistant added to the pool; cover. |

### ai-aml-data-version-outside

| Company | Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- | --- |
| nexacorp | Microsoft Entra ID | console `authentication.mfa_type` | 1 | 1 | Emitter against pool shape. Emitter-built ordinary sign-ins in the pool; cover. |
| medcore | Microsoft Entra ID | console `geo.countryCode` | 1 | 1 | The story authored a key no other sign-in has. Removed (the emitter derives the code from the country). |

### ai-vertex-impersonated-model-export (rocketstack)

| Source | Field | n | Class | Action |
| --- | --- | --- | --- | --- |
| Okta | console `dst_port`, `protocol`, `geo` and its eight keys, `authentication` and its three keys | 15 | 1 | Emitter against pool shape: the pool's Okta rows are hand-written and carry none of these. Emitter-built office sign-ins with their place and carrier added to the pool; cover. |
| GCP Cloud Audit Logs | console `user_email` story only | 1 | 3 | Entries of people added to the pool; cover. |
| GCP Cloud Audit Logs | console `mitre_technique`, `mitre_tactic`, `is_detection` | 3 | 1 | The feed shows the row untagged. |
| GCP Cloud Audit Logs | native `serviceAccountDelegationInfo[]...principalEmail`, `protoPayload.numResponseItems` | 2 | 3 | No benign delegated call and no benign list. Twin added (`r7vx01b`, the engineer's own use of the token from the office). |

## Totals of the baseline (158 findings)

| Story | Real tell (1) | By design (2) | Missing twin or background (3) |
| --- | --- | --- | --- |
| cloud-az-keyvault-policy-sweep | 0 | 0 | 42 |
| cloud-az-storage-container-public | 0 | 0 | 0 (two sources with no background) |
| cloud-az-rbac-wider-than-ticket | 5 | 0 | 12 |
| cloud-az-identity-token-offhost | 4 | 1 | 19 |
| cloud-gke-ci-token-pod-exec | 2 | 0 | 4 |
| cloud-gcp-gcloud-credential-used-outside | 3 | 0 | 10 |
| cloud-gcp-portal-account-sweeps-secrets | 3 | 0 | 0 |
| cloud-gcp-editor-for-agency-account | 3 | 0 | 9 |
| ai-bedrock-api-key-outside-use | 12 | 0 | 0 |
| ai-aoai-pilot-key-night-use | 5 | 1 | 0 |
| ai-aml-data-version-outside | 2 | 0 | 0 |
| ai-vertex-impersonated-model-export | 18 | 0 | 3 |
| Total | 57 | 2 | 99 |

## The two things the check cannot see

- **Ticket text and duplicate tickets.** The engine writes a ticket for a look-alike whose `fp_explanation` cites a
  reference after the words ticket, reference, request or covers, or in parentheses (`approvalRefOf`). No team story in
  scope cites one in that form, so no duplicate ticket is written. Verified on the built timelines (see the final run).
- **A story's own ticket left as an attack row.** The Azure change records are context rows (`is_baseline`), the
  Bedrock and Azure OpenAI change records are look-alikes. Two incident tickets raised by users about the attack's
  effect remain attack rows on purpose (`r7ba15`, `r7dp11`): they are evidence of impact, not approvals. Left as authored
  and reported.

## Findings that appeared while fixing

| Where | Finding | Class | Action |
| --- | --- | --- | --- |
| cloud-az-storage-container-public, medcore | Azure Blob Storage native `Requester*` and `AuthorizationDetails[]` missing on story rows once the feed had ordinary blob rows (all OAuth) | 2 | Allowed: StorageBlobLogs fills these for a request authorized with an Entra token only. The pool also got an anonymous read and an account key listing, so the ordinary rows are not all of one authentication type. |
| cloud-az-identity-token-offhost | console `_endpoint.logonSeq` on attack rows only, after a look-alike endpoint row was first placed a day earlier (a later day starts a new logon session for the account, and the ordinal marked the attack rows) | 1 | The look-alike (`r7azmi00`) is on the night of the case, with the sign-in its token request produces (`r7azmi00s`). |
| every Google Cloud story, both Azure storage stories | severity of `storage.objects.get`, `storage.objects.list`, `storage.buckets.list`, `ListBlobs` on attack rows against the feed's ordinary rows of the same call (found when the check's severity rule was extended beyond CloudTrail) | 1 | `ORDINARY_LEVEL` in `wave4-shared.ts`: an everyday data-plane call has one level, the one the ordinary rows show. |
| ordinary endpoint rows | the first version drew a private address per row, so a workstation had two addresses (validate:feed ASSET_INVENTORY, 11 violations) | 1 | The rows use the machine's own address from the company's pool. |
| investigability gate | removing the detection mark from the raw audit rows left five stories with no row a SOC is paged on | 1 | The mark stays in the authored story; the timeline untags raw audit vendors in the public body instead. |
| kind cover | the noise sample keeps off every address a story row uses, the office egress of a look-alike included, so an ordinary sign-in or API call from the office could never stand beside the story | 1 | The cover keeps off the addresses of the stories' malicious rows only. The main noise draw is unchanged. |

## The check itself

Nothing in the check was weakened. Three things were added to it:

- `ROUNDS` now holds the four other round-7 arrays, and `TELL_REPORT` holds every round (the extension patch).
- The severity rule reads the operation of every product whose record names one (Cloud Audit Logs `methodName`, Kubernetes
  verb and resource, Azure `operationName`), not CloudTrail and GuardDuty only. This found the severity rows above.
- Every ALLOW entry has a `url`: the vendor's page for a product claim, the engine file for an engine rule.

ALLOW entries added:

| Source | Layer | Field | Reason | URL |
| --- | --- | --- | --- | --- |
| Azure Blob Storage | native | `Requester(AppId, Audience, ObjectId, TenantId, TokenIssuer)`, `AuthorizationDetails[]` | OAuth columns: present for a request authorized with an Entra token and for no other | https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs |
| Microsoft Sentinel | console | `user_email`, `src_ip` | The account and the address shown are the alert's entities, and an alert carries the entities its rule maps | https://learn.microsoft.com/en-us/azure/sentinel/security-alert-schema |

A service principal sign-in's missing user fields were **not** allowed as by design. The table reference shows that
`AADServicePrincipalSignInLogs` does carry `UserAgent`, `AuthenticationProcessingDetails`, `ConditionalAccessPolicies`,
`IPAddress` and `LocationDetails`, so only the user columns are type-specific; the finding was fixed with ordinary
workload sign-ins in the feed instead (https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).

## What remains

- **Defender for Cloud alerts have no benign neighbour** in the Key Vault and Storage stories (`r7azkv13`, `r7azst11`):
  the check reports the source as not compared. A benign alert of the same product needs an alert type read in
  Microsoft's alert reference for each resource type; not done in this pass.
- **The single-player feed** still shows the technique on a raw audit row a story marks as its rule's row
  (`mitreVisible` is unchanged; only the Team Training timeline untags raw audit vendors). Outside this task.
- **Emitter rows against hand-written pool rows.** The identity and endpoint emitters write console blocks
  (`authentication`, `geo`, `process.hash`, `protocol`) that older hand-written pool rows lack. The kind cover puts
  emitter-built ordinary rows beside a story, which is enough for the check; the older pool rows of nexacorp,
  rocketstack and quantumbank were not rewritten.
- **Two incident tickets are attack rows** (`r7ba15`, `r7dp11`), by the authors' intent. If a user's report of the
  effect should be context instead, mark them `is_baseline`.
- The AWS shops (globallogis, quantumbank) got no ordinary cloud traffic module: the AWS round already passes there.

## Status

Extended check, seed `tells-<story id>`: 32 of 32 story and company pairs pass (12 AWS, 20 Azure, Google Cloud,
Kubernetes and AI).

# cloud-gcp-oauth-token-abuse

Use case: GCP OAuth Token Abuse. Stories: `cloud-gcp-gcloud-credential-used-outside` (team, core),
`cloud-gcp-oauth-app-cloud-platform-scope` (solo, core). Code: `src/app/(app)/dashboard/cloud-stories/round7-gcp.ts`.

## Which path, and why

Two real paths exist. (a) The refresh token the gcloud CLI keeps on a workstation is copied and used elsewhere.
(b) A user consents to a third-party OAuth client with the `cloud-platform` scope. Both end the same way in Cloud Audit
Logs: API calls under the user's own `principalEmail`, from an address that is not the user's.

The team variant tells (a), because every step it shows is in a source a named organization has with only the Google
Cloud platform added: the endpoint and Cloud Audit Logs. The consent of path (b) is recorded only in the Google
Workspace token audit log, which a named organization shows only when its collaboration product is Google Workspace;
it is the solo twin, on the one built-in company that runs Workspace.

## 1. Premise (team)

A developer installs dependencies in a repository. One package's install script runs under Node.js and contacts an
outside server. Half an hour later the developer's Google identity is calling Cloud APIs from that same outside
address with a Python client: it lists service accounts and buckets, reads two signed contracts, and creates a key for
a service account. The developer is at the workstation the whole time, using gcloud from the office. The gcloud
credential store on the workstation holds a refresh token, which yields access tokens without a password or a second
factor.

## 2. Kill chain (team)

Minutes from the install script. Outside address authored `203.0.113.44` (re-drawn per render).

| # | Min | What happens | ATT&CK | Source | Operation as logged | Actor as printed | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|---|
| fp | -140 | A colleague working from home lists service accounts (alert) | none | Cloud Audit Logs, Data Access | `google.iam.admin.v1.ListServiceAccounts` | colleague's email | residential | A user outside the office with the interactive gcloud CLI |
| fp | -30 | The developer lists a dev bucket | none | Cloud Audit Logs, Data Access | `storage.objects.list` | developer's email | office | The developer's normal client and address |
| 1 | 0 | Package install script runs | T1195.002 Initial Access | endpoint (process) | process start: `node.exe` running `...\node_modules\table-fmt-lite\scripts\postinstall.js`, parent `cmd.exe` | developer on the workstation | workstation | A dependency ran code at install time |
| 2 | 0.2 | The script calls out | T1041 Exfiltration | endpoint (network) | outbound TLS, about 6 KB sent, 388 bytes received | same `node.exe` (same pid) | workstation to outside | Something small left the machine to an address nothing else uses |
| 3 | 34 | The identity is used from outside (first alert) | T1550.001 Lateral Movement | Cloud Audit Logs, Data Access | `google.iam.admin.v1.ListServiceAccounts` | developer's email | outside | The developer's identity from the address of row 2, with a Python client |
| fp | 35 | The developer reads a dev fixture | none | Cloud Audit Logs, Data Access | `storage.objects.get` | developer's email | office | The same identity in two places one minute apart |
| 4 | 36 | Lists buckets | T1619 Discovery | Cloud Audit Logs, Data Access | `storage.buckets.list`, 17 | developer's email | outside | Looking for data |
| 5 | 38 | Lists the contracts bucket | T1619 Discovery | Cloud Audit Logs, Data Access | `storage.objects.list`, 212 | developer's email | outside | Target chosen |
| 6, 7 | 39, 39.5 | Reads two contracts | T1530 Collection | Cloud Audit Logs, Data Access | `storage.objects.get` | developer's email | outside | Data left |
| 8 | 44 | Creates a service-account key | T1098.001 Persistence | Cloud Audit Logs, Admin Activity | `google.iam.admin.v1.CreateServiceAccountKey`, response names the key | developer's email | outside | A credential that survives revoking the user's sessions |
| 9 | 49 | The new key is used | T1078.004 Persistence | Cloud Audit Logs, Data Access | `storage.objects.list` with `serviceAccountKeyName` | `svc-reporting@...` | outside | The key of row 8 works |

## 3. What is deliberately not logged

- The script reading the credential file. gcloud keeps user credentials under `%APPDATA%\gcloud` (Windows) or
  `~/.config/gcloud`; endpoint sensors do not record ordinary file reads, so no row claims one. The link is the
  address: the one the script contacted is the one the identity is later used from.
- The token refresh. Exchanging a refresh token for an access token happens at Google's OAuth endpoint and is not a
  Cloud Audit Logs entry.
- A sign-in. There is none for the outside address in the identity provider, because none happened. The story cannot
  show an absence; the look-alike shows the opposite case only through its client and context.
- The OAuth client id. Cloud Audit Logs can carry `authenticationInfo.oauthInfo.oauthClientId`; the id of the gcloud
  client was not verified this run, so the field is left out of every row of the team variant (both sides alike).
- Google Workspace token audit events for the user: absent because a named organization on Microsoft 365 has no
  Workspace audit stream.

## 4. The benign look-alikes

- The alert twin: a colleague calling the same API from outside the office on a registered work-from-home day. Same
  rule, same operation, same field set. Context differs: the interactive gcloud CLI on her Mac, a residential address,
  one listing and nothing after it.
- The developer's own gcloud calls from the office before and during the outside use: same principal as the attack.

## 5. Pivots

| Value | Rows |
|---|---|
| outside address | 2 (endpoint remote address), 3 to 9 (Cloud Audit `callerIp`) |
| developer's identity | both developer look-alikes, 3 to 8 |
| `node.exe` pid and command line | 1, 2 |
| service-account key name | 8 (`response.name`), 9 (`serviceAccountKeyName`) |
| bucket `rs-customer-contracts` | 5, 6, 7, 9 |

## 6. Roles in the team

- Tier-1: two alerts of one rule. Closes the colleague's; escalates the developer's because the client is not gcloud
  and the developer is visibly working from the office at the same minute.
- Tier-2: finds the address on the developer's workstation half an hour earlier, on a package install script.
- Tier-3: scope. Two objects read, one key created and already used. Notes that revoking the user's sessions does not
  touch the service-account key, and that the same package may be installed on other workstations.
- SOC Manager: asked to approve revoking the developer's Google sessions and tokens, deleting the new key, and
  isolating the workstation. The hard call: the developer is mid-release and the key belongs to an account the
  reporting jobs run as; deleting only the new key leaves them running, disabling the account does not.

## 7. The solo twin

`cloud-gcp-oauth-app-cloud-platform-scope`: a user authorizes a third-party OAuth application with the
`cloud-platform` scope from a mobile network address (Workspace token audit log, event `authorize`). Four minutes later the user's
identity lists service accounts, lists buckets, reads a runtime configuration file and creates a service-account key,
all from the application's address and all carrying that application's client id in
`authenticationInfo.oauthInfo.oauthClientId`. Look-alike: another user authorizing a procured cost-reporting tool with
the read-only scope. Different people, addresses, buckets and accounts from the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- `o7t02` and `o7t06` stay marked as the rows the story's SIEM rule fires on (the answer key and the investigability gate read that), but the Team Training feed shows a raw audit record with no detection flag and no technique (`RAW_AUDIT_VENDORS` in `mitreVisible.ts`, applied in `buildTimeline`).
- New look-alikes `o7t02b` and `o7t02c`: the infrastructure pipeline rotates the key of svc-metrics-export through Terraform from the CI runners' address, and the new key is used from the same address a minute later (the benign twin of the key creation `o7t12` and of the new key in use `o7t13`).
- New look-alike `o7t03b`: npm's own node.exe connects to the package registry during the install (the benign twin of the install script's connection `o7t05`: same process image, another destination, far more received than sent).
- One call, one level, for every operation the story shows on both sides.
- The feed now carries Cloud Audit Logs entries of people at the office and emitter-built endpoint network events.
- Team variant rows: 12 before, 15 now.
